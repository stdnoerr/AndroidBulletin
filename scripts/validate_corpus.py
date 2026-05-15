"""Holdout validation of the component pattern corpus.

For each picked CVE:
1. Fetch the pre-fix version of the primary affected file (`<sha>^`).
2. Build the bucket brief WITHOUT the test CVE (no cheating from rationale).
3. Run two LLM passes on the pre-fix file — one plain, one with brief priors.
4. Capture both outputs alongside ground truth for human scoring.

Output: ``reports/validation/<ts>.md`` (human scorecard) and ``<ts>.json``
(machine-readable). Scoring is currently visual; the harness can be re-run
deterministically to compare prompt iterations.

Usage:
    .venv/bin/python scripts/validate_corpus.py --n 6 [--model claude-sonnet-4-6]
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import logging
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dotenv import load_dotenv
load_dotenv()

from absp.db import store
from absp.fixfinder import llm as ff_llm

logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s %(message)s")
log = logging.getLogger("validate")

USER_AGENT = "absp-validate/0.1"
PATTERNS_DIR = Path("reports") / "patterns"
TARGET_FILE_MAX_BYTES = 60_000  # cap so a giant file doesn't blow the prompt


# -------------------- sampling --------------------

def _select_primary_file(files: list[str], subject: str, rationale: str) -> str:
    """Pick the file most likely to contain the actual fix. Heuristic:
    score each file by how many times its basename (sans extension) appears
    in the subject or rationale. Highest score wins; first-listed file is
    the tiebreak."""
    if not files:
        return ""
    if len(files) == 1:
        return files[0]
    haystack = (subject + "\n" + rationale).lower()
    scores: list[tuple[int, int, str]] = []
    for i, path in enumerate(files):
        base = path.rsplit("/", 1)[-1].rsplit(".", 1)[0].lower()
        if not base or len(base) < 3:
            scores.append((0, -i, path))
            continue
        score = haystack.count(base)
        scores.append((score, -i, path))
    scores.sort(reverse=True)  # highest score, then lowest index
    return scores[0][2]


def _bucket_priors_ok(component: str, sub_component: str,
                       exclude_cve: str,
                       min_patterns: int = 2, min_cves: int = 5) -> bool:
    """Reject buckets too thin to provide meaningful priors. We measure
    after stripping the test CVE so the gating is fair."""
    bucket = load_brief(component, sub_component, exclude_cve)
    if not bucket:
        return False
    n_patterns = sum(len(c.get("patterns") or []) for c in bucket.get("clusters", []))
    n_cves = sum(len(c.get("cves") or []) for c in bucket.get("clusters", []))
    return n_patterns >= min_patterns and n_cves >= min_cves


def stratified_sample(conn, n: int, seed: int = 42,
                       enforce_priors: bool = True) -> list[dict]:
    """Pick ``n`` CVEs, max one per ``bulletin_component`` for diversity.
    Prefer recent (2024-06+), classified, ≥1 fix_commit, bucket size ≥3,
    and (when ``enforce_priors``) bucket has ≥2 patterns + ≥5 CVEs after
    holdout.

    For each CVE we pull every ``fix_commit`` row (typically 1-5 backports)
    and pick the most-promising primary file by lexical match against the
    fix subject + classifier rationale.
    """
    cve_rows = conn.execute(
        """SELECT c.cve_id, c.bulletin_component, c.sub_component,
                  c.first_seen_month, c.severity,
                  cc.vuln_type, cc.trigger_surface, cc.exploit_primitive,
                  cc.rationale
           FROM cve c
           JOIN cve_classification cc ON cc.cve_id = c.cve_id
           WHERE c.fix_state = 'confirmed'
             AND c.bulletin_component IS NOT NULL
             AND cc.vuln_type != 'unknown'
             AND c.first_seen_month >= '2024-06-01'
             AND EXISTS (SELECT 1 FROM fix_commit fc WHERE fc.cve_id = c.cve_id)
           ORDER BY c.first_seen_month DESC, c.cve_id"""
    ).fetchall()
    # Materialize fix_commits per CVE in one batch.
    cve_ids = [r["cve_id"] for r in cve_rows]
    commits_by_cve: dict[str, list] = {}
    if cve_ids:
        ph = ",".join(["?"] * len(cve_ids))
        for cr in conn.execute(
            f"""SELECT cve_id, project, commit_hash, subject, files_changed,
                       insertions, deletions
                FROM fix_commit WHERE cve_id IN ({ph})""", cve_ids
        ).fetchall():
            commits_by_cve.setdefault(cr["cve_id"], []).append(cr)

    # Compute bucket sizes for the ≥3-CVE filter.
    bucket_size: dict[tuple, int] = {}
    for r in cve_rows:
        key = (r["bulletin_component"], r["sub_component"] or "")
        bucket_size[key] = bucket_size.get(key, 0) + 1
    rows = [r for r in cve_rows
            if bucket_size.get((r["bulletin_component"], r["sub_component"] or ""), 0) >= 3]
    bucket_size: dict[tuple, int] = {}
    for r in rows:
        key = (r["bulletin_component"], r["sub_component"] or "")
        bucket_size[key] = bucket_size.get(key, 0) + 1
    rows = [r for r in rows
            if bucket_size.get((r["bulletin_component"], r["sub_component"] or ""), 0) >= 3]

    import random
    rng = random.Random(seed)
    rng.shuffle(rows)
    # Limit to one pick per (component, sub_component) so we don't sample
    # the same bucket multiple times. With n=18 and 53 buckets this still
    # yields broad coverage.
    seen_buckets: set[tuple[str, str]] = set()
    component_quota: dict[str, int] = {}
    MAX_PER_COMPONENT = 5
    picked: list[dict] = []
    skipped_thin = 0
    for r in rows:
        comp = r["bulletin_component"]
        sub = r["sub_component"] or ""
        bucket_key = (comp, sub)
        if bucket_key in seen_buckets:
            continue
        if component_quota.get(comp, 0) >= MAX_PER_COMPONENT:
            continue

        commits = commits_by_cve.get(r["cve_id"], [])
        if not commits:
            continue

        # Score every (commit, file) pair by lexical match with subject +
        # rationale, weighted slightly by commit insertion count.
        rationale = r["rationale"] or ""
        best: tuple = (-1, "", "", "", "", [])  # score, project, sha, subject, file, all_files
        for c in commits:
            try:
                files_in_commit = json.loads(c["files_changed"]) if c["files_changed"] else []
            except (TypeError, json.JSONDecodeError):
                files_in_commit = []
            if not files_in_commit:
                continue
            best_in_commit = _select_primary_file(files_in_commit,
                                                    c["subject"] or "", rationale)
            haystack = ((c["subject"] or "") + "\n" + rationale).lower()
            base = best_in_commit.rsplit("/", 1)[-1].rsplit(".", 1)[0].lower()
            score = haystack.count(base) if base else 0
            # Prefer non-test files: tests rarely contain the actual fix.
            if "/test/" in best_in_commit.lower() or best_in_commit.lower().endswith("test.java"):
                score -= 5
            if score > best[0]:
                best = (score, c["project"], c["commit_hash"],
                         c["subject"] or "", best_in_commit, files_in_commit)

        if best[0] < 0:
            continue
        if enforce_priors and not _bucket_priors_ok(comp, sub, r["cve_id"]):
            skipped_thin += 1
            continue
        seen_buckets.add(bucket_key)
        component_quota[comp] = component_quota.get(comp, 0) + 1
        picked.append({
            "cve_id": r["cve_id"],
            "component": comp,
            "sub_component": sub,
            "first_seen_month": r["first_seen_month"],
            "severity": r["severity"],
            "ground_truth": {
                "vuln_type": r["vuln_type"],
                "trigger_surface": r["trigger_surface"],
                "exploit_primitive": r["exploit_primitive"],
                "rationale": rationale,
            },
            "fix": {
                "project": best[1],
                "commit_hash": best[2],
                "subject": best[3],
                "files_changed": best[5],
                "primary_file": best[4],
            },
        })
        if len(picked) >= n:
            break
    if skipped_thin:
        log.info("skipped %d candidates with thin priors (<2 patterns or <5 CVEs)",
                 skipped_thin)
    return picked


# -------------------- pre-fix file fetch --------------------

def _codelinaro_parent_sha(project: str, sha: str,
                            client: httpx.Client) -> str | None:
    """Resolve a CodeLinaro commit's parent SHA via the GitLab API."""
    from urllib.parse import quote
    url = (f"https://git.codelinaro.org/api/v4/projects/{quote(project, safe='')}"
           f"/repository/commits/{sha}")
    try:
        resp = client.get(url)
    except httpx.HTTPError as e:
        log.warning("codelinaro API error: %s", e)
        return None
    if resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        return None
    parents = data.get("parent_ids") or []
    return parents[0] if parents else None


def fetch_prefix_file(project: str, sha: str, path: str) -> str | None:
    """Get the file content at the parent commit. Returns None on 404 /
    decode error. Caches under ``data/manifest_cache/prefix_files/``."""
    cache_root = Path("data") / "manifest_cache" / "prefix_files"
    safe_path = path.replace("/", "__")
    cache = cache_root / project.replace("/", "__") / sha[:12] / safe_path
    cache.parent.mkdir(parents=True, exist_ok=True)
    if cache.exists():
        return cache.read_text(errors="replace")

    try:
        with httpx.Client(timeout=30.0, follow_redirects=True,
                          headers={"User-Agent": USER_AGENT}) as client:
            if project.startswith("clo/"):
                # GitLab's /-/raw/ endpoint doesn't resolve ^/~1 ref expressions —
                # look up the parent SHA via API first.
                parent = _codelinaro_parent_sha(project, sha, client)
                if parent is None:
                    log.warning("could not resolve parent for %s/%s", project, sha[:12])
                    return None
                url = f"https://git.codelinaro.org/{project}/-/raw/{parent}/{path}"
                resp = client.get(url)
                if resp.status_code != 200:
                    log.warning("prefix fetch %s status=%d", url, resp.status_code)
                    return None
                text = resp.text
            else:
                url = f"https://android.googlesource.com/{project}/+/{sha}%5E/{path}?format=TEXT"
                resp = client.get(url)
                if resp.status_code != 200:
                    log.warning("prefix fetch %s status=%d", url, resp.status_code)
                    return None
                text = base64.b64decode(resp.text).decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        log.warning("prefix fetch failed for %s/%s/%s: %s", project, sha[:12], path, e)
        return None
    cache.write_text(text)
    return text


# -------------------- brief excerpt builder --------------------

def load_brief(component: str, sub_component: str, exclude_cve: str) -> dict:
    """Load the bucket JSON, strip out the test CVE from cves + exemplars."""
    slug_comp = _slug(component)
    slug_sub = _slug(sub_component) if sub_component else "_unspecified"
    path = PATTERNS_DIR / slug_comp / f"{slug_sub}.json"
    if not path.exists():
        return {}
    bucket = json.loads(path.read_text())

    # Strip the test CVE from each cluster.
    for cluster in bucket.get("clusters", []):
        cluster["cves"] = [c for c in cluster["cves"] if c["cve_id"] != exclude_cve]
        cluster["n"] = len(cluster["cves"])
        for p in cluster.get("patterns", []):
            p["exemplar_cves"] = [e for e in p.get("exemplar_cves", []) if e != exclude_cve]
        # Drop patterns whose exemplars all got removed.
        cluster["patterns"] = [p for p in cluster.get("patterns", []) if p["exemplar_cves"]]
    return bucket


def render_brief_excerpt(bucket: dict) -> str:
    """Compress the bucket JSON into a tight textual brief for the prompt:
    distribution, hot files, hot functions, then per-cluster patterns with
    one exemplar diff snippet each."""
    if not bucket:
        return ""
    L: list[str] = []
    add = L.append
    add(f"# Component: {bucket.get('component')} / {bucket.get('sub_component') or '(unspecified)'}")
    add(f"_{bucket.get('n_cves')} historical CVEs in this corpus._")
    add("")
    dist = bucket.get("distribution") or {}
    if dist.get("vuln_type"):
        add("## Vuln-type distribution")
        for vt, n in dist["vuln_type"][:6]:
            add(f"- `{vt}`: {n}")
        add("")
    hot_files = bucket.get("hot_files") or []
    if hot_files:
        add("## Hot files (touched by ≥2 historical fixes)")
        for path, n in hot_files[:10]:
            add(f"- `{path}` ({n})")
        add("")
    hot_funcs = bucket.get("hot_functions") or []
    if hot_funcs:
        add("## Hot functions")
        for fn, n in hot_funcs[:10]:
            add(f"- `{fn}` ({n})")
        add("")
    add("## Recurring patterns")
    for cluster in bucket.get("clusters", []):
        if not cluster.get("patterns"):
            continue
        add(f"### {cluster['vuln_type']} ({cluster['n']} CVEs)")
        for p in cluster["patterns"]:
            add(f"**{p['title']}** — {p['description']}")
            # Pull one exemplar diff snippet to ground the pattern.
            ex = next((c for c in cluster["cves"]
                       if c["cve_id"] in p.get("exemplar_cves", [])
                       and c.get("fix_commits") and c["fix_commits"][0].get("diff_snippet")),
                      None)
            if ex:
                add("Example fix:")
                add("```diff")
                add(ex["fix_commits"][0]["diff_snippet"][:800])
                add("```")
            add("")
    return "\n".join(L)


def _slug(s: str) -> str:
    import re
    return re.sub(r"[^A-Za-z0-9]+", "_", s.strip()).strip("_") or "_"


# -------------------- LLM hunt prompts --------------------

_BASE_INSTRUCTION = """\
You are auditing the following source file for security vulnerabilities.
Return strict JSON only:

{
  "findings": [
    {
      "title":       "short bug name (action phrase)",
      "function":    "function or method name where the bug is",
      "line_range":  "approximate line range, e.g. '142-160'",
      "description": "2-4 sentences describing the bug and how to trigger it",
      "vuln_type":   "one of: UAF, OOB-read, OOB-write, race, NPE, integer-overflow, integer-underflow, double-free, memory-leak, type-confusion, logic, auth-bypass, info-leak, input-validation, format-string, unchecked-return, sandbox-escape, code-exec, unknown",
      "matched_pattern": "title of the historical pattern this matches, or null",
      "confidence":  0.0-1.0
    }
  ]
}

Rules:
- Only report findings you can defend with concrete code evidence (line numbers,
  variable names). No hand-waving.
- If the file looks clean, return {"findings": []}.
- Aim for the top 1-3 issues, not exhaustive coverage.
"""


def _build_user_message(target_path: str, target_code: str, brief: str | None) -> str:
    parts: list[str] = []
    if brief:
        parts.append("# Historical bug patterns in this component (priors)")
        parts.append("")
        parts.append(brief)
        parts.append("")
        parts.append("---")
        parts.append("")
    parts.append(f"# Target file: `{target_path}`")
    parts.append("")
    parts.append("```")
    parts.append(target_code)
    parts.append("```")
    parts.append("")
    parts.append("---")
    parts.append("")
    parts.append("Respond with JSON only — no prose preamble, no markdown "
                 "headings. Begin your response with the literal character `{`.")
    return "\n".join(parts)


def call_llm(client, backend: str, model: str, system: str, user: str,
             max_tokens: int = 4000) -> str:
    """Direct API call — bypasses ff_llm wrappers so we can request a larger
    max_tokens than the default 1200 (audit responses can hit 1500+ when
    findings carry detailed descriptions)."""
    if backend == ff_llm.BACKEND_API:
        resp = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return "".join(b.text for b in resp.content if hasattr(b, "text"))
    if backend == ff_llm.BACKEND_OPENAI:
        return ff_llm._call_openai(client, system=system, user=user, model=model)
    if backend == ff_llm.BACKEND_KIMI:
        return ff_llm._call_kimi(client, system=system, user=user, model=model)
    return ""


def parse_findings(text: str) -> list[dict]:
    """Extract findings JSON from a possibly-preambled response.

    Strategy ordered by cost:
      1. Strip a leading ```json ... ``` fence if present.
      2. Pull the first ```json``` block from anywhere in the text.
      3. Find the first { ... } object that contains a "findings" key,
         counting braces to handle nested objects.
    """
    import re
    text = text.strip()

    # Case 1: clean fenced response.
    if text.startswith("```"):
        body = text.strip("`")
        if body.startswith("json"):
            body = body[4:]
        try:
            data = json.loads(body.strip())
            return data.get("findings") or []
        except json.JSONDecodeError:
            pass

    # Case 2: preambled with embedded ```json``` block.
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        try:
            data = json.loads(m.group(1))
            return data.get("findings") or []
        except json.JSONDecodeError:
            pass

    # Case 3: scan for the first {...} that parses and has "findings".
    start = 0
    while True:
        i = text.find("{", start)
        if i == -1:
            break
        depth = 0
        for j in range(i, len(text)):
            ch = text[j]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidate = text[i:j + 1]
                    try:
                        data = json.loads(candidate)
                    except json.JSONDecodeError:
                        break
                    if isinstance(data, dict) and "findings" in data:
                        return data.get("findings") or []
                    break
        start = i + 1

    log.warning("non-JSON response: %r", text[:200])
    return []


# -------------------- harness --------------------

def run_one(case: dict, model: str, client, backend: str) -> dict:
    project = case["fix"]["project"]
    sha = case["fix"]["commit_hash"]
    primary_file = case["fix"]["primary_file"]

    pre_text = fetch_prefix_file(project, sha, primary_file)
    if pre_text is None:
        log.warning("could not fetch pre-fix for %s", case["cve_id"])
        return {**case, "error": "prefix_fetch_failed"}
    if len(pre_text) > TARGET_FILE_MAX_BYTES:
        pre_text = pre_text[:TARGET_FILE_MAX_BYTES] + "\n[... truncated ...]"

    bucket = load_brief(case["component"], case["sub_component"],
                         exclude_cve=case["cve_id"])
    brief = render_brief_excerpt(bucket)

    user_with = _build_user_message(primary_file, pre_text, brief=brief)
    user_without = _build_user_message(primary_file, pre_text, brief=None)

    log.info("hunting %s (%s)", case["cve_id"], primary_file)
    t0 = time.time()
    text_with = call_llm(client, backend, model, _BASE_INSTRUCTION, user_with)
    t_with = time.time() - t0
    t0 = time.time()
    text_without = call_llm(client, backend, model, _BASE_INSTRUCTION, user_without)
    t_without = time.time() - t0

    return {
        **case,
        "primary_file_bytes": len(pre_text),
        "brief_bytes": len(brief),
        "with_corpus": {
            "elapsed_s": round(t_with, 2),
            "raw": text_with,
            "findings": parse_findings(text_with),
        },
        "without_corpus": {
            "elapsed_s": round(t_without, 2),
            "raw": text_without,
            "findings": parse_findings(text_without),
        },
    }


# -------------------- scoring + report --------------------

def auto_score(case: dict) -> dict:
    """Heuristic scoring: did the model surface a finding that names the
    same vuln_type and (loosely) the same function as the ground-truth fix
    subject? Manual review is still primary; this is just a quick signal.
    """
    gt_vt = case.get("ground_truth", {}).get("vuln_type", "")
    gt_subject = case.get("fix", {}).get("subject", "").lower()
    gt_files = set(case.get("fix", {}).get("files_changed", []))

    def score_run(run: dict) -> dict:
        findings = run.get("findings", [])
        match_vt = any(f.get("vuln_type") == gt_vt for f in findings)
        # Loose function match: any token from the fix subject appearing in a
        # finding's function field. Imperfect but good enough as a hint.
        subj_tokens = set(t for t in gt_subject.replace("_", " ").split()
                           if len(t) >= 4)
        match_loc = False
        for f in findings:
            fn = (f.get("function") or "").lower()
            if any(t in fn for t in subj_tokens):
                match_loc = True
                break
        return {
            "n_findings": len(findings),
            "match_vuln_type": match_vt,
            "match_location_hint": match_loc,
            "matched_pattern_present": any(f.get("matched_pattern")
                                            for f in findings),
        }

    return {
        "with_corpus": score_run(case.get("with_corpus", {})),
        "without_corpus": score_run(case.get("without_corpus", {})),
    }


def render_markdown(results: list[dict], out_path: Path) -> None:
    L: list[str] = []
    add = L.append
    add(f"# Corpus validation — {dt.datetime.now(dt.UTC).isoformat(timespec='seconds')}")
    add("")
    add(f"_{len(results)} CVEs picked across distinct components. "
         f"For each, the model ran twice: with the bucket brief as priors, "
         f"and without. Pre-fix file fetched at parent of the fix commit._")
    add("")

    add("## Summary")
    add("")
    add("| CVE | component | vuln_type | with-corpus n_findings (vt-match / loc-hint) | without-corpus n_findings (vt-match / loc-hint) |")
    add("|---|---|---|---|---|")
    for r in results:
        if "error" in r:
            add(f"| `{r['cve_id']}` | {r['component']} / {r['sub_component'] or '-'} "
                f"| _{r['error']}_ | — | — |")
            continue
        s = auto_score(r)
        sw = s["with_corpus"]
        so = s["without_corpus"]
        add(f"| `{r['cve_id']}` | {r['component']} / {r['sub_component'] or '-'} "
            f"| `{r['ground_truth']['vuln_type']}` "
            f"| {sw['n_findings']} ({'✓' if sw['match_vuln_type'] else '✗'} / {'✓' if sw['match_location_hint'] else '✗'}) "
            f"| {so['n_findings']} ({'✓' if so['match_vuln_type'] else '✗'} / {'✓' if so['match_location_hint'] else '✗'}) |")
    add("")

    add("## Detail per CVE")
    for r in results:
        add("")
        add(f"### {r['cve_id']} — {r['component']} / {r['sub_component'] or '-'}")
        add("")
        add(f"- **fix subject:** `{r['fix']['subject']}`")
        add(f"- **primary file:** `{r['fix']['primary_file']}`")
        add(f"- **ground-truth vuln_type:** `{r['ground_truth']['vuln_type']}`")
        add(f"- **ground-truth trigger_surface:** `{r['ground_truth']['trigger_surface']}`")
        add(f"- **rationale:** {r['ground_truth']['rationale']}")
        if "error" in r:
            add(f"- **error:** {r['error']}")
            continue
        add(f"- **with-corpus elapsed:** {r['with_corpus']['elapsed_s']}s, "
            f"brief: {r['brief_bytes']} bytes")
        add(f"- **without-corpus elapsed:** {r['without_corpus']['elapsed_s']}s")
        for label in ("with_corpus", "without_corpus"):
            add(f"")
            add(f"#### {label.replace('_', '-')} findings")
            findings = r[label].get("findings", [])
            if not findings:
                add("_(no findings or non-JSON response — see raw)_")
            for f in findings:
                add(f"- **{f.get('title', '?')}** "
                    f"(`{f.get('vuln_type', '?')}` "
                    f"@ `{f.get('function', '?')}`, "
                    f"conf={f.get('confidence', '-')})")
                if f.get("matched_pattern"):
                    add(f"  - matched pattern: _{f['matched_pattern']}_")
                if f.get("description"):
                    add(f"  - {f['description']}")
        add("")
    out_path.write_text("\n".join(L) + "\n")


# -------------------- main --------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=6)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--model", default=ff_llm.DEFAULT_MODEL)
    ap.add_argument("--db", default="data/absp.sqlite")
    ap.add_argument("--out-dir", type=Path, default=Path("reports") / "validation")
    args = ap.parse_args()

    conn = store.connect(args.db)
    cases = stratified_sample(conn, args.n, seed=args.seed)
    print(f"picked {len(cases)} CVEs:")
    for c in cases:
        print(f"  {c['cve_id']:<18} {c['component']} / {c['sub_component'] or '-':<28} "
              f"vt={c['ground_truth']['vuln_type']}")

    backend = ff_llm.detect_backend(args.model)
    if backend == ff_llm.BACKEND_NONE:
        print("no LLM backend available; aborting", file=sys.stderr)
        sys.exit(2)
    client = ff_llm._build_client(backend)

    results = []
    for i, case in enumerate(cases, 1):
        print(f"\n[{i}/{len(cases)}] {case['cve_id']}: hunting {case['fix']['primary_file']}")
        r = run_one(case, args.model, client, backend)
        results.append(r)
        if "error" in r:
            print(f"  ERROR: {r['error']}")
            continue
        s = auto_score(r)
        print(f"  with-corpus:    n={s['with_corpus']['n_findings']}, "
              f"vt-match={s['with_corpus']['match_vuln_type']}, "
              f"loc-hint={s['with_corpus']['match_location_hint']}")
        print(f"  without-corpus: n={s['without_corpus']['n_findings']}, "
              f"vt-match={s['without_corpus']['match_vuln_type']}, "
              f"loc-hint={s['without_corpus']['match_location_hint']}")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    ts = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    (args.out_dir / f"{ts}.json").write_text(json.dumps(
        {"ts": ts, "model": args.model, "results": results}, indent=2))
    render_markdown(results, args.out_dir / f"{ts}.md")
    print(f"\nwrote {args.out_dir / (ts + '.md')}")


if __name__ == "__main__":
    main()
