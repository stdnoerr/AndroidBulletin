"""LLM pattern extraction over per-(bucket, vuln_type) CVE clusters.

For each cluster of N≥3 CVEs sharing component + sub_component + vuln_type,
ask the LLM to extract 1-3 recurring CODE-SHAPE patterns. The output is a
list of ``{title, description, exemplar_cves}`` dicts that the renderer
embeds into the brief above the deterministic CVE rollup.
"""
from __future__ import annotations

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Iterable

from absp.fixfinder import llm as ff_llm
from absp.patterns.aggregate import Bucket, CVERow

log = logging.getLogger(__name__)

MIN_CLUSTER_SIZE = 3   # below this, patterns are anecdotal
MAX_CLUSTER_SIZE = 8   # subsample above this to keep prompts bounded
MAX_DIFF_CHARS = 1200  # per-CVE diff cap inside the prompt


_SYSTEM_PROMPT = """\
You are analyzing a cluster of Android CVEs that all classify the same way
(same component, sub_component, and vuln_type). Your job is to find recurring
CODE-SHAPE patterns — what the buggy code looked like, not what the
classification was.

Hard rules:
- Patterns must be code patterns, not vuln-type restatements. "Use-after-free"
  is the cluster label; the pattern is more like "deleting a listener while
  its callback is still queued on the looper".
- Cite concrete evidence from the diffs (function names, missing checks,
  data flows). No hand-waving.
- Each exemplar_cves entry MUST be a CVE-ID that appears in the input data.
- If the cluster is heterogeneous or you cannot find a real recurring pattern,
  return {"patterns": []}. Do not fabricate.

Output strict JSON only:
{
  "patterns": [
    {
      "title":         "4-8 word action phrase, lowercase, no period",
      "description":   "2-3 sentences citing concrete evidence",
      "exemplar_cves": ["CVE-XXXX-XXXX", "CVE-YYYY-YYYY"]
    }
  ]
}

Aim for 1-3 patterns. Return empty list rather than padding.
"""


def _key_diff(patch_text: str, *, max_chars: int = MAX_DIFF_CHARS) -> str:
    """Pull the most informative slice of a unified diff for the prompt.
    Strategy: skip mailbox headers (if any), keep the first hunk and any
    additional hunks until ``max_chars`` is reached. The first hunk is
    almost always where the fix lives; later hunks tend to be repetitive
    backports.
    """
    if not patch_text:
        return ""
    # Strip mailbox-style header up to the first 'diff --git' line.
    idx = patch_text.find("diff --git ")
    body = patch_text[idx:] if idx != -1 else patch_text
    return body[:max_chars]


def _build_user_message(bucket: Bucket, vuln_type: str,
                          cves: list[CVERow]) -> str:
    """Compose the prompt body. Loads cached patches lazily."""
    from absp.patterns.aggregate import _read_cached_patch
    patch_root = Path("data") / "manifest_cache" / "patches"
    cl_root = Path("data") / "manifest_cache" / "codelinaro"

    parts: list[str] = []
    parts.append(f"Component: {bucket.component}")
    parts.append(f"Sub-component: {bucket.sub_component or '(unspecified)'}")
    parts.append(f"Cluster vuln_type: {vuln_type}")
    parts.append(f"Cluster size: {len(cves)} CVE(s)")
    parts.append("")
    parts.append("CVEs in cluster (subject, classifier rationale, key diff slice):")
    parts.append("")
    for c in cves:
        parts.append(f"--- {c.cve_id} ---")
        parts.append(f"trigger_surface: {c.trigger_surface}")
        parts.append(f"exploit_primitive: {c.exploit_primitive}")
        if c.fix_subjects:
            parts.append(f"subject: {c.fix_subjects[0]}")
        if c.rationale:
            parts.append(f"rationale: {c.rationale}")
        # Pull the first available cached patch; backports are redundant.
        diff_snippet = ""
        for project, sha in zip(c.fix_projects, c.fix_hashes):
            text = _read_cached_patch(patch_root, cl_root, project, sha)
            if text:
                diff_snippet = _key_diff(text)
                break
        if diff_snippet:
            parts.append("diff:")
            parts.append(diff_snippet)
        parts.append("")
    return "\n".join(parts)


def _call_llm(client, backend: str, system: str, user: str, model: str) -> str:
    """Forwarder to ff_llm._call_*. Returns just the text for backward compat.
    Token usage is captured separately and recorded via triage_event for
    `absp cost` accounting."""
    if backend == ff_llm.BACKEND_API:
        text, in_t, out_t = ff_llm._call_api(client, system=system, user=user, model=model)
    elif backend == ff_llm.BACKEND_OPENAI:
        text, in_t, out_t = ff_llm._call_openai(client, system=system, user=user, model=model)
    elif backend == ff_llm.BACKEND_KIMI:
        text, in_t, out_t = ff_llm._call_kimi(client, system=system, user=user, model=model)
    elif backend == ff_llm.BACKEND_CLAUDE_CLI:
        text, in_t, out_t = ff_llm._call_claude_cli(system=system, user=user, model=model)
    else:
        return ""

    try:
        from absp.db import store
        conn = store.connect()
        store.record_triage_event(
            conn,
            action="llm-pattern-extract",
            model=model,
            tokens_in=in_t,
            tokens_out=out_t,
            extra={"backend": backend},
        )
    except Exception as e:
        log.debug("triage_event write failed in patterns: %s", e)

    return text


def _parse_response(text: str, valid_cve_ids: set[str]) -> list[dict]:
    import html
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        log.warning("pattern extract: non-JSON response: %r", text[:200])
        return []
    out: list[dict] = []
    for p in data.get("patterns", []) or []:
        title = html.unescape((p.get("title") or "").strip())
        desc = html.unescape((p.get("description") or "").strip())
        exemplars = [e for e in (p.get("exemplar_cves") or []) if e in valid_cve_ids]
        if title and desc:
            out.append({"title": title, "description": desc, "exemplar_cves": exemplars})
    return out


def extract_for_cluster(client, backend: str, model: str,
                         bucket: Bucket, vuln_type: str,
                         cves: list[CVERow]) -> list[dict]:
    """Run one LLM call for one (bucket, vuln_type) cluster."""
    if vuln_type == "unknown" or len(cves) < MIN_CLUSTER_SIZE:
        return []
    # Sort by classifier confidence so the prompt favors well-classified CVEs.
    sample = sorted(cves, key=lambda c: -c.confidence)[:MAX_CLUSTER_SIZE]
    user = _build_user_message(bucket, vuln_type, sample)
    valid = {c.cve_id for c in sample}
    try:
        text = _call_llm(client, backend, _SYSTEM_PROMPT, user, model)
    except Exception as e:  # noqa: BLE001
        log.warning("pattern extract failed for %s/%s/%s: %s",
                    bucket.component, bucket.sub_component, vuln_type, e)
        return []
    return _parse_response(text, valid)


def extract_all(buckets: Iterable[Bucket], *, model: str | None = None,
                 backend: str | None = None, concurrency: int = 2,
                 progress=None) -> dict[str, dict[str, list[dict]]]:
    """Run pattern extraction for every (bucket, vuln_type) cluster of size
    ≥ ``MIN_CLUSTER_SIZE``. Returns ``{bucket.slug: {vuln_type: [pattern, ...]}}``.

    ``progress`` is an optional callable(done, total, label) for CLI feedback.
    """
    model = model or ff_llm.DEFAULT_MODEL
    backend = backend or ff_llm.detect_backend(model)
    if backend == ff_llm.BACKEND_NONE:
        log.warning("no LLM backend available; skipping pattern extraction")
        return {}
    client = ff_llm._build_client(backend)

    # Build the work list.
    jobs: list[tuple[Bucket, str, list[CVERow]]] = []
    for b in buckets:
        for vt, cves in b.cves_by_vuln_type().items():
            if vt == "unknown" or len(cves) < MIN_CLUSTER_SIZE:
                continue
            jobs.append((b, vt, cves))
    total = len(jobs)
    log.info("pattern extract: %d clusters across %d buckets",
             total, len(set(j[0].slug for j in jobs)))

    out: dict[str, dict[str, list[dict]]] = {}
    done = 0
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        futures = {
            ex.submit(extract_for_cluster, client, backend, model, b, vt, cves):
                (b, vt) for (b, vt, cves) in jobs
        }
        for fut in as_completed(futures):
            b, vt = futures[fut]
            try:
                patterns = fut.result()
            except Exception as e:  # noqa: BLE001
                log.warning("cluster %s/%s failed: %s", b.slug, vt, e)
                patterns = []
            out.setdefault(b.slug, {})[vt] = patterns
            done += 1
            if progress is not None:
                progress(done, total, f"{b.slug}/{vt}")
    return out
