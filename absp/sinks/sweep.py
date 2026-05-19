"""Sink discovery sweep — Stage A semgrep + Stage B Sonnet classifier.

The sweep is parameterised on `sink_class` (PR4.5 multi-catalog pivot).
Each class has its own semgrep ruleset and classifier prompt:

    sink_class       rules file                       prompt file
    'file_uri'       rules-file-uri.yml               classifier_prompts/file_uri.md
    'state_mutation' rules-state-mutation.yml         classifier_prompts/state_mutation.md

Add a new class by registering a `SinkClassConfig` entry in
`SINK_CLASS_CONFIGS`.

Public entry points:
    sweep(aosp_path, aosp_tag, conn, *, sink_class, llm_client=None, dry_run=False)
        Full sweep for the given class.

    refresh(aosp_path, aosp_tag, conn, *, sink_class, llm_client=None)
        Incremental re-sweep of files whose sha256 changed.

    write_sinks_json(conn, out_path, *, sink_class)
        Mirror the sink rows of one class to JSON for CodeQL consumption.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable

from absp.db import store
from absp.sinks.java_scan import context_for_line, scan as java_scan, LineContext

log = logging.getLogger(__name__)

# Path scope inside the AOSP root. The catalog spans four trees:
#   - frameworks/base                  (frameworks-base/ legacy alias kept)
#   - packages/providers/*             (MediaProvider, DownloadProvider, ...)
#   - packages/modules/*               (Bluetooth, Permission, ...)
# Empirical sink count across all four at android-16.0.0_r4: 350-450 (the
# original brief's 80-250 ceiling was scoped to frameworks-base alone).
_SCOPED_GLOBS = (
    "frameworks-base/**/*.java",
    "frameworks/base/**/*.java",
    "packages/providers/**/*.java",
    "packages/modules/**/*.java",
)

# Per-call context window for the LLM classifier.
_CTX_LINES_BEFORE = 100
_CTX_LINES_AFTER = 100
_MAX_PROMPT_BODY_LOC = 200

_DEFAULT_MODEL = "claude-sonnet-4-6"

_TRUST_CHECKS = (
    "enforceCallingPermission",
    "checkCallingUriPermission",
    "clearCallingIdentity_block",
    "assertCallerIsOwnerRootOrVerifier",
    "hasSystemUid",
    "none_found",
    "other",
)

_CONTENT_PROVIDER_OPEN_METHODS = ("openFile", "openAssetFile", "openTypedAssetFile")


@dataclass
class SinkHit:
    """One raw semgrep result with enclosing context attached."""
    file: str               # AOSP-root-relative path
    abs_path: Path
    lineno: int             # 1-based line of the sink callsite
    sink_type: str          # one of store.SINK_TYPES
    function: str           # enclosing method name (or "<top-level>")
    enclosing_class: str | None
    enclosing_extends: list[str] = field(default_factory=list)
    context: LineContext | None = None


@dataclass
class SinkClassification:
    trust_check: str
    untrusted_params: list[str]
    confidence: str         # "low" | "medium" | "high"
    reasoning: str          # <= 30 words


# ---------------------------------------------------------------------------
# Stage A — semgrep driver
# ---------------------------------------------------------------------------

def _semgrep_bin() -> str:
    """Find the semgrep binary. Prefer the venv we control.

    sys.executable can be a symlink (e.g. .venv/bin/python → /usr/bin/python).
    Use the un-resolved parent so we land in .venv/bin, not /usr/bin.
    """
    here = Path(sys.executable).parent / "semgrep"
    if here.exists():
        return str(here)
    found = shutil.which("semgrep")
    if found:
        return found
    raise RuntimeError(
        "semgrep not found. Install with: "
        "/home/stdnoerr/VR/AndroidBulletin/.venv/bin/pip install semgrep"
    )


# ---------------------------------------------------------------------------
# Sink-class registry — per-class rules, classifier prompt, rule_id→type map.
# Adding a new sink class is: drop new rules.yml + prompt.md, register here.
# ---------------------------------------------------------------------------

_PKG_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class SinkClassConfig:
    name: str
    rules_file: Path
    prompt_file: Path
    rule_to_type: dict[str, str]


SINK_CLASS_CONFIGS: dict[str, SinkClassConfig] = {
    "file_uri": SinkClassConfig(
        name="file_uri",
        rules_file=_PKG_DIR / "rules-file-uri.yml",
        prompt_file=_PKG_DIR / "classifier_prompts" / "file_uri.md",
        rule_to_type={
            "sink-new-file-two-arg": "new_File",
            "sink-path-resolve": "path_resolve",
            "sink-paths-get": "paths_get",
            "sink-fileinputstream": "file_input_stream",
            "sink-pfd-open": "parcel_fd_open",
            "sink-cp-open-file": "content_provider_open_file",
        },
    ),
    "state_mutation": SinkClassConfig(
        name="state_mutation",
        rules_file=_PKG_DIR / "rules-state-mutation.yml",
        prompt_file=_PKG_DIR / "classifier_prompts" / "state_mutation.md",
        rule_to_type={
            "sink-appops-setmode": "appops_set_mode",
            "sink-settings-put": "settings_put",
            "sink-package-state-write": "package_state_write",
            "sink-notification-policy": "notification_policy_write",
            "sink-devicepolicy-write": "device_policy_write",
            "sink-runtime-perm": "runtime_perm_write",
        },
    ),
    "control_transfer": SinkClassConfig(
        name="control_transfer",
        rules_file=_PKG_DIR / "rules-control-transfer.yml",
        prompt_file=_PKG_DIR / "classifier_prompts" / "control_transfer.md",
        rule_to_type={
            "sink-input-transfer": "input_transfer",
            "sink-input-injection": "input_injection",
            "sink-activity-start-privileged": "activity_start",
            "sink-pending-intent-flags": "pending_intent_override",
            "sink-process-kill": "process_kill",
            "sink-user-switch": "user_switch",
            "sink-broadcast-as-user": "broadcast_as_user",
        },
    ),
}


def _config_for(sink_class: str) -> SinkClassConfig:
    if sink_class not in SINK_CLASS_CONFIGS:
        raise ValueError(
            f"unknown sink_class {sink_class!r} "
            f"(valid: {list(SINK_CLASS_CONFIGS)})"
        )
    return SINK_CLASS_CONFIGS[sink_class]


def _rules_path(sink_class: str = "file_uri") -> Path:
    return _config_for(sink_class).rules_file


def _prompt_text(sink_class: str) -> str:
    """Load the classifier system prompt for a sink class. Cached at
    import time would be nicer but the file is tiny and we sweep rarely."""
    cfg = _config_for(sink_class)
    return cfg.prompt_file.read_text()


def _sink_type_for_class(check_id: str, sink_class: str) -> str | None:
    cfg = _config_for(sink_class)
    for rule_id, sink_type in cfg.rule_to_type.items():
        if check_id.endswith(rule_id):
            return sink_type
    return None


def _files_to_scan(aosp_path: Path, only_files: list[Path] | None = None) -> list[Path]:
    if only_files is not None:
        return [p for p in only_files if p.suffix == ".java" and p.exists()]
    out: list[Path] = []
    for pattern in _SCOPED_GLOBS:
        out.extend(aosp_path.glob(pattern))
    # dedupe + sort for reproducibility
    return sorted(set(out))


def run_semgrep(
    aosp_path: Path,
    *,
    sink_class: str = "file_uri",
    only_files: list[Path] | None = None,
) -> list[dict]:
    """Run semgrep, return parsed `results` list. Splits the corpus into
    chunks so the CLI arg list doesn't blow past ARG_MAX on ~18k Java files.
    """
    bin_ = _semgrep_bin()
    rules = _rules_path(sink_class)
    files = _files_to_scan(aosp_path, only_files=only_files)
    if not files:
        log.warning("no Java files matched under %s", aosp_path)
        return []

    log.info("semgrep over %d java files", len(files))
    all_results: list[dict] = []
    # Chunk to ~500 files per invocation — keeps argv tame and lets us emit
    # progress.
    chunk_size = 500
    for i in range(0, len(files), chunk_size):
        chunk = files[i : i + chunk_size]
        cmd = [
            bin_, "scan",
            "--config", str(rules),
            "--json", "--quiet",
            "--no-git-ignore", "--metrics=off",
            "--timeout", "30",
            *[str(p) for p in chunk],
        ]
        log.debug("running semgrep on chunk %d/%d (%d files)",
                  i // chunk_size + 1, (len(files) + chunk_size - 1) // chunk_size, len(chunk))
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode not in (0, 1):  # 1 means findings; both fine
            log.warning("semgrep chunk exit=%d; stderr=%s",
                        proc.returncode, proc.stderr[:500])
            continue
        try:
            payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except json.JSONDecodeError as e:
            log.warning("semgrep JSON parse failed: %s", e)
            continue
        all_results.extend(payload.get("results") or [])
        log.info("  chunk %d: +%d results (total=%d)",
                 i // chunk_size + 1, len(payload.get("results") or []), len(all_results))
    return all_results


# ---------------------------------------------------------------------------
# Result → SinkHit (attach enclosing class/method)
# ---------------------------------------------------------------------------

def _aosp_relative(aosp_path: Path, p: Path) -> str:
    try:
        return str(p.resolve().relative_to(aosp_path.resolve()))
    except ValueError:
        return str(p)


def _is_exposed_context(ctx: LineContext) -> bool:
    """A sink is meaningfully on attack surface only when the enclosing
    class is exposed to untrusted callers. We approximate that with:
    - class extends *.Stub (AIDL binder interface), or
    - class extends ContentProvider (URI handling).
    """
    for ext in ctx.extends_chain():
        tail = ext.strip().split(".")[-1].split("<")[0].strip()
        if tail in ("Stub", "ContentProvider"):
            return True
    return False


def hits_from_results(
    aosp_path: Path,
    results: list[dict],
    *,
    sink_class: str = "file_uri",
) -> list[SinkHit]:
    """Resolve each semgrep result to a SinkHit with enclosing context. Skip
    test files (everything under a `tests/`, `test/`, or `androidTest/`
    directory) since those produce noise without being on attack surface.

    Attack-surface filter (PR3): keep only callsites whose enclosing
    class extends `*.Stub` or `ContentProvider`. Same for state_mutation
    — privileged state writes outside Stub/CP aren't called by untrusted
    clients.

    The synthetic `binder_stub_reaches_sink` summary row is emitted only
    for sink_class='file_uri'; PR4.5's state_mutation queries derive
    stub-reaches-sink directly from the DB.
    """
    # Group results by file to amortize the Java scan cost.
    by_file: dict[str, list[dict]] = {}
    for r in results:
        p = r.get("path")
        if not p:
            continue
        # Filter out tests.
        if any(seg in Path(p).parts for seg in ("tests", "test", "androidTest", "testing")):
            continue
        by_file.setdefault(p, []).append(r)

    hits: list[SinkHit] = []
    for abs_path_s, items in by_file.items():
        abs_path = Path(abs_path_s)
        try:
            text = abs_path.read_text(errors="replace")
        except OSError as e:
            log.debug("read failed: %s (%s)", abs_path, e)
            continue
        cmap = java_scan(text)
        rel = _aosp_relative(aosp_path, abs_path)
        for r in items:
            line = int(r.get("start", {}).get("line") or 0)
            if line <= 0:
                continue
            sink_type = (
                (r.get("extra") or {}).get("metadata", {}).get("sink_type")
                or _sink_type_for_class(r.get("check_id") or "", sink_class)
            )
            if not sink_type:
                continue
            # ContentProvider#openFile rules match the whole method body —
            # the report `start.line` is the method header. Keep it as-is;
            # the function name is the method itself.
            ctx = cmap.get(line)
            if ctx is None:
                # Try nearest line in the map (some pattern outputs report
                # the closing brace line).
                ctx = _nearest_ctx(cmap, line)
            # Attack-surface filter: only keep sinks where the enclosing
            # class is exposed to untrusted callers (Stub or ContentProvider
            # subclass). For content_provider_open_file the spec is "every
            # override" — base-class declarations don't qualify because the
            # base class doesn't extend ContentProvider, only subclasses do.
            if ctx is None or not _is_exposed_context(ctx):
                continue
            method_name = ctx.method.name if ctx and ctx.method else "<top-level>"
            # For openFile-style rules: the *method* IS the sink; if we
            # accidentally landed inside (e.g. semgrep reported start at
            # the method header), the enclosing-method snapshot may be one
            # frame back. Promote to the declared method name when known.
            if sink_type == "content_provider_open_file":
                meth = _open_method_name_at(text, line)
                if meth:
                    method_name = meth
            hits.append(SinkHit(
                file=rel,
                abs_path=abs_path,
                lineno=line,
                sink_type=sink_type,
                function=method_name,
                enclosing_class=ctx.enclosing_class_name() if ctx else None,
                enclosing_extends=ctx.extends_chain() if ctx else [],
                context=ctx,
            ))

    # Add binder-stub-reaches-sink summary rows ONLY for file_uri.
    # PR4.5's state_mutation queries derive stub-reaches-sink from the
    # DB at query time (see AttackSurface.qll::stubReachesUntrustedSink)
    # and don't need the summary catalog row.
    if sink_class != "file_uri":
        return hits

    extra: dict[tuple[str, str], SinkHit] = {}
    for h in hits:
        if not (h.context and h.context.is_in_binder_stub()):
            continue
        key = (h.file, h.function)
        if key in extra:
            continue
        extra[key] = SinkHit(
            file=h.file,
            abs_path=h.abs_path,
            lineno=(h.context.method.open_line if h.context and h.context.method else h.lineno),
            sink_type="binder_stub_reaches_sink",
            function=h.function,
            enclosing_class=h.enclosing_class,
            enclosing_extends=list(h.enclosing_extends),
            context=h.context,
        )
    hits.extend(extra.values())
    return hits


def _open_method_name_at(text: str, line: int) -> str | None:
    """For ContentProvider openFile/openAssetFile rules, the start line is
    the method header itself. Pull the name straight off the header."""
    lines = text.splitlines()
    if line < 1 or line > len(lines):
        return None
    span = "\n".join(lines[line - 1 : min(line + 4, len(lines))])
    m = re.search(r"\b(openFile|openAssetFile|openTypedAssetFile)\s*\(", span)
    return m.group(1) if m else None


def _nearest_ctx(cmap: dict[int, LineContext], line: int) -> LineContext | None:
    if not cmap:
        return None
    keys = sorted(cmap.keys())
    # Closest line ≤ target.
    lo, hi = 0, len(keys)
    while lo < hi:
        mid = (lo + hi) // 2
        if keys[mid] <= line:
            lo = mid + 1
        else:
            hi = mid
    idx = max(0, lo - 1)
    return cmap.get(keys[idx])


# ---------------------------------------------------------------------------
# Stage B — LLM trust-context classifier
#
# The prompt for the classifier is sink-class-specific and lives at
# `classifier_prompts/<sink_class>.md`. Loaded at classify() time.
# ---------------------------------------------------------------------------


def _extract_window(text: str, line: int, before: int = _CTX_LINES_BEFORE,
                    after: int = _CTX_LINES_AFTER) -> str:
    lines = text.splitlines()
    start = max(0, line - 1 - before)
    end = min(len(lines), line - 1 + after + 1)
    snippet = []
    for i, ln in enumerate(lines[start:end], start=start + 1):
        marker = ">>" if i == line else "  "
        snippet.append(f"{marker} {i:5d} | {ln}")
    return "\n".join(snippet)


def _trim_to_loc(snippet: str, max_loc: int) -> str:
    lines = snippet.splitlines()
    if len(lines) <= max_loc:
        return snippet
    # Keep equal slice on each side around the marker line.
    marker_idx = next((i for i, ln in enumerate(lines) if ln.startswith(">>")), len(lines) // 2)
    half = max_loc // 2
    start = max(0, marker_idx - half)
    end = min(len(lines), marker_idx + (max_loc - half))
    return "\n".join(lines[start:end])


def _build_classify_prompt(hit: SinkHit) -> str:
    snippet = _extract_window(hit.abs_path.read_text(errors="replace"), hit.lineno)
    snippet = _trim_to_loc(snippet, _MAX_PROMPT_BODY_LOC)
    parts = [
        f"Sink callsite: {hit.file}:{hit.lineno}",
        f"Sink type: {hit.sink_type}",
        f"Enclosing class: {hit.enclosing_class or '?'}",
        f"Enclosing method: {hit.function}",
    ]
    if hit.enclosing_extends:
        parts.append(f"Class extends: {hit.enclosing_extends}")
    parts.append("\nCode (>> marks the sink line):")
    parts.append("```java")
    parts.append(snippet)
    parts.append("```")
    parts.append("\nEmit JSON only.")
    return "\n".join(parts)


def _strip_fence(s: str) -> str:
    s = s.strip()
    if s.startswith("```"):
        nl = s.find("\n")
        s = s[nl + 1:] if nl != -1 else s[3:]
        if s.endswith("```"):
            s = s[:-3]
    return s.strip()


def classify(
    hit: SinkHit,
    *,
    sink_class: str = "file_uri",
    client=None,
    model: str = _DEFAULT_MODEL,
    conn=None,
) -> SinkClassification:
    """Stage B: call Sonnet with the sink's enclosing method, parse the JSON.
    The system prompt is sink-class-specific (PR4.5 multi-catalog pivot).
    On any parse/validation failure, return a low-confidence ``other`` row
    so the catalog still has the sink. Never raises into the caller."""
    if client is None:
        from absp.hunt.llm_proxy import LLMClient
        client = LLMClient(prefer="litellm", conn=conn)
    user = _build_classify_prompt(hit)
    system_prompt = _prompt_text(sink_class)
    try:
        resp = client.call(
            system=system_prompt,
            user=user,
            model=model,
            max_tokens=512,
            temperature=0.0,
            action=f"llm-sink-classify-{sink_class}",
        )
    except Exception as e:
        log.warning("classify transport failure on %s:%d (%s): %s",
                    hit.file, hit.lineno, type(e).__name__, str(e)[:200])
        return SinkClassification(
            trust_check="other",
            untrusted_params=[],
            confidence="low",
            reasoning=f"transport_error: {type(e).__name__}",
        )
    text = _strip_fence(resp.text)
    try:
        data = json.loads(text)
    except Exception as e:
        log.warning("classify JSON parse failed on %s:%d: %s",
                    hit.file, hit.lineno, e)
        return SinkClassification(
            trust_check="other",
            untrusted_params=[],
            confidence="low",
            reasoning=f"json_parse_error: {e}",
        )
    tc = str(data.get("trust_check", "other"))
    if tc not in _TRUST_CHECKS:
        tc = "other"
    up = data.get("untrusted_params") or []
    if not isinstance(up, list):
        up = []
    up = [str(x) for x in up if isinstance(x, (str, int))]
    conf = str(data.get("confidence", "low")).lower()
    if conf not in ("low", "medium", "high"):
        conf = "low"
    reasoning = str(data.get("reasoning", ""))[:300]
    return SinkClassification(
        trust_check=tc,
        untrusted_params=up,
        confidence=conf,
        reasoning=reasoning,
    )


# ---------------------------------------------------------------------------
# Top-level orchestration
# ---------------------------------------------------------------------------

def _file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


def sweep(
    aosp_path: Path,
    aosp_tag: str | None,
    conn,
    *,
    sink_class: str = "file_uri",
    llm_client=None,
    only_files: list[Path] | None = None,
    dry_run: bool = False,
) -> int:
    """Full sweep. Returns sink-row write count.

    sink_class selects which catalog this sweep populates. Each class has
    its own semgrep rules + classifier prompt (registered in
    SINK_CLASS_CONFIGS).

    only_files lets callers (refresh) scope the sweep to a known-stale set
    without re-running the entire semgrep pass.
    """
    _config_for(sink_class)  # validate
    aosp_path = Path(aosp_path).resolve()
    results = run_semgrep(aosp_path, sink_class=sink_class, only_files=only_files)
    log.info("[%s] semgrep raw results: %d", sink_class, len(results))
    hits = hits_from_results(aosp_path, results, sink_class=sink_class)
    log.info("[%s] post-filter hits: %d", sink_class, len(hits))
    if dry_run:
        from collections import Counter
        counts = Counter(h.sink_type for h in hits)
        log.info("dry-run breakdown by sink_type:")
        for stype, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            log.info("  %-30s %d", stype, n)
        if sink_class == "file_uri":
            # F1 ground-truth smoke (only meaningful for file_uri).
            for h in hits:
                if "PackageInstallerSession" in h.file and h.function == "requestChecksums":
                    log.info("F1 ground truth present: %s:%d (%s)",
                             h.file, h.lineno, h.sink_type)
                    break
        return len(hits)

    written = 0
    # Group by file so we can compute sha once and skip per-file LLM noise.
    by_file: dict[Path, list[SinkHit]] = {}
    for h in hits:
        by_file.setdefault(h.abs_path, []).append(h)

    for abs_path, file_hits in by_file.items():
        try:
            sha = _file_sha256(abs_path)
        except OSError:
            sha = None
        rel = _aosp_relative(aosp_path, abs_path)

        # Idempotency shortcut: skip the classifier when every existing
        # sink row for this file (in THIS sink_class) carries the same
        # sha as the file's current content AND we have a row for every
        # hit we're about to (re-)write.
        existing = [r for r in store.get_sinks_for_file(conn, rel)
                    if r["sink_class"] == sink_class]
        existing_keys = {(r["function"], r["lineno"], r["sink_type"]) for r in existing}
        existing_shas = {r["source_sha256"] for r in existing}
        hit_keys = {(h.function, h.lineno, h.sink_type) for h in file_hits}
        if (sha is not None and existing
                and existing_shas == {sha}
                and hit_keys.issubset(existing_keys)):
            log.debug("sweep cache-hit: %s [%s]", rel, sink_class)
            for r in existing:
                store.upsert_sink(
                    conn,
                    file=r["file"],
                    function=r["function"],
                    lineno=r["lineno"],
                    sink_type=r["sink_type"],
                    trust_check=r["trust_check"],
                    untrusted_params=json.loads(r["untrusted_params"] or "[]"),
                    confidence=r["confidence"],
                    reasoning=r["reasoning"],
                    aosp_tag=aosp_tag or r["aosp_tag"],
                    source_sha256=sha,
                    sink_class=sink_class,
                )
                written += 1
            continue

        for h in file_hits:
            cls = classify(h, sink_class=sink_class, client=llm_client, conn=conn)
            store.upsert_sink(
                conn,
                file=h.file,
                function=h.function,
                lineno=h.lineno,
                sink_type=h.sink_type,
                trust_check=cls.trust_check,
                untrusted_params=cls.untrusted_params,
                confidence=cls.confidence,
                reasoning=cls.reasoning,
                aosp_tag=aosp_tag,
                source_sha256=sha,
                sink_class=sink_class,
            )
            written += 1
    return written


def refresh(
    aosp_path: Path,
    aosp_tag: str | None,
    conn,
    *,
    sink_class: str = "file_uri",
    llm_client=None,
) -> int:
    """Re-classify sinks of the given class whose source file's sha256 changed."""
    _config_for(sink_class)
    aosp_path = Path(aosp_path).resolve()
    rows = store.iter_sinks_by_class(conn, sink_class)
    by_file: dict[str, list] = {}
    for r in rows:
        by_file.setdefault(r["file"], []).append(r)

    stale_paths: list[Path] = []
    for rel, rrows in by_file.items():
        abs_p = (aosp_path / rel).resolve()
        if not abs_p.exists():
            continue
        try:
            cur_sha = _file_sha256(abs_p)
        except OSError:
            continue
        prev_sha = rrows[0]["source_sha256"]
        if prev_sha != cur_sha:
            stale_paths.append(abs_p)

    if not stale_paths:
        log.info("[%s] refresh: no stale files", sink_class)
        return 0
    log.info("[%s] refresh: %d stale files", sink_class, len(stale_paths))
    for p in stale_paths:
        # Only drop rows of THIS sink_class so other catalogs aren't affected.
        rel = _aosp_relative(aosp_path, p)
        conn.execute(
            "DELETE FROM sink WHERE file = ? AND sink_class = ?",
            (rel, sink_class),
        )
    return sweep(aosp_path, aosp_tag, conn,
                 sink_class=sink_class, llm_client=llm_client,
                 only_files=stale_paths)


def write_sinks_json(conn, out_path: Path, *, sink_class: str = "file_uri") -> None:
    """Mirror the sink rows of one class to JSON for CodeQL consumption."""
    rows = store.iter_sinks_by_class(conn, sink_class)
    payload = {
        "schema_version": 1,
        "sink_class": sink_class,
        "generated_at": _now(),
        "sinks": [
            {
                "file": r["file"],
                "function": r["function"],
                "lineno": r["lineno"],
                "sink_class": r["sink_class"],
                "sink_type": r["sink_type"],
                "trust_check": r["trust_check"],
                "untrusted_params": json.loads(r["untrusted_params"] or "[]"),
                "confidence": r["confidence"],
                "reasoning": r["reasoning"],
                "aosp_tag": r["aosp_tag"],
            }
            for r in rows
        ],
    }
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=False))


def _now() -> str:
    import datetime as dt
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
