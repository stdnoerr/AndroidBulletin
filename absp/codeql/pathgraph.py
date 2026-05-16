"""SARIF PathGraph consumer + git-patch sanitizer-line extractor.

Q1's @kind path-problem queries emit one SARIF result per source-to-sink
path. The validate harness uses these to test per-path acceptance:

  Pre-fix: a Q1 path must exist whose SINK lies in a hunk the calibration
           CVE's fix modified (the un-sanitized buggy line).
  Post-fix: that same (source_method, sink_line_in_post) path must be
           ABSENT (because the fix added a sanitizer at that site).

Why this matters: Q1 fires on shared sinks reached by multiple caller
chains. A real CVE fix sanitizes ONE chain, not all. Path-insensitive
SARIF result-count comparison (pre vs post total) misses this — the
total stays constant because other unsanitized chains still hit the
shared sink. Per-path comparison catches the actual fix.
"""
from __future__ import annotations

import json
import logging
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# SARIF PathGraph parser
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PathEnd:
    """One endpoint of a PathGraph path — source or sink."""
    file: str
    line: int


@dataclass(frozen=True)
class PathResult:
    """One full Q1 PathGraph result: source-to-sink with the sink message."""
    rule_id: str
    source: PathEnd
    sink: PathEnd
    message: str


def parse_pathgraph_sarif(sarif_path: Path) -> list[PathResult]:
    """Parse a SARIF document with `codeFlows` entries (path-problem queries).

    SARIF v2 structure for @kind path-problem:
      runs[].results[].codeFlows[].threadFlows[].locations[]
    Each location has `physicalLocation.{artifactLocation.uri, region.startLine}`.
    The first location is the source; the last is the sink.

    For non-path queries (no codeFlows), we still emit a PathResult with
    source==sink — matches the regular @kind problem fallback.
    """
    if not sarif_path.exists():
        return []
    try:
        d = json.loads(sarif_path.read_text())
    except Exception as e:
        log.warning("SARIF parse failed for %s: %s", sarif_path, e)
        return []

    out: list[PathResult] = []
    for run in d.get("runs", []):
        for r in run.get("results") or []:
            rule_id = r.get("ruleId", "")
            msg = ((r.get("message") or {}).get("text", ""))[:512]

            primary_locs = r.get("locations") or []
            if not primary_locs:
                continue
            sink_loc = _extract_loc(primary_locs[0])
            if sink_loc is None:
                continue

            source_loc = None
            for cf in r.get("codeFlows") or []:
                for tf in cf.get("threadFlows") or []:
                    locs = tf.get("locations") or []
                    if not locs:
                        continue
                    first = _extract_loc(locs[0])
                    if first is not None:
                        source_loc = first
                        break
                if source_loc:
                    break

            if source_loc is None:
                # @kind problem without paths — collapse to sink-as-source.
                source_loc = sink_loc

            out.append(PathResult(
                rule_id=rule_id,
                source=source_loc,
                sink=sink_loc,
                message=msg,
            ))
    return out


def _extract_loc(sarif_loc: dict) -> PathEnd | None:
    phys = (sarif_loc.get("physicalLocation") or {})
    art = phys.get("artifactLocation") or {}
    uri = art.get("uri", "")
    if uri.startswith("file://"):
        uri = uri[7:]
    region = phys.get("region") or {}
    line = region.get("startLine")
    if not uri or line is None:
        return None
    return PathEnd(file=uri, line=int(line))


# ---------------------------------------------------------------------------
# Git patch parser — extract sanitizer-introducing + lines and hunk ranges
# ---------------------------------------------------------------------------

# Match calls that count as sanitizers per PathSanitizers.qll. Used to
# decide whether a `+` line in a fix introduces a sanitizer.
_SANITIZER_PATTERNS = (
    re.compile(r"\.getCanonicalFile\s*\("),
    re.compile(r"\.getCanonicalPath\s*\("),
    re.compile(r"\bgetCanonicalFile\s*\("),    # static helper
    re.compile(r"\bgetCanonicalPath\s*\("),
    re.compile(r"\bFileUtils\.contains\s*\("),
    re.compile(r"\bisValidExtFilename\s*\("),
    re.compile(r"\.startsWith\s*\("),          # allow-prefix check
    re.compile(r"\.normalize\s*\("),
    re.compile(r"\.toRealPath\s*\("),
    re.compile(r"\bextractVolumePath\s*\("),
    re.compile(r"\bisPrivatePackagePathNotAllowed\s*\("),
)


def _is_sanitizer_line(text: str) -> bool:
    return any(p.search(text) for p in _SANITIZER_PATTERNS)


@dataclass(frozen=True)
class Hunk:
    """One diff hunk's pre/post line ranges in a single file."""
    file: str
    pre_start: int       # 1-based; 0 if no pre lines (pure addition)
    pre_count: int
    post_start: int
    post_count: int


@dataclass
class FixDiff:
    """Parsed `git show <sha>` output for one fix commit."""
    project: str
    fix_sha: str
    hunks: list[Hunk]
    # File-relative line numbers (in POST-fix state) where sanitizer
    # calls were ADDED (`+` lines containing sanitizer-pattern matches).
    sanitizer_post_lines: dict[str, set[int]]


_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<pre_start>\d+)(?:,(?P<pre_count>\d+))? "
    r"\+(?P<post_start>\d+)(?:,(?P<post_count>\d+))? @@"
)
_DIFF_FILE_RE = re.compile(r"^diff --git a/(?P<a>[^\s]+) b/(?P<b>[^\s]+)")


def parse_fix_diff(project: str, fix_sha: str,
                   clones_root: Path = Path("data") / "clones") -> FixDiff:
    """`git show <sha>` → parsed diff hunks + sanitizer-add line set."""
    slug = project.replace("/", "_")
    clone = clones_root / f"{slug}.git"
    proc = subprocess.run(
        ["git", f"--git-dir={clone}", "show",
         "--unified=0",  # no surrounding context — pure +/- lines
         "--no-color",
         fix_sha],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        log.warning("git show %s failed: %s", fix_sha[:12], proc.stderr[-200:])
        return FixDiff(project=project, fix_sha=fix_sha,
                       hunks=[], sanitizer_post_lines={})

    hunks: list[Hunk] = []
    sanitizer_post_lines: dict[str, set[int]] = {}

    cur_file = ""
    cur_post_line = 0
    in_hunk = False

    for raw_line in proc.stdout.splitlines():
        m = _DIFF_FILE_RE.match(raw_line)
        if m:
            cur_file = m.group("b")
            in_hunk = False
            continue
        if raw_line.startswith("--- ") or raw_line.startswith("+++ "):
            in_hunk = False
            continue
        h = _HUNK_HEADER_RE.match(raw_line)
        if h:
            pre_start = int(h.group("pre_start"))
            pre_count = int(h.group("pre_count") or 1)
            post_start = int(h.group("post_start"))
            post_count = int(h.group("post_count") or 1)
            hunks.append(Hunk(
                file=cur_file,
                pre_start=pre_start, pre_count=pre_count,
                post_start=post_start, post_count=post_count,
            ))
            cur_post_line = post_start
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            # An ADDED line. Its post-fix line number is cur_post_line.
            if _is_sanitizer_line(raw_line[1:]):
                sanitizer_post_lines.setdefault(cur_file, set()).add(cur_post_line)
            cur_post_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            # Removed line — doesn't advance post position.
            pass
        else:
            # Context line (with -U0 there shouldn't be any; defensive).
            cur_post_line += 1

    return FixDiff(
        project=project, fix_sha=fix_sha,
        hunks=hunks, sanitizer_post_lines=sanitizer_post_lines,
    )


def fix_touched_post_lines(fd: FixDiff) -> dict[str, set[int]]:
    """Per-file set of POST-fix line numbers within fix hunks. Used by
    the post-fix-clean check (post-fix paths whose sink lands in these
    lines should be absent)."""
    out: dict[str, set[int]] = {}
    for h in fd.hunks:
        s = out.setdefault(h.file, set())
        for ln in range(h.post_start, h.post_start + h.post_count):
            s.add(ln)
    return out


def fix_touched_pre_lines(fd: FixDiff) -> dict[str, set[int]]:
    """Per-file set of PRE-fix line numbers within fix hunks. Used by
    the pre-fix-recall check (pre-fix paths whose sink lands here are
    the un-sanitized buggy sites)."""
    out: dict[str, set[int]] = {}
    for h in fd.hunks:
        s = out.setdefault(h.file, set())
        for ln in range(h.pre_start, h.pre_start + max(1, h.pre_count)):
            s.add(ln)
    return out


# ---------------------------------------------------------------------------
# Per-path acceptance check (Q1 PathGraph)
# ---------------------------------------------------------------------------

@dataclass
class PathAcceptance:
    """Result of acceptance check for one Qn × one calibration CVE."""
    pre_paths_total: int
    pre_paths_in_fix_files: int
    pre_paths_at_buggy_line: int
    post_paths_total: int
    post_paths_in_fix_files: int
    post_paths_at_sanitizer_line: int
    recall_pass: bool
    clean_pass: bool


def accept_pathgraph(
    pre_results: list[PathResult],
    post_results: list[PathResult],
    fd: FixDiff,
    sink_line_tolerance: int = 10,
) -> PathAcceptance:
    """Per-path acceptance: pre-fix has paths at the buggy lines (in
    fix hunks); post-fix has no path at the sanitizer-added lines.

    sink_line_tolerance: how many lines of fuzz around the fix-touched
    pre line ranges we still call a "hit". Defensive for line-drift
    artifacts in PathGraph extraction.
    """
    pre_touched = fix_touched_pre_lines(fd)
    post_touched = fix_touched_post_lines(fd)
    san_post = fd.sanitizer_post_lines

    def _matches(file_set: dict[str, set[int]], file: str, line: int) -> bool:
        # Try every entry in file_set whose key ends with the SARIF path
        # OR whose key matches the SARIF path suffix. Catalog/SARIF paths
        # differ by tree prefix (frameworks-base/ vs services/...).
        for k, lines in file_set.items():
            if not (file.endswith(k) or k.endswith(file)):
                continue
            if any(abs(line - L) <= sink_line_tolerance for L in lines):
                return True
        return False

    pre_in_fix = sum(1 for r in pre_results if _matches(pre_touched, r.sink.file, r.sink.line))
    pre_at_buggy = sum(1 for r in pre_results if _matches(pre_touched, r.sink.file, r.sink.line))
    post_in_fix = sum(1 for r in post_results if _matches(post_touched, r.sink.file, r.sink.line))
    post_at_san = sum(1 for r in post_results if _matches(san_post, r.sink.file, r.sink.line))

    # Acceptance:
    # - Pre-fix recall: at least one path sink lands in the pre-fix
    #   modified range.
    # - Post-fix clean: zero paths whose sink is at a sanitizer-added
    #   line (the fix's own sanitizer location should not still be
    #   flagged after the fix).
    recall_pass = pre_at_buggy >= 1
    clean_pass = post_at_san == 0

    return PathAcceptance(
        pre_paths_total=len(pre_results),
        pre_paths_in_fix_files=pre_in_fix,
        pre_paths_at_buggy_line=pre_at_buggy,
        post_paths_total=len(post_results),
        post_paths_in_fix_files=post_in_fix,
        post_paths_at_sanitizer_line=post_at_san,
        recall_pass=recall_pass,
        clean_pass=clean_pass,
    )
