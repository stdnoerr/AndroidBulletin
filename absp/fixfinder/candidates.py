"""Generate candidate fix commits for ``pending`` CVEs by walking public
security-release branches for matching ``Bug:`` trailers and CVE IDs.

Generalizes the recovery pass in ``absp/resolve/recover.py`` to cover every
``pending`` CVE that has at least one buganizer ID, not just the URL-404 case.

The walker visits each ``(project, branch)`` once and matches every commit
against the *full set* of pending bug IDs and CVE IDs at the same time, so the
total Gitiles cost scales with the search universe size, not the CVE count.
"""
from __future__ import annotations

import logging
import re
import sqlite3
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Iterable

import httpx

from absp.resolve import git_local
from absp.resolve.gitiles import USER_AGENT, _normalize_time, _strip_xssi
from absp.resolve.manifest import COMPONENT_PROJECTS, SearchSpec, search_set
from absp.resolve.ratelimit import gitiles_default as _gitiles_rl

DEFAULT_CONCURRENCY = 4   # Gitiles starts 429ing aggressively above ~6 parallel
RETRY_429_ATTEMPTS = 4    # exponential backoff: 1s, 2s, 4s, 8s

log = logging.getLogger(__name__)

PAGE_SIZE = 500
MAX_COMMITS_PER_BRANCH = 20000  # safety bound; adaptive-depth (CVE year - 6 months) is the real stop signal

_BUG_TRAILER_RE = re.compile(r"^\s*Bug:\s*([\d,\s]+)\s*$", re.MULTILINE)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# Speculative-tier subject keywords — words that frequently appear in the
# subject lines of security fix commits but also in many false positives.
# Used only with --llm-compare / explicit speculative mode where the LLM does
# the final filtering.
_SPEC_KEYWORDS = re.compile(
    r"\b(?:security|sanitize|sanitise|validate|prevent|harden|"
    r"OOB|UAF|use[- ]?after[- ]?free|out[- ]of[- ]bounds|overflow|underflow|"
    r"race|TOCTOU|null[- ]?(?:deref|pointer|check)|memleak|leak|"
    r"permission|access[- ]?control|spoof|injection|bypass|"
    r"CVE-\d{4}-\d{4,7})\b",
    re.IGNORECASE,
)

# Speculative date window. The fix can land anywhere between the CVE's
# assignment year and the bulletin date — sometimes years apart (a CVE filed in
# 2023 may not appear in a bulletin until 2025). We use the CVE id year as a
# hard lower bound, capped at ``MAX_WINDOW_DAYS_BEFORE`` so very old CVEs don't
# blow up the search.
SPECULATIVE_WINDOW_DAYS_AFTER = 60        # post-bulletin commits are usually amendments/follow-ups
MAX_WINDOW_DAYS_BEFORE = 365 * 3          # cap at 3 years even when CVE id is older


@dataclass(slots=True)
class PendingCVE:
    cve_id: str
    bulletin_component: str
    affected_versions: list[str] | None
    bulletin_month: str
    bug_ids: list[str]


@dataclass(slots=True)
class Candidate:
    cve_id: str
    project: str
    branch: str
    commit_hash: str
    subject: str
    author_date: str
    bug_trailer: str | None
    match_reason: str          # 'bug-trailer' | 'cve-in-message'
    raw_message: str           # full commit message, kept for ranker / LLM


def list_pending(conn: sqlite3.Connection) -> list[PendingCVE]:
    """Pending CVEs with at least one buganizer ID + a recognized component."""
    rows = conn.execute(
        """SELECT c.cve_id, c.bulletin_component, c.affected_versions, c.first_seen_month,
                  GROUP_CONCAT(DISTINCT cr.buganizer_id) AS bugs
           FROM cve c JOIN cve_reference cr ON cr.cve_id = c.cve_id
           WHERE c.fix_state = 'pending'
             AND cr.buganizer_id IS NOT NULL
           GROUP BY c.cve_id"""
    ).fetchall()
    out: list[PendingCVE] = []
    import json as _json
    for r in rows:
        comp = r["bulletin_component"] or ""
        if comp not in COMPONENT_PROJECTS:
            continue
        bugs = sorted({b for b in (r["bugs"] or "").split(",") if b})
        if not bugs:
            continue
        try:
            versions = _json.loads(r["affected_versions"]) if r["affected_versions"] else None
        except (TypeError, _json.JSONDecodeError):
            versions = None
        out.append(PendingCVE(
            cve_id=r["cve_id"],
            bulletin_component=comp,
            affected_versions=versions,
            bulletin_month=r["first_seen_month"],
            bug_ids=bugs,
        ))
    return out


def aggregate_search_specs(pending: Iterable[PendingCVE],
                            conn: sqlite3.Connection | None = None
                            ) -> dict[SearchSpec, list[PendingCVE]]:
    """Build the union of (project, branch) pairs across all pending CVEs.
    Each pair maps back to the CVEs that asked for it, so a single log walk
    can match against all of their bug/CVE IDs in one pass.

    When ``conn`` is supplied, ``search_set`` augments the curated project list
    with corpus-discovered projects for the same bulletin_component.
    """
    spec_to_cves: dict[SearchSpec, list[PendingCVE]] = defaultdict(list)
    for p in pending:
        for spec in search_set(
            bulletin_component=p.bulletin_component,
            affected_versions=p.affected_versions,
            bulletin_month=p.bulletin_month,
            conn=conn,
        ):
            spec_to_cves[spec].append(p)
    return spec_to_cves


def find_candidates(
    conn: sqlite3.Connection,
    *,
    pending: list[PendingCVE] | None = None,
    max_commits_per_branch: int = MAX_COMMITS_PER_BRANCH,
    speculative: bool = False,
    speculative_per_cve: int = 6,
    unfiltered: bool = False,
    rank_by_similarity: bool = True,
    concurrency: int = DEFAULT_CONCURRENCY,
) -> list[Candidate]:
    """Walk public Gitiles branches for candidate fix commits.

    Modes:
    - **Strict** (default): emit only commits with a ``Bug:`` trailer matching
      the CVE's buganizer ID, or with the CVE ID in the commit message. These
      reach the deterministic ranker and auto-confirm at confidence ≥0.9.
    - **Speculative** (``speculative=True``): in addition to strict matches,
      emit commits whose subject hits security-relevant keywords AND whose
      author date is within the CVE's bulletin window. Capped at
      ``speculative_per_cve`` per CVE per branch. ``match_reason='subject-keyword'``.
    - **Unfiltered** (``unfiltered=True``, requires ``speculative=True``):
      drop the subject-keyword filter entirely — emit *every* commit in the
      bulletin date window, capped per CVE. Used to let the LLM judge without
      any pre-filtering. ``match_reason='date-window'``. Significantly more
      tokens; intended for explicit audits, not routine runs.
    """
    pending = pending if pending is not None else list_pending(conn)
    if not pending:
        return []
    spec_map = aggregate_search_specs(pending, conn=conn)
    log.info("fix-finder: %d CVEs, %d (project,branch) pairs to walk%s",
             len(pending), len(spec_map),
             " (speculative)" if speculative else "")

    # When the similarity ranker is on, we walk WITHOUT a per-CVE cap so that
    # ranking can pick the most-relevant subset post-walk. The strict matches
    # (bug-trailer / cve-in-message) are always kept regardless.
    walk_cap = 9999 if (speculative and rank_by_similarity) else speculative_per_cve

    # Split spec_map by backend: locally-cloned projects skip the Gitiles
    # walker entirely (one ``git log --all --grep`` query covers every branch),
    # remaining projects fall back to the existing per-spec Gitiles walker.
    local_projects: dict[str, dict[str, PendingCVE]] = defaultdict(dict)
    gitiles_specs: list[tuple[SearchSpec, dict[str, list[PendingCVE]], dict[str, PendingCVE]]] = []
    for spec, cves in spec_map.items():
        if git_local.is_cloned(spec.project):
            for c in cves:
                local_projects[spec.project][c.cve_id] = c
        else:
            bug_to_cves: dict[str, list[PendingCVE]] = defaultdict(list)
            cve_by_id: dict[str, PendingCVE] = {}
            for c in cves:
                cve_by_id[c.cve_id] = c
                for b in c.bug_ids:
                    bug_to_cves[b].append(c)
            gitiles_specs.append((spec, bug_to_cves, cve_by_id))

    log.info("fix-finder split: %d projects local, %d Gitiles specs",
             len(local_projects), len(gitiles_specs))
    candidates: list[Candidate] = []

    # ---- Local-clone backend ----
    # ``git log --grep`` is single-digit-second fast; sequential is fine.
    for project, cve_by_id in local_projects.items():
        try:
            local_cands = _search_local_project(project, cve_by_id, speculative, unfiltered)
            candidates.extend(local_cands)
        except Exception as e:  # noqa: BLE001
            log.warning("local search failed for %s: %s", project, e)

    # ---- Gitiles fallback ----
    if gitiles_specs:
        with httpx.Client(timeout=30.0, follow_redirects=True,
                           headers={"User-Agent": USER_AGENT}, http2=False) as client:
            with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
                futures = {
                    ex.submit(
                        _walk_and_match_one,
                        client, spec, bug_to_cves, cve_by_id,
                        max_commits_per_branch, speculative, walk_cap, unfiltered,
                    ): (spec, len(cve_by_id))
                    for spec, bug_to_cves, cve_by_id in gitiles_specs
                }
                for fut in as_completed(futures):
                    spec, n_cves = futures[fut]
                    try:
                        chunk = fut.result()
                    except Exception as e:  # noqa: BLE001
                        log.warning("walk failed for %s @ %s: %s", spec.project, spec.branch, e)
                        continue
                    candidates.extend(chunk)

    if speculative and rank_by_similarity:
        candidates = _rerank_speculative_by_similarity(
            conn, candidates, pending=pending, keep_per_cve=speculative_per_cve,
        )
    return candidates


def _get_with_429_retry(client: httpx.Client, url: str, *, project: str, branch: str,
                          page: int) -> httpx.Response | None:
    """Wrap ``client.get`` with token-bucket rate-limiting + exponential-backoff retry on HTTP 429.

    The rate limiter (default 5 req/s) is the primary defense — token-bucket
    smoothing means Gitiles rarely sees a burst large enough to 429 us. The
    retry path remains for the occasional transient 429 from upstream load.

    Returns ``None`` if the request couldn't be issued (transport error) or all
    retries hit 429.
    """
    import time
    rl = _gitiles_rl()
    delay = 1.0
    for attempt in range(RETRY_429_ATTEMPTS):
        rl.acquire()  # block until a token is available
        try:
            resp = client.get(url)
        except httpx.HTTPError as e:
            log.warning("walk transport error for %s @ %s page %d: %s", project, branch, page, e)
            return None
        if resp.status_code != 429:
            return resp
        retry_after = resp.headers.get("Retry-After")
        sleep_for = float(retry_after) if (retry_after and retry_after.isdigit()) else delay
        log.info("429 backoff %s @ %s page %d attempt %d/%d (sleeping %.1fs)",
                 project, branch, page, attempt + 1, RETRY_429_ATTEMPTS, sleep_for)
        time.sleep(sleep_for)
        delay *= 2
    log.warning("walk gave up after %d 429s for %s @ %s page %d",
                RETRY_429_ATTEMPTS, project, branch, page)
    return resp  # final 429, surface it


def _search_local_project(project: str, cve_by_id: dict[str, "PendingCVE"],
                            speculative: bool, unfiltered: bool) -> list[Candidate]:
    """Use the local clone to satisfy all CVE queries against this project.

    Replaces the Gitiles walker for cloned projects: ``git log --all --grep``
    runs against every branch in one shot, no rate limits, no walk-depth cap.
    Strict matches (Bug:-trailer + CVE-id-in-message) ALWAYS run; speculative
    runs only when requested.
    """
    out: list[Candidate] = []
    seen_keys: set[tuple[str, str]] = set()

    def _emit(cve_id: str, sha: str, *, subject: str, msg: str, author_t: str,
              bug: str | None, reason: str) -> None:
        key = (cve_id, sha)
        if key in seen_keys:
            return
        seen_keys.add(key)
        out.append(Candidate(
            cve_id=cve_id, project=project, branch="*",
            commit_hash=sha, subject=subject, author_date=author_t,
            bug_trailer=bug, match_reason=reason, raw_message=msg,
        ))

    # 1) Bug:-trailer matches: one git query per (project, bug_id).
    for cve_id, cve_obj in cve_by_id.items():
        for bug in cve_obj.bug_ids:
            for hit in git_local.search_bug_trailer(project, bug):
                _emit(cve_id, hit.commit_hash,
                      subject=hit.subject, msg=hit.message, author_t=hit.author_date,
                      bug=hit.bug_trailer, reason="bug-trailer")

    # 2) CVE-id-in-message: one git query per CVE.
    for cve_id in cve_by_id.keys():
        for hit in git_local.search_cve_in_message(project, cve_id):
            _emit(cve_id, hit.commit_hash,
                  subject=hit.subject, msg=hit.message, author_t=hit.author_date,
                  bug=hit.bug_trailer, reason="cve-in-message")

    # 3) Speculative: per-CVE date-window query (and optional keyword filter).
    if speculative:
        keyword = None if unfiltered else _LOCAL_SPEC_KEYWORDS_RE
        for cve_id, cve_obj in cve_by_id.items():
            since, until = _local_window(cve_obj)
            if since is None:
                continue
            try:
                hits = git_local.search_speculative(
                    project, since_date=since, until_date=until,
                    keyword_pattern=keyword, max_results=200,
                )
            except Exception as e:  # noqa: BLE001
                log.debug("local speculative search failed: %s/%s: %s", project, cve_id, e)
                continue
            for hit in hits:
                _emit(cve_id, hit.commit_hash,
                      subject=hit.subject, msg=hit.message, author_t=hit.author_date,
                      bug=hit.bug_trailer,
                      reason="date-window" if unfiltered else "subject-keyword")
    return out


# POSIX ERE pattern for `git log -E --grep` (subject keyword filter, speculative tier).
_LOCAL_SPEC_KEYWORDS_RE = (
    r"\b(security|sanitize|sanitise|validate|prevent|harden|"
    r"OOB|UAF|use[- ]?after[- ]?free|out[- ]of[- ]bounds|overflow|underflow|"
    r"race|TOCTOU|null[- ]?(deref|pointer|check)|memleak|leak|"
    r"permission|access[- ]?control|spoof|injection|bypass|"
    r"CVE-[0-9]{4}-[0-9]{4,7})\b"
)


def _local_window(cve_obj: "PendingCVE") -> tuple[str | None, str | None]:
    """Compute (since, until) ISO dates for the speculative window. Mirrors the
    Gitiles walker's _in_window logic but emits dates for git's --since/--until.
    """
    import datetime as _dt
    try:
        bm = _dt.date.fromisoformat(cve_obj.bulletin_month)
    except ValueError:
        return None, None
    upper = bm + _dt.timedelta(days=SPECULATIVE_WINDOW_DAYS_AFTER)
    cap_lower = bm - _dt.timedelta(days=MAX_WINDOW_DAYS_BEFORE)
    m = _CVE_YEAR_RE.match(cve_obj.cve_id)
    if m:
        cve_year_start = _dt.date(int(m.group(1)), 1, 1)
        lower = max(cve_year_start, cap_lower)
    else:
        lower = cap_lower
    return lower.isoformat(), upper.isoformat()


def _walk_and_match_one(
    client: httpx.Client,
    spec: SearchSpec,
    bug_to_cves: dict[str, list[PendingCVE]],
    cve_by_id: dict[str, PendingCVE],
    max_commits: int,
    speculative: bool,
    speculative_per_cve: int,
    unfiltered: bool,
) -> list[Candidate]:
    """Thread-pool worker. Wraps the existing in-place walker with a fresh
    output list so workers don't share mutable state."""
    out: list[Candidate] = []
    _walk_and_match(
        client, spec, bug_to_cves, cve_by_id,
        out=out, max_commits=max_commits,
        speculative=speculative, speculative_per_cve=speculative_per_cve,
        unfiltered=unfiltered,
    )
    return out


def _rerank_speculative_by_similarity(
    conn: sqlite3.Connection,
    candidates: list[Candidate],
    *,
    pending: list[PendingCVE],
    keep_per_cve: int,
) -> list[Candidate]:
    """Sort speculative-tier candidates by corpus-similarity score and keep
    only the top ``keep_per_cve`` per CVE. Strict-tier candidates (bug-trailer,
    cve-in-message) are passed through unchanged."""
    from absp.fixfinder.similarity import ProfileCache, score_candidate

    cve_meta: dict[str, PendingCVE] = {p.cve_id: p for p in pending}
    sub_components_by_cve = _load_subcomponents(conn, list(cve_meta.keys()))
    profiles = ProfileCache(conn)

    by_cve_strict: dict[str, list[Candidate]] = defaultdict(list)
    by_cve_spec: dict[str, list[tuple[float, Candidate]]] = defaultdict(list)
    for c in candidates:
        if c.match_reason in ("bug-trailer", "cve-in-message"):
            by_cve_strict[c.cve_id].append(c)
            continue
        meta = cve_meta.get(c.cve_id)
        if meta is None:
            continue
        prof = profiles.get(meta.bulletin_component, sub_components_by_cve.get(c.cve_id))
        s = score_candidate(subject=c.subject, message=c.raw_message, profile=prof) if prof.has_signal() else 0.0
        by_cve_spec[c.cve_id].append((s, c))

    out: list[Candidate] = []
    for cid, strict_list in by_cve_strict.items():
        out.extend(strict_list)
    for cid, scored in by_cve_spec.items():
        scored.sort(key=lambda t: t[0], reverse=True)
        kept = [c for _, c in scored[:keep_per_cve]]
        out.extend(kept)
        if scored:
            log.debug("rerank %s: kept %d of %d (top score=%.2f, min kept score=%.2f)",
                      cid, len(kept), len(scored), scored[0][0], scored[len(kept)-1][0])
    return out


def _load_subcomponents(conn: sqlite3.Connection, cve_ids: list[str]) -> dict[str, str | None]:
    if not cve_ids:
        return {}
    placeholders = ",".join(["?"] * len(cve_ids))
    rows = conn.execute(
        f"SELECT cve_id, sub_component FROM cve WHERE cve_id IN ({placeholders})",
        tuple(cve_ids),
    ).fetchall()
    return {r["cve_id"]: r["sub_component"] for r in rows}


def _walk_and_match(
    client: httpx.Client,
    spec: SearchSpec,
    bug_to_cves: dict[str, list[PendingCVE]],
    cve_by_id: dict[str, PendingCVE],
    *,
    out: list[Candidate],
    max_commits: int,
    speculative: bool,
    speculative_per_cve: int,
    unfiltered: bool = False,
) -> None:
    """Walk a (project, branch) log and emit Candidate matches.

    Stop conditions, in priority order:
    1. ``max_commits`` upper bound (safety: never walk forever).
    2. Adaptive depth: stop when every commit in a fetched batch has an
       ``author_date`` older than the *earliest* (CVE year start - 6 months)
       across all CVEs targeting this spec. Catches old kernel CVEs (e.g.
       2024 CVEs landing in late-2025 bulletins) without forcing a fixed deep
       walk on every project.
    3. Pagination cursor exhausted (Gitiles returns no `next` token).
    """
    import datetime as _dt

    # Compute the adaptive depth cutoff: the earliest year-start across all
    # targeted CVEs for this spec, minus 6 months (slack for forward-merged
    # backports that pre-date their CVE year).
    cutoff_date: _dt.date | None = None
    for cve in cve_by_id.values():
        m = _CVE_YEAR_RE.match(cve.cve_id)
        if not m:
            continue
        d = _dt.date(int(m.group(1)), 1, 1) - _dt.timedelta(days=180)
        if cutoff_date is None or d < cutoff_date:
            cutoff_date = d

    fetched = 0
    next_token: str | None = None
    matched_keys: set[tuple[str, str]] = set()  # (cve_id, commit_hash)
    spec_count_per_cve: dict[str, int] = defaultdict(int)
    while fetched < max_commits:
        params = f"format=JSON&n={PAGE_SIZE}"
        if next_token:
            params += f"&s={next_token}"
        url = f"https://android.googlesource.com/{spec.project}/+log/refs/heads/{spec.branch}?{params}"
        resp = _get_with_429_retry(client, url, project=spec.project, branch=spec.branch,
                                    page=fetched // PAGE_SIZE + 1)
        if resp is None:
            return  # transport error or exhausted retries
        if resp.status_code == 404:
            return  # branch not present on this project
        if resp.status_code != 200:
            log.warning("walk HTTP %d for %s @ %s (page %d)",
                        resp.status_code, spec.project, spec.branch, fetched // PAGE_SIZE + 1)
            return
        data = _strip_xssi(resp.text)
        batch = data.get("log", [])
        if not batch:
            return

        for c in batch:
            msg = c.get("message") or ""
            commit = c.get("commit", "")
            # Gitiles emits 'Wed Aug 27 13:55:24 2025 +0000'; normalize to ISO 8601
            # so downstream date comparisons work uniformly across sources.
            author_t = _normalize_time(c.get("author", {}).get("time", ""))
            subject = msg.splitlines()[0][:300] if msg else ""
            cve_already_matched_strict: set[str] = set()

            # 1) Bug:-trailer match.
            for bm in _BUG_TRAILER_RE.finditer(msg):
                for b in re.findall(r"\d+", bm.group(1)):
                    for cve_obj in bug_to_cves.get(b, ()):
                        key = (cve_obj.cve_id, commit)
                        if key in matched_keys:
                            continue
                        matched_keys.add(key)
                        cve_already_matched_strict.add(cve_obj.cve_id)
                        out.append(Candidate(
                            cve_id=cve_obj.cve_id, project=spec.project, branch=spec.branch,
                            commit_hash=commit, subject=subject,
                            author_date=author_t, bug_trailer=b,
                            match_reason="bug-trailer", raw_message=msg,
                        ))
            # 2) CVE-id-in-message match.
            for cid in _CVE_RE.findall(msg):
                if cid not in cve_by_id:
                    continue
                key = (cid, commit)
                if key in matched_keys:
                    continue
                matched_keys.add(key)
                cve_already_matched_strict.add(cid)
                out.append(Candidate(
                    cve_id=cid, project=spec.project, branch=spec.branch,
                    commit_hash=commit, subject=subject,
                    author_date=author_t, bug_trailer=None,
                    match_reason="cve-in-message", raw_message=msg,
                ))

            # 3) Speculative match.
            if speculative:
                # Unfiltered mode: any commit in window. Filtered mode: must hit
                # a security-relevant subject keyword.
                passes_filter = unfiltered or bool(_SPEC_KEYWORDS.search(subject))
                if passes_filter:
                    for cid, cve_obj in cve_by_id.items():
                        if cid in cve_already_matched_strict:
                            continue
                        if spec_count_per_cve[cid] >= speculative_per_cve:
                            continue
                        if not _in_window(author_t, cve_obj.bulletin_month, cid):
                            continue
                        key = (cid, commit)
                        if key in matched_keys:
                            continue
                        matched_keys.add(key)
                        spec_count_per_cve[cid] += 1
                        out.append(Candidate(
                            cve_id=cid, project=spec.project, branch=spec.branch,
                            commit_hash=commit, subject=subject,
                            author_date=author_t, bug_trailer=None,
                            match_reason="date-window" if unfiltered else "subject-keyword",
                            raw_message=msg,
                        ))

        fetched += len(batch)
        next_token = data.get("next")
        if not next_token:
            return

        # Adaptive-depth check: if the OLDEST commit in this batch is already
        # older than our cutoff for ALL targeted CVEs, further pages can only
        # surface even-older commits — stop walking.
        if cutoff_date is not None and batch:
            last_t = batch[-1].get("author", {}).get("time", "")
            try:
                last_d = _dt.datetime.strptime(last_t, "%a %b %d %H:%M:%S %Y %z").date()
            except ValueError:
                last_d = None
            if last_d is not None and last_d < cutoff_date:
                log.debug("adaptive stop: %s @ %s reached %s (cutoff %s) after %d commits",
                          spec.project, spec.branch, last_d, cutoff_date, fetched)
                return


_CVE_YEAR_RE = re.compile(r"^CVE-(\d{4})-")


def _in_window(author_t: str, bulletin_month: str, cve_id: str) -> bool:
    """Window: from max(CVE-year start, bulletin - 3 years) to bulletin + 60 days.

    The CVE-id year is the lower bound — fixes can land anywhere from CVE
    assignment to bulletin publication. Capped at 3 years before bulletin to
    keep the candidate set finite for very old CVEs.

    Accepts either ISO 8601 (`2024-12-23T09:54:36-08:00`, the canonical form
    after normalization) or raw Gitiles (`Wed Aug 27 ...`, kept for back-compat
    with cached entries).
    """
    import datetime as _dt
    if not author_t:
        return False
    ad: _dt.date | None = None
    # Try ISO 8601 first (canonical form).
    try:
        ad = _dt.datetime.fromisoformat(author_t).date()
    except ValueError:
        try:
            ad = _dt.datetime.strptime(author_t, "%a %b %d %H:%M:%S %Y %z").date()
        except ValueError:
            return False
    try:
        bm = _dt.date.fromisoformat(bulletin_month)
    except ValueError:
        return False

    upper = bm + _dt.timedelta(days=SPECULATIVE_WINDOW_DAYS_AFTER)
    if ad > upper:
        return False

    cap_lower = bm - _dt.timedelta(days=MAX_WINDOW_DAYS_BEFORE)
    m = _CVE_YEAR_RE.match(cve_id)
    if m:
        cve_year_start = _dt.date(int(m.group(1)), 1, 1)
        lower = max(cve_year_start, cap_lower)
    else:
        lower = cap_lower
    return ad >= lower
