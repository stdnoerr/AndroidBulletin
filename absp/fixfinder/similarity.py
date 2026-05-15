"""Corpus-similarity ranking for speculative fix-finder candidates.

Replaces the chronological "first N commits in window" cap with a ranking that
prefers commits resembling known confirmed fixes from the same bulletin
component (and sub-component when available).

Why
---
With a wide bulletin date window, busy projects (e.g. ``platform/frameworks/base``)
can yield hundreds of speculative candidates per CVE. The chronological cap
silently drops older fixes when newer cap-fillers appear first, which is
exactly what the M2 window-tune sweep showed.

The corpus-similarity ranker fixes that by scoring every candidate against a
profile built from the confirmed-fix subjects/messages in the same component:

- Subject-token overlap with confirmed-fix subjects
- Trailer signals (``Bug:``, ``Cherrypick-From: googleplex-android-review``,
  ``Flag: EXEMPT CVE_FIX``)
- Sub-component keyword boost when the candidate's subject mentions any token
  characteristic of the CVE's specific sub-component

The profile is cheap to build (one SQL query, one tokenizer pass) and is cached
per (bulletin_component, sub_component) for the lifetime of a fixfinder run.
"""
from __future__ import annotations

import logging
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache

log = logging.getLogger(__name__)

# Tokens too generic to carry signal in subjects.
_STOPWORDS = frozenset({
    "a", "an", "the", "of", "in", "on", "to", "for", "and", "or", "is",
    "are", "be", "by", "with", "as", "it", "this", "that", "from", "into",
    "do", "not", "no", "use", "via",
    # Common but signal-poor in Android fix subjects:
    "android", "aosp",
})

_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]+")


def _tokenize(text: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(text or "")
            if t.lower() not in _STOPWORDS and len(t) > 1]


@dataclass(slots=True)
class ComponentProfile:
    component: str
    sub_component: str | None
    subject_tokens: Counter           # token → frequency in confirmed-fix subjects
    subcomp_tokens: Counter           # token → frequency in confirmed-fix subjects, sub-component-scoped
    n_corpus: int                     # number of confirmed fixes that built this profile
    n_subcorpus: int                  # within sub-component, when applicable

    def has_signal(self) -> bool:
        return self.n_corpus >= 3  # need at least a few examples to be useful


def build_profile(conn: sqlite3.Connection, component: str,
                  sub_component: str | None = None) -> ComponentProfile:
    """Build a token profile from confirmed fix_commits in this component."""
    rows = conn.execute(
        """SELECT c.sub_component, fc.subject
           FROM cve c JOIN fix_commit fc ON fc.cve_id = c.cve_id
           WHERE c.bulletin_component = ?
             AND c.fix_state = 'confirmed'
             AND fc.source = 'bulletin-link'
             AND fc.subject IS NOT NULL""",
        (component,),
    ).fetchall()

    subj_tokens: Counter = Counter()
    sub_tokens: Counter = Counter()
    n_total = 0
    n_sub = 0
    for r in rows:
        toks = _tokenize(r["subject"])
        subj_tokens.update(toks)
        n_total += 1
        if sub_component and r["sub_component"] == sub_component:
            sub_tokens.update(toks)
            n_sub += 1

    return ComponentProfile(
        component=component, sub_component=sub_component,
        subject_tokens=subj_tokens, subcomp_tokens=sub_tokens,
        n_corpus=n_total, n_subcorpus=n_sub,
    )


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

# Trailer regexes — strong indicators of a security backport on AOSP.
_TRAILER_BUG = re.compile(r"^\s*Bug:\s*\d+", re.MULTILINE)
_TRAILER_CHERRYPICK_INTERNAL = re.compile(
    r"Cherrypick-From:\s*https?://googleplex-android-review\.googlesource\.com",
    re.IGNORECASE,
)
_TRAILER_CVE_FIX_FLAG = re.compile(r"Flag:\s*EXEMPT.*CVE_FIX", re.IGNORECASE)
_TRAILER_SECURITY_FLAG = re.compile(r"Ignore-AOSP-First:\s*security", re.IGNORECASE)


def score_candidate(*, subject: str, message: str, profile: ComponentProfile) -> float:
    """Score in [0, ~1.5]; higher = more like a confirmed fix in this component.

    Components:
    - Subject-token Jaccard against the component's subject vocabulary (0..0.5)
    - Sub-component keyword boost (0..0.3) — only when the profile has a
      sub-component-specific corpus
    - Trailer signals (Bug, Cherrypick-internal, CVE_FIX flag, security flag) — up to 0.7

    The sum is intentionally not normalized to [0,1] so callers can rank by raw
    score; downstream logic only needs a stable ordering.
    """
    score = 0.0

    cand_tokens = set(_tokenize(subject))
    if cand_tokens:
        # Top-50 component tokens carry the signal; rare tokens (n=1 in corpus)
        # are noise.
        top_tokens = {t for t, _ in profile.subject_tokens.most_common(50)
                      if profile.subject_tokens[t] >= 2}
        if top_tokens:
            overlap = cand_tokens & top_tokens
            score += 0.5 * len(overlap) / max(len(cand_tokens), 1)

        # Sub-component boost: same idea but scoped to the sub-component corpus.
        if profile.n_subcorpus >= 2:
            sub_top = {t for t, _ in profile.subcomp_tokens.most_common(20)
                       if profile.subcomp_tokens[t] >= 2}
            if sub_top:
                sub_overlap = cand_tokens & sub_top
                score += 0.3 * len(sub_overlap) / max(len(cand_tokens), 1)

    if _TRAILER_BUG.search(message or ""):
        score += 0.2
    if _TRAILER_CHERRYPICK_INTERNAL.search(message or ""):
        score += 0.3   # strongest single signal: internal-Gerrit cherry-picks are almost always sec fixes
    if _TRAILER_CVE_FIX_FLAG.search(message or ""):
        score += 0.15
    if _TRAILER_SECURITY_FLAG.search(message or ""):
        score += 0.05

    return score


# ---------------------------------------------------------------------------
# Profile cache (lifetime = one fixfinder run)
# ---------------------------------------------------------------------------

class ProfileCache:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self._cache: dict[tuple[str, str | None], ComponentProfile] = {}

    def get(self, component: str, sub_component: str | None) -> ComponentProfile:
        key = (component, sub_component)
        if key not in self._cache:
            self._cache[key] = build_profile(self.conn, component, sub_component)
        return self._cache[key]
