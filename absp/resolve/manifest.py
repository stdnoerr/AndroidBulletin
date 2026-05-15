"""Map (bulletin month, component, affected versions) → (project, branch) search set.

The fix-finder needs to know *where* to look for a fix when only a private
buganizer ID is given. This module produces the search universe: which Gitiles
projects to walk, on which branches.

Strategy
--------
1. **Project candidates** are derived from the bulletin's ``bulletin_component``
   heading (Framework / System / Kernel / Pixel / etc.) via the
   ``COMPONENT_PROJECTS`` map below — a curated reverse of
   ``path_prefix_map.yaml``.
2. **Branch candidates** come from the CVE's ``affected_versions`` list (e.g.
   ``["13","14","15"]`` → ``android13-security-release`` /
   ``android14-security-release`` / ``android15-security-release``). ``main`` is
   added for any month newer than 12 months ago — fixes typically land on
   ``main`` first.
3. Branches that don't exist on a given project are silently ignored downstream
   (Gitiles returns 404 on ``+log/refs/heads/<branch>``).

This is intentionally cheap — no network calls. Branch validity is confirmed
lazily during the actual log walk.
"""
from __future__ import annotations

import datetime as dt
import sqlite3
from dataclasses import dataclass

# Bulletin H3 component → list of likely AOSP project paths.
# Order matters: most-likely-to-contain-the-fix first, so the fix-finder's
# search-and-score loop can short-circuit on a high-confidence hit early.
COMPONENT_PROJECTS: dict[str, list[str]] = {
    "Framework": [
        "platform/frameworks/base",
        "platform/frameworks/native",
        "platform/frameworks/av",
        "platform/system/sepolicy",
        "platform/packages/services/Telephony",
        "platform/packages/services/Telecomm",
    ],
    "System": [
        "platform/frameworks/av",
        "platform/frameworks/native",
        "platform/system/bt",
        "platform/system/core",
        "platform/system/connectivity",
        "platform/packages/modules/Bluetooth",
        "platform/packages/modules/Wifi",
        "platform/packages/modules/Connectivity",
        "platform/packages/modules/Permission",
        "platform/packages/modules/NetworkStack",
        "platform/packages/apps/Bluetooth",
        "platform/packages/apps/Camera2",
        "platform/packages/apps/Settings",
        "platform/packages/apps/DocumentsUI",
        "platform/packages/providers/MediaProvider",
        "platform/packages/providers/DownloadProvider",
        "platform/external/skia",
        "platform/external/freetype",
        "platform/external/dng_sdk",
        "platform/external/rust/crabbyavif",
        "platform/external/libavc",
        "platform/external/libhevc",
        "platform/art",
    ],
    "Media Framework": [
        "platform/frameworks/av",
        "platform/frameworks/native",
        "platform/external/libavc",
        "platform/external/libhevc",
        "platform/external/libvpx",
    ],
    "Kernel": [
        "kernel/common",
    ],
    "Kernel components": [
        "kernel/common",
    ],
    "Google Play system updates": [
        "platform/packages/modules/Permission",
        "platform/packages/modules/Bluetooth",
        "platform/packages/modules/Connectivity",
        "platform/packages/modules/MediaProvider",
        "platform/packages/modules/AdServices",
        "platform/packages/modules/DocumentsUI",
        "platform/packages/modules/IntentResolver",
        "platform/packages/modules/HealthFitness",
    ],
    "Pixel": [
        # Pixel-specific projects; many aren't always public, but those that are
        # surface backports under their security-release branches.
        "kernel/private/devices/google/raviole",
        "kernel/private/devices/google/zuma",
        "kernel/private/devices/google/comet",
        "kernel/private/google-modules/aoc",
        "kernel/private/google-modules/wlan/bcmdhd4389",
        "device/google/gs101",
        "device/google/gs201",
        "device/google/zuma",
        "device/google/raviole",
        "device/google/redbull",
        "platform/frameworks/base",  # Pixel often pulls AOSP commits too
    ],
    "Qualcomm components": [
        # CodeLinaro hosts the public mirror; Gitiles can't reach it directly,
        # so fix-finder typically can't help here. Listed for completeness.
    ],
}


@dataclass(frozen=True, slots=True)
class SearchSpec:
    project: str
    branch: str


def search_set(
    *,
    bulletin_component: str,
    affected_versions: list[str] | None,
    bulletin_month: str,
    conn: sqlite3.Connection | None = None,
    min_corpus_hits: int = 1,
) -> list[SearchSpec]:
    """Return the (project, branch) pairs to walk for a given pending CVE.

    The project list is the union of:
    - The hardcoded ``COMPONENT_PROJECTS`` map (curated, used when no DB conn).
    - Projects we've historically seen confirmed fixes in for this same
      ``bulletin_component`` (queried from ``fix_commit`` rows sourced from
      ``bulletin-link``). Catches mismatches between bulletin labels and code
      layout — e.g. ``System / SystemUI`` fixes that actually land in
      ``platform/frameworks/base/packages/SystemUI/``.
    """
    hardcoded = COMPONENT_PROJECTS.get(bulletin_component, [])
    corpus_projects = _corpus_projects(conn, bulletin_component, min_hits=min_corpus_hits) if conn is not None else []

    # Preserve order: hardcoded first (highest signal per curation), then corpus
    # extras not already in the hardcoded list.
    seen: set[str] = set()
    projects: list[str] = []
    for p in list(hardcoded) + corpus_projects:
        if p not in seen:
            seen.add(p)
            projects.append(p)
    if not projects:
        return []

    branches = _branches_for_versions(affected_versions, bulletin_month)
    return [SearchSpec(project=p, branch=b) for p in projects for b in branches]


def _corpus_projects(conn: sqlite3.Connection, component: str, *, min_hits: int) -> list[str]:
    rows = conn.execute(
        """SELECT fc.project, COUNT(*) n
           FROM cve c JOIN fix_commit fc ON fc.cve_id = c.cve_id
           WHERE fc.source = 'bulletin-link' AND c.bulletin_component = ?
           GROUP BY fc.project HAVING n >= ?
           ORDER BY n DESC""",
        (component, min_hits),
    ).fetchall()
    return [r["project"] for r in rows]


RECENT_RELEASES = (16, 15, 14, 13, 12)  # versions whose security-release branches are still updated


def _branches_for_versions(versions: list[str] | None, bulletin_month: str) -> list[str]:
    """Convert affected-versions list to branch names, generously.

    ``["14"]`` doesn't mean "only android14-security-release" — Google often
    forward-merges fixes from older branches, so a CVE listed as affecting 14
    may have its fix commit on android13-security-release. We therefore start
    from the affected versions but always include neighboring releases plus
    ``main`` for recent bulletins.

    With no affected-versions hint, fall back to all recent
    security-release branches plus ``main``.
    """
    requested: set[int] = set()
    extras: list[str] = []  # non-numeric version strings like '12L' or '16-qpr2'
    if versions:
        for v in versions:
            v = v.strip()
            if v.isdigit():
                requested.add(int(v))
            elif v.endswith("L") and v[:-1].isdigit():
                extras.append(f"android{v}-security-release")
            # '16-qpr2' / '16-qpr3' etc. — qpr branches don't follow the
            # security-release naming, skip silently.

    # Expand: always include any RECENT_RELEASES <= max(requested), and include
    # main when the bulletin is recent. This catches forward-merge backports.
    if requested:
        cutoff = max(requested)
        included = [n for n in RECENT_RELEASES if n <= cutoff + 1]  # +1 so '14' picks up 15 too
    else:
        included = list(RECENT_RELEASES)

    out: list[str] = [f"android{n}-security-release" for n in included]
    out.extend(extras)
    if _is_recent(bulletin_month, months=18):
        out.append("main")

    # Dedupe preserving order.
    seen: set[str] = set()
    deduped: list[str] = []
    for b in out:
        if b not in seen:
            seen.add(b)
            deduped.append(b)
    return deduped


def _is_recent(month: str, *, months: int) -> bool:
    try:
        d = dt.date.fromisoformat(month)
    except ValueError:
        return False
    today = dt.date.today()
    delta_days = (today - d).days
    return delta_days <= months * 31
