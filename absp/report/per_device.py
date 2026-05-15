"""Per-device open-CVE report.

Reads ``ro.build.version.security_patch`` from a device's ``properties.txt`` dump
and emits a markdown report listing every CVE first seen in a bulletin newer
than that SPL, filtered to vendor components plausibly present on the device.

One-way only: a CVE NOT in the report does not mean the device is patched. The
report only surfaces CVEs that are clearly *not yet* applied based on SPL
arithmetic.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from absp.db import store

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class DeviceProfile:
    """Hardware profile used to filter applicable bulletin sections.

    ``relevant_sections`` is the inclusion list of bulletin section H3 names that
    are plausibly relevant to this device. AOSP-wide sections (Framework,
    System, Kernel) are always relevant; this list is for the *vendor* sections.
    """
    name: str
    properties_path: Path
    relevant_vendor_sections: frozenset[str]


# Hardware → vendor sections expected to be present.
DEVICE_PROFILES: dict[str, DeviceProfile] = {
    "pixel7": DeviceProfile(
        name="Google Pixel 7",
        properties_path=Path("/home/stdnoerr/VR/Android/google-pixel-7/recon/properties.txt"),
        # Tensor G2: Mali GPU. No PowerVR, no MediaTek, no Qualcomm.
        relevant_vendor_sections=frozenset({
            "Pixel", "Arm components", "Google Play system updates",
        }),
    ),
    "a34_5g": DeviceProfile(
        name="Samsung Galaxy A34 5G",
        properties_path=Path("/home/stdnoerr/VR/Android/samsung-galaxy-a34-5g/recon/properties.txt"),
        # Dimensity 1080: Mali GPU + MediaTek modem. No Qualcomm, no PowerVR.
        relevant_vendor_sections=frozenset({
            "MediaTek components", "Arm components", "Google Play system updates",
        }),
    ),
}

# Sections that always apply, independent of SoC.
ALWAYS_RELEVANT = frozenset({
    "Framework",
    "System",
    "Kernel",
})


_PROP_RE = re.compile(r"^\[(?P<k>[^\]]+)\]:\s*\[(?P<v>.*)\]\s*$")


@dataclass(frozen=True, slots=True)
class DeviceState:
    name: str
    spl: str                        # 'YYYY-MM-DD'
    android_version: str | None
    build_fingerprint: str | None


def parse_properties(path: Path) -> DeviceState:
    spl = ""
    fp = None
    rel = None
    with path.open() as fh:
        for line in fh:
            m = _PROP_RE.match(line)
            if not m:
                continue
            k, v = m["k"], m["v"]
            if k == "ro.build.version.security_patch":
                spl = v
            elif k == "ro.build.fingerprint":
                fp = v
            elif k == "ro.build.version.release":
                rel = v
    if not spl:
        raise ValueError(f"no security_patch found in {path}")
    return DeviceState(name=path.parent.parent.name, spl=spl, android_version=rel, build_fingerprint=fp)


def open_cves_for_device(conn: sqlite3.Connection, profile: DeviceProfile,
                         state: DeviceState) -> list[sqlite3.Row]:
    """Return all CVE rows whose first_seen_month is newer than the device's SPL,
    filtered to sections relevant to the device's hardware."""
    spl_month = _spl_to_month_first(state.spl)
    relevant = list(ALWAYS_RELEVANT | profile.relevant_vendor_sections)
    placeholders = ",".join(["?"] * len(relevant))
    rows = conn.execute(
        f"""SELECT cve_id, first_seen_month, type, severity, bulletin_component,
                   sub_component, fix_state, affected_versions
            FROM cve
            WHERE first_seen_month > ?
              AND bulletin_component IN ({placeholders})
            ORDER BY first_seen_month DESC, severity, cve_id""",
        (spl_month, *relevant),
    ).fetchall()
    return rows


def fix_commits_for(conn: sqlite3.Connection, cve_id: str) -> list[sqlite3.Row]:
    return conn.execute(
        """SELECT project, commit_hash, subject, bug_trailer, files_changed,
                  insertions, deletions, source, confidence, author_date, llm_model
           FROM fix_commit WHERE cve_id = ? ORDER BY author_date""",
        (cve_id,),
    ).fetchall()


def references_for(conn: sqlite3.Connection, cve_id: str) -> list[sqlite3.Row]:
    return conn.execute(
        """SELECT DISTINCT ref_type, raw_text, buganizer_id, vendor_advisory_id, url, is_private
           FROM cve_reference WHERE cve_id = ?""",
        (cve_id,),
    ).fetchall()


def render(profile: DeviceProfile, state: DeviceState, cves: list[sqlite3.Row],
           conn: sqlite3.Connection) -> str:
    lines: list[str] = []
    L = lines.append
    L(f"# Open Android Security Bulletin CVEs — {profile.name}")
    L("")
    L(f"- **Device security patch level:** `{state.spl}`")
    if state.android_version:
        L(f"- **Android version:** {state.android_version}")
    if state.build_fingerprint:
        L(f"- **Build fingerprint:** `{state.build_fingerprint}`")
    L(f"- **Generated:** {dt.datetime.now(dt.UTC).isoformat(timespec='seconds')}")
    L(f"- **Open CVE count:** {len(cves)}")
    L("")
    L("> One-way report: a CVE missing here does NOT mean it is fixed. This report only")
    L("> lists CVEs from bulletins newer than the device SPL in components plausibly")
    L("> present on this hardware. Vendor backports are opaque and not modeled.")
    L("")

    if not cves:
        L("_No open CVEs at this patch level._")
        return "\n".join(lines)

    # Group by month
    by_month: dict[str, list[sqlite3.Row]] = {}
    for c in cves:
        by_month.setdefault(c["first_seen_month"], []).append(c)

    for month in sorted(by_month, reverse=True):
        L(f"## Bulletin {month}")
        L("")
        for c in by_month[month]:
            L(f"### {c['cve_id']} — {c['bulletin_component']} / {c['sub_component'] or '(unclassified)'}")
            L("")
            L(f"- **Severity:** {c['severity'] or 'unknown'}  ")
            L(f"- **Type:** {c['type'] or 'unknown'}  ")
            L(f"- **Fix state:** `{c['fix_state']}`  ")
            if c["affected_versions"]:
                versions = json.loads(c["affected_versions"])
                L(f"- **Affected AOSP versions:** {', '.join(versions)}  ")
            refs = references_for(conn, c["cve_id"])
            if refs:
                L("- **References:**")
                for r in refs:
                    if r["url"]:
                        L(f"    - [{r['raw_text']}]({r['url']}) (`{r['ref_type']}`)")
                    else:
                        marker = " 🔒" if r["is_private"] else ""
                        L(f"    - {r['raw_text']} (`{r['ref_type']}`){marker}")
            commits = fix_commits_for(conn, c["cve_id"])
            if commits:
                L("- **Fix commits:**")
                for fc in commits:
                    files = json.loads(fc["files_changed"]) if fc["files_changed"] else []
                    label = f"`{fc['project']}`@`{fc['commit_hash'][:12]}`"
                    diff = ""
                    if fc["insertions"] is not None:
                        diff = f" (+{fc['insertions']}/-{fc['deletions']})"
                    L(f"    - {label}: *{fc['subject'] or ''}*{diff}")
                    for fp in files:
                        L(f"        - `{fp}`")
                    if fc["source"] != "bulletin-link":
                        model = f", model={fc['llm_model']}" if fc["llm_model"] else ""
                        L(f"        - _via {fc['source']} (confidence={fc['confidence']:.2f}{model})_")
            else:
                L("- **Fix commits:** _none yet — needs fix-finder_")
            L("")
    return "\n".join(lines)


def write_report(device_key: str, *, db_path: Path = Path("data") / "absp.sqlite",
                 output_dir: Path = Path("reports") / "devices") -> Path:
    if device_key not in DEVICE_PROFILES:
        raise ValueError(f"unknown device {device_key!r}; known: {sorted(DEVICE_PROFILES)}")
    profile = DEVICE_PROFILES[device_key]
    state = parse_properties(profile.properties_path)
    conn = store.connect(db_path)
    store.upsert_device_patch_level(
        conn, device=device_key, spl=state.spl,
        manifest_path=str(profile.properties_path),
        build_fingerprint=state.build_fingerprint,
        android_version=state.android_version,
    )
    rows = open_cves_for_device(conn, profile, state)
    md = render(profile, state, rows, conn)
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / f"{device_key}-open-cves.md"
    out.write_text(md)
    return out


def _spl_to_month_first(spl: str) -> str:
    """'2025-10-05' → '2025-10-01'. Bulletin month is always YYYY-MM-01."""
    parts = spl.split("-")
    if len(parts) != 3:
        raise ValueError(f"unrecognized SPL {spl!r}")
    return f"{parts[0]}-{parts[1]}-01"
