"""Reference classification: parsed reference → typed `ref_type` and resulting fix_state.

The Google bulletin parser already extracts ``ParsedReference`` records with
buganizer IDs, vendor advisory IDs, and URLs. This module assigns the canonical
``ref_type`` value for the ``cve_reference`` table and derives the initial
``fix_state`` for a CVE given the union of its references.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse

from absp.ingest.google_parser import ParsedReference

# Canonical ref_type values.
REF_TYPES = (
    "aosp-commit",        # public commit on android.googlesource.com or codelinaro.org
    "private-buganizer",  # A-XXXX with '*' (private bug, no public commit)
    "vendor-qc",          # QC-CR#xxx (without public CodeLinaro commit) or Qualcomm advisory
    "vendor-mtk",         # M-ALPSxxx
    "vendor-sams",        # SMR-YYYY-MM-N
    "vendor-arm",         # Arm Mali advisory
    "linux",              # kernel.org / lore.kernel.org / Linux upstream
    "gerrit",             # android-review.googlesource.com
    "unknown",
)

# Initial fix_state derived from the set of ref types on a CVE.
FIX_STATES = (
    "pending",         # private-only or no public lead
    "candidate",       # has hints but no confirmed commit yet (used by fix-finder later)
    "confirmed",       # at least one public commit URL is attached
    "vendor-closed",   # only vendor IDs with no public commits
    "linux-upstream",  # references resolve to upstream Linux only
)

_PUBLIC_AOSP_HOSTS = {
    "android.googlesource.com",
    "git.codelinaro.org",
}

_GERRIT_HOSTS = {
    "android-review.googlesource.com",
}

_LINUX_HOSTS = {
    "git.kernel.org",
    "lore.kernel.org",
    "cdn.kernel.org",
    "www.kernel.org",
    "kernel.org",
}


@dataclass(frozen=True, slots=True)
class ClassifiedReference:
    ref_type: str
    raw_text: str
    buganizer_id: str | None
    vendor_advisory_id: str | None
    url: str | None
    is_private: bool


def classify(ref: ParsedReference) -> ClassifiedReference:
    rtype = _ref_type(ref)
    return ClassifiedReference(
        ref_type=rtype,
        raw_text=ref.raw_text,
        buganizer_id=ref.buganizer_id,
        vendor_advisory_id=ref.vendor_advisory_id,
        url=ref.url,
        is_private=ref.is_private,
    )


def _ref_type(ref: ParsedReference) -> str:
    host = _host(ref.url) if ref.url else None

    if host in _GERRIT_HOSTS:
        return "gerrit"
    if host in _LINUX_HOSTS:
        return "linux"
    if host in _PUBLIC_AOSP_HOSTS:
        # Public AOSP / CodeLinaro commit. Even if the token is a vendor ID, the
        # presence of a public commit URL makes this a usable fix reference.
        return "aosp-commit"

    if ref.vendor_advisory_id:
        vid = ref.vendor_advisory_id.upper()
        if vid.startswith("QC-"):
            return "vendor-qc"
        if vid.startswith("M-"):
            return "vendor-mtk"
        if vid.startswith("SMR-"):
            return "vendor-sams"
        if vid.startswith("CVE-"):  # rare; usually means Arm-style cross-ref
            return "vendor-arm"

    if ref.buganizer_id and ref.is_private:
        return "private-buganizer"
    if ref.buganizer_id:
        # Has an A-id but no link and not marked private → still a buganizer
        # pointer we could try to resolve later. Treat as private-buganizer for
        # fix-finder consideration.
        return "private-buganizer"

    return "unknown"


def _host(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return urlparse(url).hostname
    except Exception:
        return None


VENDOR_CLOSED_SECTIONS = frozenset({
    "Arm components",
    "Imagination Technologies",
    "MediaTek components",
    "Qualcomm closed-source components",
    # Vendor sections introduced in 2025/2026 bulletins (closed-source firmware/blobs):
    "AMLogic",
    "Dolby",
    "Misc OEM",
    "Thales",
    "Unisoc components",
    "Widevine DRM",
    # Note: "Qualcomm components" is open-source (CodeLinaro), keep it eligible.
})


def derive_fix_state(refs: Iterable[ClassifiedReference], *, bulletin_section_h3: str | None = None) -> str:
    """Assign a fix_state to a CVE based on its classified references.

    Rules (most-specific first):
    - Any ref with ref_type='aosp-commit' or 'gerrit' with a public URL → 'confirmed'.
    - In a vendor-closed bulletin section (Arm, Imagination, MediaTek, Qualcomm
      closed-source) with no public URL → 'vendor-closed'. The fix lives in a
      vendor binary and won't show up in any source tree we can search.
    - Only 'linux' refs → 'linux-upstream'.
    - Otherwise → 'pending' (fix-finder may recover it via buganizer ID).
    """
    refs = list(refs)
    has_public_aosp = any(r.ref_type in ("aosp-commit", "gerrit") and r.url for r in refs)
    if has_public_aosp:
        return "confirmed"

    if bulletin_section_h3 in VENDOR_CLOSED_SECTIONS:
        return "vendor-closed"

    types = {r.ref_type for r in refs}
    if types and types <= {"linux"}:
        return "linux-upstream"
    if types and types <= {"vendor-qc", "vendor-mtk", "vendor-sams", "vendor-arm"}:
        return "vendor-closed"
    return "pending"
