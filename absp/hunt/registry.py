"""Query metadata registry — links query IDs to corpus buckets, source CVEs, etc.

This duplicates the frontmatter in the query files but is simpler than
parsing comment-block metadata at runtime. Keep in sync with
``queries/codeql/*.ql`` and ``queries/semgrep/*.yml`` headers.
"""
from __future__ import annotations

QUERY_REGISTRY: dict[str, dict] = {
    "P1": {
        "source": "corpus",
        "source_bucket": "Framework / ActivityManager",
        "source_cves": [],  # exemplars within bucket; broadened
        "description": "Stub binder method performs privileged op without any caller-identity check",
    },
    "P2": {
        "source": "corpus",
        "source_bucket": "Framework / PackageManager",
        "source_cves": [],
        "description": "String packageName flows to privileged sink without UID-ownership check",
    },
    "P3": {
        "source": "corpus",
        "source_bucket": "Framework / PackageManager",
        "source_cves": ["CVE-2023-21090", "CVE-2023-20922", "CVE-2023-40075"],
        "description": "Caller-supplied String stored without length cap",
    },
    "P4": {
        "source": "corpus",
        "source_bucket": "Framework / PackageManager",
        "source_cves": ["CVE-2026-0023"],
        "description": "Caller-controlled int field has bits OR'd in without prior &= MASK",
    },
    "E1": {
        "source": "external",
        "source_bucket": None,
        "source_cves": [],
        "description": "Caller data reaches privileged sink while binder identity is cleared",
    },
    "E2": {
        "source": "external",
        "source_bucket": None,
        "source_cves": [],
        "description": "PendingIntent.get* with FLAG_MUTABLE on Intent without explicit component",
    },
    "E3": {
        "source": "external",
        "source_bucket": None,
        "source_cves": [],
        "description": "Caller-supplied path/URI flows to file-open sink without canonicalisation",
    },
}


STOCK_DESCRIPTIONS = {
    "java/toctou-race-condition": "Stock TOCTOU race (CWE-367) — value re-read after permission/identity check",
    "java/partial-path-traversal": "Stock partial path traversal (CWE-22)",
    "java/unreleased-lock": "Stock unreleased lock (concurrency / DoS)",
    "java/weak-cryptographic-algorithm": "Stock weak crypto",
}


def lookup(qid: str) -> dict:
    if qid in QUERY_REGISTRY:
        return QUERY_REGISTRY[qid]
    if qid in STOCK_DESCRIPTIONS:
        return {
            "source": "stock",
            "source_bucket": None,
            "source_cves": [],
            "description": STOCK_DESCRIPTIONS[qid],
        }
    return {
        "source": "stock",
        "source_bucket": None,
        "source_cves": [],
        "description": qid,
    }
