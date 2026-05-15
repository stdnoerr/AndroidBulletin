"""JSON sidecar for component pattern briefs.

Markdown is the human view; JSON is the agent input. Same buckets, same
patterns, but with structured fields and inline exemplar diff snippets so a
hunt agent can consume a brief without cross-referencing the patches cache.

Schema:

    INDEX.json {
        generated_at, n_buckets, n_cves, buckets: [BucketIndex...]
    }

    BucketIndex {
        slug, component, sub_component, n_cves,
        top_vuln_types: [[label, count], ...],
        json_path, md_path
    }

    <slug>.json {
        component, sub_component, n_cves,
        distribution: {vuln_type, trigger_surface, exploit_primitive, severity},
        hot_files: [[path, count], ...],
        hot_functions: [[fn, count], ...],
        clusters: [Cluster...]
    }

    Cluster {
        vuln_type, n,
        patterns: [Pattern...],            # LLM-extracted; may be empty
        cves: [CVEDetail...]
    }

    Pattern {
        title, description,
        exemplar_cves: [cve_id, ...]       # all in this cluster's `cves` list
    }

    CVEDetail {
        cve_id, severity, type, first_seen_month,
        vuln_type, trigger_surface, exploit_primitive,
        confidence, rationale,
        fix_commits: [FixCommitRef...]
    }

    FixCommitRef {
        project, commit_hash, url, subject,
        files_changed: [...],
        diff_snippet                       # first ~1.5KB of cached patch, '' if missing
    }
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from absp.patterns.aggregate import (
    Bucket, CVERow, _read_cached_patch as _read_patch,
)
from absp.patterns.render import _commit_url

DIFF_SNIPPET_CHARS = 1500


def _diff_snippet(project: str, sha: str) -> str:
    """First ~1.5KB of the cached patch, starting at the first hunk so the
    snippet doesn't waste tokens on mailbox headers."""
    patch_root = Path("data") / "manifest_cache" / "patches"
    cl_root = Path("data") / "manifest_cache" / "codelinaro"
    text = _read_patch(patch_root, cl_root, project, sha)
    if not text:
        return ""
    idx = text.find("diff --git ")
    body = text[idx:] if idx != -1 else text
    return body[:DIFF_SNIPPET_CHARS]


def _serialize_cve(cve: CVERow) -> dict:
    fix_commits = []
    for fc in cve.fix_commits:
        if not fc.project or not fc.commit_hash:
            continue
        fix_commits.append({
            "project": fc.project,
            "commit_hash": fc.commit_hash,
            "url": _commit_url(fc.project, fc.commit_hash),
            "subject": fc.subject,
            "files_changed": fc.files_changed,
            "diff_snippet": _diff_snippet(fc.project, fc.commit_hash),
        })
    return {
        "cve_id": cve.cve_id,
        "severity": cve.severity,
        "type": cve.type,
        "first_seen_month": cve.first_seen_month,
        "vuln_type": cve.vuln_type,
        "trigger_surface": cve.trigger_surface,
        "exploit_primitive": cve.exploit_primitive,
        "confidence": cve.confidence,
        "rationale": cve.rationale,
        "fix_commits": fix_commits,
    }


def _bucket_payload(bucket: Bucket, patterns_by_vt: dict | None) -> dict:
    by_vt = bucket.cves_by_vuln_type()
    clusters = []
    for vt in sorted(by_vt, key=lambda v: -len(by_vt[v])):
        cves = by_vt[vt]
        cluster_patterns = (patterns_by_vt or {}).get(vt, []) if patterns_by_vt else []
        clusters.append({
            "vuln_type": vt,
            "n": len(cves),
            "patterns": cluster_patterns,
            "cves": [_serialize_cve(c) for c in
                      sorted(cves, key=lambda c: -c.confidence)],
        })

    return {
        "component": bucket.component,
        "sub_component": bucket.sub_component or None,
        "slug": bucket.slug,
        "n_cves": bucket.n,
        "distribution": {
            "vuln_type": bucket.vuln_type_counts().most_common(),
            "trigger_surface": bucket.trigger_surface_counts().most_common(),
            "exploit_primitive": bucket.exploit_primitive_counts().most_common(),
            "severity": bucket.severity_counts().most_common(),
        },
        "hot_files": bucket.hot_files(min_count=2),
        "hot_functions": bucket.hot_functions(min_count=2),
        "clusters": clusters,
    }


def _index_payload(buckets: list[Bucket], total_cves: int) -> dict:
    return {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "n_buckets": len(buckets),
        "n_cves": total_cves,
        "buckets": [
            {
                "slug": b.slug,
                "component": b.component,
                "sub_component": b.sub_component or None,
                "n_cves": b.n,
                "top_vuln_types": b.vuln_type_counts().most_common(5),
                "top_trigger_surfaces": b.trigger_surface_counts().most_common(5),
                "top_exploit_primitives": b.exploit_primitive_counts().most_common(5),
                "json_path": f"{b.slug}.json",
                "md_path": f"{b.slug}.md",
            }
            for b in buckets
        ],
    }


def write_json_sidecars(buckets: list[Bucket],
                         patterns_by_bucket: dict[str, dict] | None,
                         output_root: Path) -> dict[str, int]:
    """Write one JSON file per bucket + INDEX.json. Idempotent."""
    output_root.mkdir(parents=True, exist_ok=True)
    n_written = 0
    for b in buckets:
        target = output_root / f"{b.slug}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        ptts = (patterns_by_bucket or {}).get(b.slug)
        target.write_text(json.dumps(_bucket_payload(b, ptts), indent=2))
        n_written += 1
    (output_root / "INDEX.json").write_text(
        json.dumps(_index_payload(buckets, sum(b.n for b in buckets)), indent=2))
    return {"buckets": len(buckets), "written": n_written}
