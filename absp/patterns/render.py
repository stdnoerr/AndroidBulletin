"""Render per-bucket markdown briefs.

The brief is the human-readable + prompt-ready artifact: distribution stats,
hot files/functions, vuln-type clusters with exemplars, and (when an LLM pass
ran) extracted recurring patterns.
"""
from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from pathlib import Path

from absp.patterns.aggregate import Bucket, CVERow


def _commit_url(project: str, sha: str) -> str:
    if not project or not sha:
        return ""
    if project.startswith("clo/"):
        return f"https://git.codelinaro.org/{project}/-/commit/{sha}"
    return f"https://android.googlesource.com/{project}/+/{sha}"


def _short(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n - 1] + "…"


def render_brief(bucket: Bucket, *, patterns_by_vt: dict[str, list[dict]] | None = None) -> str:
    """Markdown brief for one bucket.

    ``patterns_by_vt`` is the LLM-extracted patterns keyed by vuln_type. Each
    entry is a dict with ``title``, ``description``, and ``exemplar_cves``.
    Pass ``None`` (or empty) to skip that section — the deterministic content
    still renders.
    """
    L: list[str] = []
    add = L.append

    add(f"# {bucket.display}  ({bucket.n} CVEs)")
    add("")
    add(f"_Component pattern brief generated {dt.datetime.now(dt.UTC).isoformat(timespec='seconds')}._")
    add("")

    # ----- Distribution -----
    add("## Distribution")
    add("")
    add("| dimension | top values |")
    add("|---|---|")
    add(f"| vuln_type | {_top_csv(bucket.vuln_type_counts(), 6)} |")
    add(f"| trigger_surface | {_top_csv(bucket.trigger_surface_counts(), 6)} |")
    add(f"| exploit_primitive | {_top_csv(bucket.exploit_primitive_counts(), 6)} |")
    add(f"| severity | {_top_csv(bucket.severity_counts(), 6)} |")
    add("")

    # ----- Hot code locations -----
    hot_files = bucket.hot_files(min_count=2)
    hot_funcs = bucket.hot_functions(min_count=2)
    if hot_files or hot_funcs:
        add("## Recurring code locations")
        add("")
        if hot_files:
            add("### Hot files (touched by ≥2 fixes)")
            add("")
            for path, n in hot_files[:20]:
                add(f"- `{path}` ({n})")
            if len(hot_files) > 20:
                add(f"- _… and {len(hot_files) - 20} more_")
            add("")
        if hot_funcs:
            add("### Hot functions (touched by ≥2 fixes)")
            add("")
            for fn, n in hot_funcs[:20]:
                add(f"- `{fn}` ({n})")
            if len(hot_funcs) > 20:
                add(f"- _… and {len(hot_funcs) - 20} more_")
            add("")

    # ----- Per-vuln_type clusters -----
    by_vt = bucket.cves_by_vuln_type()
    add("## Per-vuln_type clusters")
    add("")
    for vt in sorted(by_vt, key=lambda v: -len(by_vt[v])):
        cves = by_vt[vt]
        add(f"### {vt}  ({len(cves)} CVEs)")
        add("")

        # LLM-extracted patterns, when present.
        if patterns_by_vt and vt in patterns_by_vt:
            for p in patterns_by_vt[vt]:
                title = p.get("title", "").strip() or "(untitled)"
                desc = p.get("description", "").strip()
                exemplars = p.get("exemplar_cves", []) or []
                add(f"**{title}** — {desc}")
                if exemplars:
                    cve_links = ", ".join(f"`{c}`" for c in exemplars)
                    add(f"  - exemplars: {cve_links}")
                add("")

        # Deterministic exemplar rollup — always included.
        add("| CVE | severity | trigger_surface | exploit_primitive | exemplar fix |")
        add("|---|---|---|---|---|")
        for c in sorted(cves, key=lambda c: -c.confidence)[:12]:
            url = _commit_url(c.fix_projects[0], c.fix_hashes[0]) if c.fix_projects else ""
            link = f"[`{c.fix_projects[0].split('/')[-1]}@{c.fix_hashes[0][:7]}`]({url})" \
                if url else "_no fix_commit_"
            add(f"| `{c.cve_id}` | {c.severity or '-'} | "
                f"`{c.trigger_surface}` | `{c.exploit_primitive}` | {link} |")
        if len(cves) > 12:
            add(f"| _… and {len(cves) - 12} more_ |||||")
        add("")

    return "\n".join(L) + "\n"


def render_index(buckets: list[Bucket]) -> str:
    L: list[str] = []
    add = L.append
    add("# Component pattern briefs — index")
    add("")
    add(f"_{len(buckets)} buckets, {sum(b.n for b in buckets)} CVEs._")
    add("")
    add("| component | sub_component | n | top vuln_types | brief |")
    add("|---|---|---|---|---|")
    for b in buckets:
        top = _top_csv(b.vuln_type_counts(), 3)
        path = f"{b.slug}.md"
        link = f"[brief]({path})"
        add(f"| {b.component} | {b.sub_component or '_(unspecified)_'} | "
            f"{b.n} | {top} | {link} |")
    add("")
    return "\n".join(L) + "\n"


def _top_csv(counter: Counter, n: int) -> str:
    items = counter.most_common(n)
    return ", ".join(f"`{k}`={v}" for k, v in items) if items else "—"


def write_briefs(buckets: list[Bucket],
                  patterns_by_bucket: dict[str, dict[str, list[dict]]] | None,
                  output_root: Path) -> dict[str, int]:
    """Write one markdown file per bucket plus an INDEX.md. Idempotent."""
    output_root.mkdir(parents=True, exist_ok=True)
    n_written = 0
    for b in buckets:
        target = output_root / f"{b.slug}.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        ptts = (patterns_by_bucket or {}).get(b.slug)
        target.write_text(render_brief(b, patterns_by_vt=ptts))
        n_written += 1
    (output_root / "INDEX.md").write_text(render_index(buckets))
    return {"buckets": len(buckets), "written": n_written}
