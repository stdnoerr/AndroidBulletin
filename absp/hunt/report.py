"""Render FP-filter results as triage markdown.

State taxonomy (post-pivot to runtime-verified discovery):

    verified         runtime-confirmed bug (PoC reproduces)
    repro-needed     LLM thinks real; runtime check pending
                     (was: agree-real)
    triage-needed    suspicious / disagreement / both maybe;
                     human read warranted
                     (was: agree-maybe + needs-review)
    dead             both passes called FP; skip
                     (was: agree-kill)

Output: per-query .md + INDEX.md + a JSON sidecar for downstream agents.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path

from absp.hunt.fp_filter import FilterResult, Finding


# Public name for tests / external tooling
STATES = ("verified", "repro-needed", "triage-needed", "dead")


def _verdict_emoji(v: str) -> str:
    return {"real": "[REAL]", "maybe": "[MAYBE]", "kill": "[KILL]"}.get(v, "[?]")


def _agreement_label(r: FilterResult) -> str:
    if r.agree is None:
        return "no-verdicts"
    if r.agree:
        return f"agree-{r.aware.verdict}"
    return r.disagreement_kind or "disagree"


def derive_state(r: FilterResult) -> str:
    """Classify a FilterResult into one of the new hunt-state taxonomy values.

    Maps the prior agree-real / agree-maybe / needs-review / agree-kill into
    the new four-state taxonomy. `verified` is never returned here — that
    state can only come from a runtime PoC (set by hand or by the future
    verifier module), not from LLM verdicts alone.
    """
    if r.aware is None or r.blind is None:
        return "triage-needed"
    av, bv = r.aware.verdict, r.blind.verdict
    # Both passes agreed it's real → it needs a runtime check
    if av == "real" and bv == "real":
        return "repro-needed"
    # Both agreed it's a false positive → dead
    if av == "kill" and bv == "kill":
        return "dead"
    # Anything else (both-maybe, disagreement, no verdict) → triage-needed
    return "triage-needed"


def _state_emoji(state: str) -> str:
    return {
        "verified":      "[VERIFIED]",
        "repro-needed":  "[REPRO]",
        "triage-needed": "[TRIAGE]",
        "dead":          "[DEAD]",
    }.get(state, "[?]")


def render_finding_block(r: FilterResult) -> str:
    f = r.finding
    state = derive_state(r)
    lines = []
    lines.append(f"### `{f.file_path}:{f.line}`")
    lines.append("")

    aware_v = r.aware.verdict if r.aware else "?"
    blind_v = r.blind.verdict if r.blind else "?"
    lines.append(f"- **Aware** ({r.aware.model if r.aware else '?'}): "
                 f"{_verdict_emoji(aware_v)} {aware_v} — "
                 f"{r.aware.reason if r.aware else 'n/a'}")
    lines.append(f"- **Blind** ({r.blind.model if r.blind else '?'}): "
                 f"{_verdict_emoji(blind_v)} {blind_v} — "
                 f"{r.blind.reason if r.blind else 'n/a'}")
    lines.append(f"- **State**: `{state}`  Agreement: `{_agreement_label(r)}`")
    if f.source_cves:
        lines.append(f"- **Source CVEs (priors)**: {', '.join(f.source_cves)}")
    if f.source_bucket:
        lines.append(f"- **Bucket**: {f.source_bucket}")
    if f.message:
        lines.append(f"- **Analyzer message**: {f.message}")
    lines.append("")
    lines.append("```java")
    lines.append(r.context)
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def render_query_md(query_id: str, results: list[FilterResult],
                    description: str = "") -> str:
    by_state: Counter = Counter(derive_state(r) for r in results)
    lines = []
    lines.append(f"# {query_id} — {description or 'static-analysis findings'}")
    lines.append("")
    n_actionable = by_state.get("verified", 0) + by_state.get("repro-needed", 0) + by_state.get("triage-needed", 0)
    lines.append(f"_{len(results)} raw findings, {n_actionable} actionable "
                 f"(verified + repro-needed + triage-needed)._")
    lines.append("")
    lines.append("## State distribution")
    lines.append("")
    lines.append("| State | Count |")
    lines.append("|---|---|")
    for s in STATES:
        lines.append(f"| `{s}` | {by_state.get(s, 0)} |")
    lines.append("")

    # Order: verified → repro-needed → triage-needed; dead at the bottom.
    for tier in ("verified", "repro-needed", "triage-needed"):
        bucket = [r for r in results if derive_state(r) == tier]
        if not bucket:
            continue
        lines.append(f"## `{tier}` findings ({len(bucket)})")
        lines.append("")
        for r in bucket:
            lines.append(render_finding_block(r))

    dead = [r for r in results if derive_state(r) == "dead"]
    if dead:
        lines.append(f"## `dead` ({len(dead)})")
        lines.append("")
        lines.append("Compact list (both passes called these false positives):")
        lines.append("")
        for r in dead[:200]:
            lines.append(f"- `{r.finding.file_path}:{r.finding.line}` — "
                         f"aware: {r.aware.reason if r.aware else 'n/a'} | "
                         f"blind: {r.blind.reason if r.blind else 'n/a'}")
        if len(dead) > 200:
            lines.append(f"- _… {len(dead) - 200} more not shown_")
    return "\n".join(lines)


def render_index_md(by_query: dict[str, list[FilterResult]]) -> str:
    lines = []
    lines.append("# CodeQL hunt — triage index")
    lines.append("")
    lines.append("_Two-pass FP filter applied to all findings._")
    lines.append("")
    lines.append("## Per-query summary")
    lines.append("")
    lines.append("| Query | Total | verified | repro-needed | triage-needed | dead |")
    lines.append("|---|---|---|---|---|---|")
    total_all = 0
    actionable_all = 0
    for qid, results in sorted(by_query.items()):
        by_state = Counter(derive_state(r) for r in results)
        n_total = len(results)
        n_verified = by_state.get("verified", 0)
        n_repro = by_state.get("repro-needed", 0)
        n_triage = by_state.get("triage-needed", 0)
        n_dead = by_state.get("dead", 0)
        actionable_all += n_verified + n_repro + n_triage
        total_all += n_total
        lines.append(f"| [{qid}]({_safe_fname(qid)}.md) | {n_total} | {n_verified} | {n_repro} | {n_triage} | {n_dead} |")
    lines.append(f"| **Total** | **{total_all}** | | | | |")
    lines.append("")
    lines.append(f"_{actionable_all} actionable findings across all queries (verified + repro-needed + triage-needed)._")
    lines.append("")
    lines.append("## Reading order")
    lines.append("")
    lines.append("1. `verified` findings — runtime-confirmed bugs.")
    lines.append("2. `repro-needed` — both LLM passes called it real; runtime PoC pending.")
    lines.append("3. `triage-needed` — disagreements + both-maybes; human read.")
    lines.append("4. `dead` is at the bottom of each per-query file for filter sanity-check only.")
    return "\n".join(lines)


def _safe_fname(qid: str) -> str:
    """Filename-safe query id: replace / with _ for stock CodeQL rule ids."""
    return qid.replace("/", "_").replace("\\", "_")


def write_report(by_query: dict[str, list[FilterResult]],
                 query_descriptions: dict[str, str],
                 out_dir: Path) -> dict[str, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    counts = {}
    for qid, results in by_query.items():
        fname = _safe_fname(qid)
        md = render_query_md(qid, results, query_descriptions.get(qid, ""))
        (out_dir / f"{fname}.md").write_text(md)
        sidecar: list[dict] = []
        for r in results:
            d = {
                "finding": asdict(r.finding),
                "aware": asdict(r.aware) if r.aware else None,
                "blind": asdict(r.blind) if r.blind else None,
                "agree": r.agree,
                "state": derive_state(r),
            }
            sidecar.append(d)
        (out_dir / f"{fname}.json").write_text(json.dumps(sidecar, indent=2))
        counts[qid] = len(results)
    (out_dir / "INDEX.md").write_text(render_index_md(by_query))
    return counts
