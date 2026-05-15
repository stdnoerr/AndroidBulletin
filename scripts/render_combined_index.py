"""Render combined INDEX.md across all queries' JSON sidecars.

Reads the per-query .json sidecars produced by `absp.hunt.runner` (state field
in new taxonomy) and aggregates them into a single top-level index.
"""
from __future__ import annotations
import json
import sys
from collections import Counter
from pathlib import Path


STATES = ("verified", "repro-needed", "triage-needed", "dead")


def _state(d: dict) -> str:
    # Sidecars written after the v2 pivot have `state`; older sidecars had
    # `needs_review` + verdicts. Honor whichever is present.
    s = d.get("state")
    if s in STATES:
        return s
    a = (d.get("aware") or {}).get("verdict")
    b = (d.get("blind") or {}).get("verdict")
    if a is None or b is None:
        return "triage-needed"
    if a == "real" and b == "real":
        return "repro-needed"
    if a == "kill" and b == "kill":
        return "dead"
    return "triage-needed"


def main():
    root = Path(sys.argv[1])
    out = root / "INDEX.md"

    rows = []
    total = 0
    actionable_total = 0
    for jf in sorted(root.glob("[PE]*.json")):
        qid = jf.stem
        results = json.loads(jf.read_text())
        n = len(results)
        by_state = Counter(_state(r) for r in results)
        rows.append((qid, n, by_state))
        total += n
        actionable_total += by_state.get("verified", 0) + by_state.get("repro-needed", 0) + by_state.get("triage-needed", 0)

    lines = []
    lines.append("# CodeQL+Semgrep hunt — combined triage")
    lines.append("")
    lines.append("_Two-pass FP filter (Sonnet 4.6 corpus-aware, Haiku 4.5 corpus-blind)._")
    lines.append("")
    lines.append("## Reading order")
    lines.append("")
    lines.append("1. `verified` first — runtime-confirmed bugs (PoC reproduces).")
    lines.append("2. `repro-needed` — both passes called it real; runtime check pending.")
    lines.append("3. `triage-needed` — disagreement or both-maybes; human read.")
    lines.append("4. `dead` is just for filter calibration; skip when hunting.")
    lines.append("")
    descriptions = {
        "P1": ("corpus AM", "Stub method without identity check"),
        "P2": ("corpus PM", "packageName without UID-ownership"),
        "P3": ("corpus PM", "String persisted without length cap"),
        "P4": ("corpus PM", "Caller flags OR'd without mask"),
        "P5": ("corpus WM", "WM Stub missing perm check"),
        "P6": ("corpus WM", "callingUid vs ownerUid missing"),
        "P7": ("corpus PM", "Collection size cap missing"),
        "P8": ("corpus PM", "Install/grant op without user-restriction check"),
        "P10": ("corpus AM", "PI launch flags from caller"),
        "P12": ("corpus WM", "BAL guard missing on launch path"),
        "E1": ("external", "Caller data under cleared identity"),
        "E2": ("external", "PI FLAG_MUTABLE no explicit component"),
        "E3": ("external", "Path traversal: caller path → file open"),
        "E5": ("external", "isUserUnlocked missing"),
        "E6": ("external", "Implicit-intent / dynamic broadcast"),
    }

    lines.append("## Per-query summary")
    lines.append("")
    lines.append("| Query | Source | Description | Total | verified | repro-needed | triage-needed | dead |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for qid, n, by_state in rows:
        src, desc = descriptions.get(qid, ("?", "?"))
        lines.append(
            f"| [{qid}]({qid}.md) | {src} | {desc} | {n} | "
            f"{by_state.get('verified', 0)} | "
            f"{by_state.get('repro-needed', 0)} | "
            f"{by_state.get('triage-needed', 0)} | "
            f"{by_state.get('dead', 0)} |")
    lines.append(f"| **Total** | | | **{total}** | | | | |")
    lines.append("")
    lines.append(f"_{actionable_total} actionable findings (verified + repro-needed + triage-needed)._")
    lines.append("")
    lines.append("## High-priority candidates")
    lines.append("")
    lines.append("Anything in `verified` or `repro-needed` is worth opening first.")
    lines.append("")
    for jf in sorted(root.glob("[PE]*.json")):
        qid = jf.stem
        results = json.loads(jf.read_text())
        for r in results:
            state = _state(r)
            if state not in ("verified", "repro-needed"):
                continue
            f = r["finding"]
            aware_reason = (r.get("aware") or {}).get("reason", "")
            lines.append(f"### `{qid}` — {f['file_path']}:{f['line']}  `{state}`")
            lines.append("")
            lines.append(f"- {aware_reason}")
            lines.append(f"- Full context: [{qid}.md]({qid}.md)")
            lines.append("")
    out.write_text("\n".join(lines))
    print(f"wrote {out}")
    print(f"  {total} findings, {actionable_total} actionable")


if __name__ == "__main__":
    main()
