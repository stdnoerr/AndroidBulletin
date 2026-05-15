"""Summarize a head-to-head JSON output.

Usage:
    .venv/bin/python scripts/head_to_head_summary.py data/head_to_head_<ts>.json
"""
from __future__ import annotations

import json
import statistics
import sys
from collections import Counter
from itertools import combinations
from pathlib import Path


def main():
    if len(sys.argv) < 2:
        print("usage: head_to_head_summary.py <json>", file=sys.stderr)
        sys.exit(2)
    data = json.loads(Path(sys.argv[1]).read_text())
    models = data["models"]
    results = data["results"]

    print(f"# Head-to-head: {data['sample_size']} CVEs × {len(models)} models")
    print(f"_seed={data['seed']}, ts={data['ts']}_\n")

    # Per-model summary
    print("## Per-model summary\n")
    print("| model | n_ok | n_err | unk(vt/ts/ep) | avg conf | avg rationale | avg latency (s) |")
    print("|---|---|---|---|---|---|---|")
    for m in models:
        confs, rats, lats = [], [], []
        n_ok = n_err = 0
        unk_vt = unk_ts = unk_ep = 0
        for cve_id, by_model in results.items():
            r = by_model.get(m)
            if r is None or r.get("error"):
                n_err += 1
                continue
            n_ok += 1
            confs.append(r.get("confidence", 0.0))
            rats.append(len(r.get("rationale", "")))
            lats.append(r.get("elapsed_s", 0.0))
            if r.get("vuln_type") == "unknown": unk_vt += 1
            if r.get("trigger_surface") == "unknown": unk_ts += 1
            if r.get("exploit_primitive") == "unknown": unk_ep += 1
        avg_c = f"{statistics.mean(confs):.2f}" if confs else "-"
        avg_r = f"{statistics.mean(rats):.0f}" if rats else "-"
        avg_l = f"{statistics.mean(lats):.1f}" if lats else "-"
        print(f"| `{m}` | {n_ok} | {n_err} | {unk_vt}/{unk_ts}/{unk_ep} | {avg_c} | {avg_r} | {avg_l} |")
    print()

    # Pairwise agreement on each label dimension.
    print("## Pairwise agreement (% of shared-OK CVEs where labels match)\n")
    print("| dimension | " + " | ".join(f"{a} ↔ {b}" for a, b in combinations(models, 2)) + " |")
    print("|---|" + "|".join(["---"] * len(list(combinations(models, 2)))) + "|")
    for dim in ("vuln_type", "trigger_surface", "exploit_primitive"):
        cells = []
        for a, b in combinations(models, 2):
            agree = total = 0
            for cve_id, by_model in results.items():
                ra, rb = by_model.get(a), by_model.get(b)
                if not ra or not rb or ra.get("error") or rb.get("error"):
                    continue
                total += 1
                if ra.get(dim) == rb.get(dim):
                    agree += 1
            cells.append(f"{agree}/{total} ({100*agree/total:.0f}%)" if total else "-")
        print(f"| {dim} | " + " | ".join(cells) + " |")
    print()

    # Disagreement examples
    print("## Disagreement examples (vuln_type)\n")
    n_shown = 0
    for cve_id, by_model in results.items():
        labels = {m: by_model.get(m, {}).get("vuln_type") for m in models}
        nonerr = {m: v for m, v in labels.items() if v}
        if len(set(nonerr.values())) <= 1:
            continue
        print(f"- **{cve_id}**: " + ", ".join(f"`{m}`={v}" for m, v in nonerr.items()))
        n_shown += 1
        if n_shown >= 12:
            break
    if not n_shown:
        print("(none — all models agree)")
    print()


if __name__ == "__main__":
    main()
