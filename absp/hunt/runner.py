"""End-to-end runner: load findings, run FP filter, render report.

Designed to be invoked on the VM where source + queries + .env all live,
to avoid shuffling 2.8 GB of source between hosts.

Usage on VM:
    python3 -m absp.hunt.runner \\
        --source-root /home/abdr/aosp/frameworks-base \\
        --briefs /home/abdr/work/patterns_briefs \\
        --findings-glob '/home/abdr/results/*.json' \\
        --findings-format semgrep \\
        --concurrency 6 \\
        --out /home/abdr/reports/round1
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections import defaultdict
from pathlib import Path

from absp.hunt.fp_filter import FPFilter, Finding, FilterResult
from absp.hunt.load import load_codeql_sarif, load_semgrep_json
from absp.hunt.registry import lookup as lookup_meta
from absp.hunt.report import write_report

log = logging.getLogger(__name__)


def _gather_findings(globs: list[str], fmt: str) -> list[Finding]:
    findings: list[Finding] = []
    for pattern in globs:
        for path in sorted(Path("/").glob(pattern.lstrip("/")) if pattern.startswith("/")
                            else Path.cwd().glob(pattern)):
            if not path.is_file():
                continue
            log.info("loading %s", path)
            if fmt == "semgrep":
                findings.extend(load_semgrep_json(path))
            elif fmt == "sarif" or fmt == "codeql":
                findings.extend(load_codeql_sarif(path))
            else:
                raise ValueError(f"unknown format: {fmt}")
    return findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-root", required=True, type=Path)
    ap.add_argument("--briefs", type=Path, default=None,
                    help="root of patterns_briefs (Component/Sub.md tree)")
    ap.add_argument("--findings-glob", action="append", required=True,
                    help="glob pattern(s) of finding files; can repeat")
    ap.add_argument("--findings-format", choices=["semgrep", "sarif", "codeql"],
                    required=True)
    ap.add_argument("--concurrency", type=int, default=4)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--limit", type=int, default=None,
                    help="cap total findings filtered (for cost control)")
    ap.add_argument("--dry-run", action="store_true",
                    help="extract context + write JSON, don't call LLM")
    ap.add_argument("--model-aware", default=None)
    ap.add_argument("--model-blind", default=None)
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    findings = _gather_findings(args.findings_glob, args.findings_format)
    log.info("loaded %d findings", len(findings))
    if args.limit:
        findings = findings[: args.limit]
        log.info("capped to %d", len(findings))

    kw = {}
    if args.model_aware:
        kw["model_aware"] = args.model_aware
    if args.model_blind:
        kw["model_blind"] = args.model_blind

    filt = FPFilter(
        source_root=args.source_root,
        brief_root=args.briefs,
        concurrency=args.concurrency,
        dry_run=args.dry_run,
        **kw,
    )

    start = time.time()
    results: list[FilterResult] = []
    total = len(findings)

    def progress(done: int, n: int):
        elapsed = time.time() - start
        if done % 5 == 0 or done == n:
            log.info("progress: %d/%d (%.1f%% in %.0fs)",
                     done, n, 100 * done / n, elapsed)

    results = filt.filter_batch(findings, progress_cb=progress)
    log.info("filter done in %.0fs", time.time() - start)

    # Cost tally
    total_in = sum((r.aware.in_tokens if r.aware else 0)
                   + (r.blind.in_tokens if r.blind else 0) for r in results)
    total_out = sum((r.aware.out_tokens if r.aware else 0)
                    + (r.blind.out_tokens if r.blind else 0) for r in results)
    log.info("token usage: %d in, %d out", total_in, total_out)

    # Group by query_id
    by_q = defaultdict(list)
    for r in results:
        by_q[r.finding.query_id].append(r)

    descs = {qid: lookup_meta(qid).get("description", "") for qid in by_q}

    counts = write_report(by_q, descs, args.out)
    log.info("report written: %s", args.out)
    for qid, n in counts.items():
        log.info("  %s: %d findings", qid, n)

    # Cost summary stays in args.out for the user
    cost_summary = {
        "elapsed_s": round(time.time() - start, 1),
        "total_findings": len(results),
        "tokens_in": total_in,
        "tokens_out": total_out,
        "by_query": dict(counts),
    }
    (args.out / "_run_summary.json").write_text(json.dumps(cost_summary, indent=2))


if __name__ == "__main__":
    main()
