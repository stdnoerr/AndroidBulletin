"""Retry only the failed cells of a previous head_to_head run.

Reads ``data/head_to_head_<ts>.json``, finds entries with `error`, retries
just those (model, cve_id) pairs, writes a new file ``..._retry.json``.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dotenv import load_dotenv
load_dotenv()

from absp.db import store
from absp.fixfinder import llm as ff_llm
from absp.inspect import classify
from scripts.head_to_head import build_items, classify_with_item


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("--db", default="data/absp.sqlite")
    ap.add_argument("--concurrency", type=int, default=4)
    args = ap.parse_args()

    inp = json.loads(Path(args.input).read_text())
    results = inp["results"]
    models = inp["models"]

    failed: list[tuple[str, str]] = []
    for cve_id, by_model in results.items():
        for m in models:
            r = by_model.get(m)
            if r is None or r.get("error"):
                failed.append((cve_id, m))

    if not failed:
        print("nothing to retry")
        return

    print(f"retrying {len(failed)} failed pairs")
    conn = store.connect(args.db)
    cve_ids = sorted({c for c, _ in failed})
    items = build_items(conn, cve_ids)
    clients: dict = {}

    def _run(p):
        cid, model = p
        return cid, model, classify_with_item(items[cid], model, clients)

    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futures = [ex.submit(_run, p) for p in failed]
        for i, fut in enumerate(as_completed(futures), 1):
            cid, model, out = fut.result()
            tag = "ERR" if out.get("error") else f"vt={out.get('vuln_type')}"
            print(f"  [{i}/{len(failed)}] {cid} via {model}: {tag}")
            results[cid][model] = out

    ts = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path = Path(args.input).with_name(Path(args.input).stem + f"_retry_{ts}.json")
    out_path.write_text(json.dumps(inp | {"ts_retry": ts}, indent=2))
    print(f"\nwrote {out_path}")


if __name__ == "__main__":
    main()
