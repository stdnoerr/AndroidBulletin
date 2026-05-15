"""Head-to-head LLM classification benchmark.

Pick a stratified sample of confirmed CVEs (span bug classes, components,
severities). Run each model on each CVE. Persist the raw verdicts to a JSON
file under ``data/head_to_head_<ts>.json`` and emit a markdown summary.

Use:
    .venv/bin/python scripts/head_to_head.py \
        --models claude-sonnet-4-6,gpt-5,kimi-k2.6 \
        --sample 25
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# Allow running as a script.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dotenv import load_dotenv

load_dotenv()

from absp.db import store
from absp.fixfinder import llm as ff_llm
from absp.inspect import classify

logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s %(message)s")
log = logging.getLogger("h2h")
logging.getLogger("absp").setLevel(logging.WARNING)


def stratified_sample(conn, n: int, seed: int = 42) -> list[str]:
    """Pick CVEs covering distinct bulletin_components, with mix of severities.
    Avoids picking 25 boring 'Framework / EoP / Medium' CVEs."""
    rows = conn.execute(
        """SELECT cve_id, bulletin_component, severity, type
           FROM cve
           WHERE fix_state = 'confirmed'
             AND EXISTS (SELECT 1 FROM fix_commit fc WHERE fc.cve_id = cve.cve_id)"""
    ).fetchall()
    import random
    rng = random.Random(seed)
    rng.shuffle(rows)
    by_comp: dict[str, list] = {}
    for r in rows:
        comp = r["bulletin_component"] or "(none)"
        by_comp.setdefault(comp, []).append(r["cve_id"])
    # Round-robin across components.
    picked: list[str] = []
    while len(picked) < n and any(by_comp.values()):
        for comp, lst in list(by_comp.items()):
            if not lst:
                del by_comp[comp]
                continue
            picked.append(lst.pop(0))
            if len(picked) >= n:
                break
    return picked[:n]


def build_items(conn, cve_ids: list[str]) -> dict[str, dict]:
    """Pre-build work items sequentially (sqlite3 connections are not
    thread-safe). Returns ``cve_id -> work_item`` dict."""
    items: dict[str, dict] = {}
    for cve_id in cve_ids:
        cve_row = conn.execute(
            """SELECT cve_id, type, severity, affected_versions, bulletin_section,
                      bulletin_component, sub_component, first_seen_month
               FROM cve WHERE cve_id = ?""",
            (cve_id,),
        ).fetchone()
        if cve_row is None:
            continue
        item = classify._build_work_item(conn, cve_row)
        if item is not None:
            items[cve_id] = item
    return items


def classify_with_item(item: dict, model: str, clients: dict) -> dict:
    """Run one LLM classification on a pre-built work item. Pure CPU/HTTP,
    safe to call from a worker thread. ``clients[backend]`` reused across calls."""
    backend = ff_llm.detect_backend(model)
    if backend == ff_llm.BACKEND_NONE:
        return {"error": f"no backend for {model}"}
    client = clients.get(backend)
    if client is None:
        client = clients[backend] = ff_llm._build_client(backend)
    t0 = time.time()
    try:
        cls = classify._classify_one(client, backend, item, model)
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}", "elapsed_s": round(time.time() - t0, 2)}
    elapsed = time.time() - t0
    if cls is None:
        return {"error": "classify_one returned None", "elapsed_s": round(elapsed, 2)}
    return {
        "vuln_type": cls.vuln_type,
        "trigger_surface": cls.trigger_surface,
        "exploit_primitive": cls.exploit_primitive,
        "confidence": cls.confidence,
        "rationale": cls.rationale,
        "model": cls.model,
        "backend": cls.backend,
        "elapsed_s": round(elapsed, 2),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="data/absp.sqlite")
    ap.add_argument("--models", required=True,
                    help="comma-sep list, e.g. 'claude-sonnet-4-6,gpt-5,kimi-k2.6'")
    ap.add_argument("--sample", type=int, default=25)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--concurrency", type=int, default=4)
    args = ap.parse_args()

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    conn = store.connect(args.db)

    cve_ids = stratified_sample(conn, args.sample, seed=args.seed)
    print(f"sampled {len(cve_ids)} CVEs across components")

    print("pre-building work items (fetching diffs + NVD)...")
    items = build_items(conn, cve_ids)
    print(f"  built {len(items)}/{len(cve_ids)} items")
    cve_ids = list(items.keys())

    # Run every (cve, model) pair in parallel.
    pairs = [(cve_id, model) for cve_id in cve_ids for model in models]
    print(f"dispatching {len(pairs)} calls (concurrency={args.concurrency})")

    results: dict[str, dict[str, dict]] = {cve_id: {} for cve_id in cve_ids}
    clients: dict = {}  # backend -> client, shared across threads (SDKs are thread-safe)

    def _run(pair):
        cve_id, model = pair
        out = classify_with_item(items[cve_id], model, clients)
        return cve_id, model, out

    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futures = [ex.submit(_run, p) for p in pairs]
        done = 0
        for fut in as_completed(futures):
            cve_id, model, out = fut.result()
            results[cve_id][model] = out
            done += 1
            err = out.get("error")
            tag = "ERR" if err else f"vt={out.get('vuln_type')}"
            print(f"  [{done}/{len(pairs)}] {cve_id} via {model}: {tag}")

    ts = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path = Path(f"data/head_to_head_{ts}.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({
        "ts": ts, "models": models, "sample_size": len(cve_ids),
        "seed": args.seed, "results": results,
    }, indent=2))
    print(f"\nwrote {out_path}")
    print("\nrun: .venv/bin/python scripts/head_to_head_summary.py", out_path)


if __name__ == "__main__":
    main()
