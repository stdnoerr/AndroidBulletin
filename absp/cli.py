"""Click-based CLI for the Android Security Bulletin pipeline.

Run ``absp --help`` for a summary. Typical monthly invocation::

    absp pipeline --month 2025-04
    absp report --device pixel7
    absp report --device a34_5g
"""
from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

import click

# Load .env from the project root (or any parent of CWD) so ANTHROPIC_API_KEY /
# OPENAI_API_KEY land in os.environ before any backend probe runs.
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env",
                override=False)
    load_dotenv(override=False)  # also pick up CWD .env if different
except ImportError:
    pass

from absp.components import classify as cclassify
from absp.db import store
from absp.fixfinder import candidates as ff_candidates
from absp.fixfinder import llm as ff_llm
from absp.fixfinder import rank as ff_rank
from absp.ingest import fetch as ingest_fetch
from absp.ingest import google_parser, normalize
from absp.ingest import mediatek_parser, qualcomm_parser, samsung_parser, vendor_normalize
from absp.inspect import classify as inspect_classify
from absp.inspect import extract as inspect_extract
from absp.patterns import aggregate as patterns_aggregate
from absp.patterns import extract as patterns_extract
from absp.patterns import render as patterns_render
from absp.patterns import serialize as patterns_serialize
from absp.report import per_cve as report_per_cve
from absp.report import per_device
from absp.resolve import gitiles

DEFAULT_DB = Path("data") / "absp.sqlite"

GOOGLE_STREAMS = ("android", "pixel")
ALL_STREAMS = GOOGLE_STREAMS + ("samsung", "qualcomm", "mediatek", "arm")


def _setup_logging(verbose: int) -> None:
    level = logging.WARNING
    if verbose == 1:
        level = logging.INFO
    elif verbose >= 2:
        level = logging.DEBUG
    logging.basicConfig(level=level, format="%(levelname)s %(name)s %(message)s")


@click.group()
@click.option("-v", "--verbose", count=True, help="-v for INFO, -vv for DEBUG")
@click.option("--db", type=click.Path(path_type=Path), default=DEFAULT_DB,
              help="SQLite database path.")
@click.pass_context
def cli(ctx: click.Context, verbose: int, db: Path) -> None:
    _setup_logging(verbose)
    ctx.ensure_object(dict)
    ctx.obj["db"] = db


def _parse_streams(streams_arg: str) -> list[str]:
    if streams_arg == "all":
        return list(ALL_STREAMS)
    if streams_arg == "google":
        return list(GOOGLE_STREAMS)
    out = [s.strip() for s in streams_arg.split(",") if s.strip()]
    unknown = [s for s in out if s not in ALL_STREAMS]
    if unknown:
        raise click.BadParameter(f"unknown streams: {unknown}; valid: {ALL_STREAMS}")
    return out


# ---------------------------------------------------------------------------
# ingest
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--month", required=True, help="Bulletin month, YYYY-MM or YYYY-MM-01.")
@click.option("--streams", default="google", show_default=True,
              help="Comma-separated stream names, or 'google' / 'all'.")
@click.option("--from-disk", type=click.Path(path_type=Path),
              help="Skip fetch; ingest pre-saved HTML from this directory "
                   "(expects <streams>/<YYYY-MM-01>.html layout).")
@click.pass_context
def ingest(ctx: click.Context, month: str, streams: str, from_disk: Path | None) -> None:
    """Fetch + parse + persist a bulletin month."""
    streams_list = _parse_streams(streams)
    conn = store.connect(ctx.obj["db"])

    for stream in streams_list:
        if stream not in GOOGLE_STREAMS and stream not in ("samsung", "mediatek", "qualcomm"):
            click.echo(f"  [skip] {stream}: parser not implemented yet", err=True)
            continue
        if from_disk is not None:
            path = from_disk / stream / f"{ingest_fetch.normalize_month(month)}.html"
            if not path.exists():
                click.echo(f"  [skip] {stream}: {path} not found", err=True)
                continue
            body = path.read_bytes()
            import hashlib
            sha = hashlib.sha256(ingest_fetch.stable_content(stream, body)).hexdigest()
            run_id = store.upsert_bulletin_run(conn, month=ingest_fetch.normalize_month(month),
                                                stream=stream, url=f"file://{path}", html_sha256=sha)
        elif stream == "qualcomm":
            # Qualcomm is JS-rendered; needs Playwright. Cache rendered HTML in data/raw.
            from absp.ingest.playwright_fetch import fetch_rendered
            url = ingest_fetch.build_url(stream, month)
            click.echo(f"  rendering {stream} via Playwright (this is slow)...")
            # Wait for the summary table header to appear — that's the signal
            # that the React app has hydrated. domcontentloaded fires too early
            # and we get 0 advisories on slower networks. networkidle would be
            # ideal but the docs CDN keeps a long-poll connection open which
            # times out / resets if we wait for it.
            body = fetch_rendered(url, timeout_ms=60_000,
                                   wait_selector='th:has-text("Public ID")')
            if body is None:
                click.echo(f"  [skip] {stream}: render failed")
                continue
            if b"Public ID" not in body:
                click.echo(f"  [skip] {stream}: hydration incomplete (no advisories)")
                continue
            import hashlib
            sha = hashlib.sha256(body).hexdigest()
            from pathlib import Path as _Path
            normalized_month = ingest_fetch.normalize_month(month)
            raw_dir = _Path("data") / "raw" / stream / normalized_month
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / f"{sha[:12]}.html").write_bytes(body)
            run_id = store.upsert_bulletin_run(conn, month=normalized_month,
                                                stream=stream, url=url, html_sha256=sha)
        else:
            r = ingest_fetch.fetch_one(conn, stream=stream, month=month)
            if r.status != 200 or r.html_path is None:
                click.echo(f"  [skip] {stream}: status {r.status}")
                continue
            body = r.html_path.read_bytes()
            run_id = r.bulletin_run_id

        if stream in GOOGLE_STREAMS:
            bulletin = google_parser.parse_bulletin(
                body, month=ingest_fetch.normalize_month(month), stream=stream
            )
            counts = normalize.persist(conn, bulletin, bulletin_run_id=run_id)
            click.echo(f"  [ok]   {stream}: cves={counts['cves']} refs={counts['references']} "
                       f"warnings={counts['warnings']}")
        elif stream == "mediatek":
            vbulletin = mediatek_parser.parse_bulletin(
                body, month=ingest_fetch.normalize_month(month)
            )
            counts = vendor_normalize.persist(conn, vbulletin, bulletin_run_id=run_id)
            click.echo(f"  [ok]   {stream}: advisories={counts['advisories']} "
                       f"with_cve={counts['with_cve_id']} warnings={counts['warnings']}")
        elif stream == "samsung":
            vbulletin = samsung_parser.parse_bulletin(body, month=ingest_fetch.normalize_month(month))
            counts = vendor_normalize.persist(conn, vbulletin, bulletin_run_id=run_id)
            click.echo(f"  [ok]   {stream}: advisories={counts['advisories']} "
                       f"with_cve={counts['with_cve_id']} warnings={counts['warnings']}")
        elif stream == "qualcomm":
            vbulletin = qualcomm_parser.parse_bulletin(body, month=ingest_fetch.normalize_month(month))
            counts = vendor_normalize.persist(conn, vbulletin, bulletin_run_id=run_id)
            click.echo(f"  [ok]   {stream}: advisories={counts['advisories']} "
                       f"with_cve={counts['with_cve_id']} warnings={counts['warnings']}")


# ---------------------------------------------------------------------------
# resolve
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--no-recover", is_flag=True,
              help="Skip the 404-recovery pass (Bug:-trailer search across security-release branches).")
@click.pass_context
def resolve(ctx: click.Context, no_recover: bool) -> None:
    """Resolve all 'aosp-commit' references via Gitiles JSON → fix_commit rows."""
    conn = store.connect(ctx.obj["db"])
    stats = gitiles.resolve_bulletin_links(conn)
    click.echo(f"  resolved={stats['refs_resolved']}  fix_commits={stats['fix_commits']}")
    if stats.get("skipped_known_stale"):
        click.echo(f"  skipped {stats['skipped_known_stale']} known-stale URLs (already recovered)")
    if stats.get("missing_404"):
        click.echo(f"  fresh 404s: {stats['missing_404']}  "
                   f"rewound to pending: {stats['rewound_to_pending']}")
    if stats.get("errored"):
        click.echo(f"  other errors: {stats['errored']}")

    # CodeLinaro (Qualcomm open-source) commits live on a separate GitLab host;
    # gitiles parser drops them on the floor. Resolve them here.
    from absp.resolve import codelinaro
    cl_stats = codelinaro.resolve_codelinaro_links(conn)
    if cl_stats["considered"]:
        click.echo(f"  codelinaro: considered={cl_stats['considered']}  "
                   f"fix_commits={cl_stats['fix_commits']}  missing={cl_stats['missing']}")

    if not no_recover and stats.get("missing_404"):
        from absp.resolve import recover
        rstats = recover.recover_via_bug_trailer(conn)
        click.echo(f"  recovery: searched={rstats['searched']}  "
                   f"recovered={rstats['recovered']}  remaining={rstats['remaining']}")


# ---------------------------------------------------------------------------
# inspect
# ---------------------------------------------------------------------------

@cli.command()
@click.pass_context
def inspect(ctx: click.Context) -> None:
    """Fetch + parse diffs for every fix_commit lacking insertion/deletion counts."""
    conn = store.connect(ctx.obj["db"])
    stats = inspect_extract.apply_to_db(conn)
    click.echo(f"  summarized={stats['summarized']}  failed={stats['failed']} "
               f"considered={stats['considered']}")


# ---------------------------------------------------------------------------
# classify
# ---------------------------------------------------------------------------

@cli.command()
@click.pass_context
def classify(ctx: click.Context) -> None:
    """Apply path-prefix component map to every CVE with at least one fix_commit."""
    conn = store.connect(ctx.obj["db"])
    stats = cclassify.apply_to_db(conn)
    click.echo(f"  classified CVEs updated: {stats['updated']}")


# ---------------------------------------------------------------------------
# pipeline
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--component", multiple=True,
              help="Restrict search to specific bulletin components (repeatable).")
@click.option("--cve", "cve_filter", multiple=True,
              help="Restrict to specific CVE IDs (repeatable). Useful with --llm-compare.")
@click.option("--no-llm", is_flag=True,
              help="Skip the LLM rerank pass for ambiguous candidates.")
@click.option("--llm-compare", is_flag=True,
              help="Audit mode: feed the LLM bug-trailer matches PLUS subject-keyword speculative "
                   "candidates in the bulletin date window, and print agreement vs the "
                   "deterministic ranker. Does NOT modify the database.")
@click.option("--llm-compare-unfiltered", is_flag=True,
              help="Like --llm-compare, but disable the subject-keyword filter — feed every "
                   "commit in the bulletin date window and let the LLM judge unaided. "
                   "More tokens; explicit-audit only.")
@click.option("--model", default=ff_llm.DEFAULT_MODEL, show_default=True,
              help="LLM model to use when --llm-compare or LLM rerank fires.")
@click.option("--llm-concurrency", default=ff_llm.DEFAULT_LLM_CONCURRENCY, show_default=True,
              type=int, help="Number of concurrent LLM calls (parallelizes per-CVE prompts).")
@click.pass_context
def fixfinder(ctx: click.Context, component: tuple[str, ...], cve_filter: tuple[str, ...],
              no_llm: bool, llm_compare: bool, llm_compare_unfiltered: bool,
              model: str, llm_concurrency: int) -> None:
    """Search public AOSP security branches for fixes to pending CVEs."""
    conn = store.connect(ctx.obj["db"])

    # Either compare flag implies running the LLM. --llm-compare-unfiltered
    # implies --llm-compare semantics (read-only audit).
    compare_mode = llm_compare or llm_compare_unfiltered
    backend = ff_llm.detect_backend(model)
    if compare_mode and backend == ff_llm.BACKEND_NONE:
        click.echo("  --llm-compare requested but no LLM backend available", err=True)
        click.echo("  set ANTHROPIC_API_KEY / OPENAI_API_KEY, or install Claude Code", err=True)
        ctx.exit(2)
    if compare_mode:
        click.echo(f"  LLM backend: {backend}  model: {model}  "
                   f"mode: {'unfiltered' if llm_compare_unfiltered else 'keyword'}")

    pending = ff_candidates.list_pending(conn)
    if component:
        pending = [p for p in pending if p.bulletin_component in component]
    if cve_filter:
        wanted = set(cve_filter)
        pending = [p for p in pending if p.cve_id in wanted]
        if compare_mode:
            confirmed_to_audit = _load_audit_targets(conn, wanted)
            pending = pending + [p for p in confirmed_to_audit
                                 if p.cve_id not in {q.cve_id for q in pending}]
    click.echo(f"  CVEs eligible: {len(pending)}")
    if not pending:
        return
    cands = ff_candidates.find_candidates(
        conn, pending=pending,
        speculative=compare_mode,
        unfiltered=llm_compare_unfiltered,
    )
    if compare_mode:
        from collections import Counter as _Counter
        breakdown = _Counter(c.match_reason for c in cands)
        click.echo(f"  candidates found: {len(cands)}  ({dict(breakdown)})")
    else:
        click.echo(f"  candidates found: {len(cands)}")
    if not cands:
        return
    scored = [ff_rank.score(c) for c in cands]

    if compare_mode:
        reports = ff_llm.compare_with_llm(conn, candidates=cands, model=model,
                                            backend=backend, concurrency=llm_concurrency)
        _print_compare_reports(reports)
        return  # read-only audit; do NOT persist

    rstats = ff_rank.persist_high_confidence(conn, scored)
    click.echo(f"  auto-confirmed: {rstats['cves_confirmed']} CVEs / "
               f"{rstats['persisted']} fix_commits")
    if not no_llm and rstats["below_threshold"] > 0:
        if backend == ff_llm.BACKEND_NONE:
            click.echo("  LLM rerank skipped: no backend available")
            return
        lstats = ff_llm.rerank_ambiguous(conn, candidates=cands, model=model,
                                          backend=backend, concurrency=llm_concurrency)
        click.echo(f"  LLM rerank ({backend}): considered={lstats['cves_considered']} "
                   f"picked={lstats['cves_picked']} commits={lstats['fix_commits']}")


def _load_audit_targets(conn: store.sqlite3.Connection, cve_ids: set[str]
                        ) -> list[ff_candidates.PendingCVE]:
    """For --llm-compare with --cve, allow already-confirmed CVEs to be re-walked."""
    import json as _json
    placeholders = ",".join(["?"] * len(cve_ids))
    rows = conn.execute(
        f"""SELECT c.cve_id, c.bulletin_component, c.affected_versions, c.first_seen_month,
                   GROUP_CONCAT(DISTINCT cr.buganizer_id) AS bugs
            FROM cve c JOIN cve_reference cr ON cr.cve_id = c.cve_id
            WHERE c.cve_id IN ({placeholders}) AND cr.buganizer_id IS NOT NULL
            GROUP BY c.cve_id""",
        tuple(cve_ids),
    ).fetchall()
    out: list[ff_candidates.PendingCVE] = []
    for r in rows:
        bugs = sorted({b for b in (r["bugs"] or "").split(",") if b})
        if not bugs:
            continue
        try:
            versions = _json.loads(r["affected_versions"]) if r["affected_versions"] else None
        except (TypeError, _json.JSONDecodeError):
            versions = None
        out.append(ff_candidates.PendingCVE(
            cve_id=r["cve_id"], bulletin_component=r["bulletin_component"] or "",
            affected_versions=versions, bulletin_month=r["first_seen_month"], bug_ids=bugs,
        ))
    return out


def _print_compare_reports(reports: list) -> None:
    if not reports:
        click.echo("  no comparison reports (no candidates or LLM unavailable)")
        return
    counts = {"full": 0, "partial": 0, "disagree": 0, "llm-empty": 0}
    for r in reports:
        counts[r.agreement] = counts.get(r.agreement, 0) + 1
    click.echo(f"  comparison: full={counts['full']} partial={counts['partial']} "
               f"disagree={counts['disagree']} llm-empty={counts['llm-empty']}")
    for r in reports:
        marker = {"full": "✓", "partial": "~", "disagree": "✗", "llm-empty": "·"}[r.agreement]
        click.echo(f"  {marker} {r.cve_id} [{r.agreement}]")
        if r.both:
            click.echo(f"      both:        {sorted(h[:12] for h in r.both)}")
        if r.deterministic_only:
            click.echo(f"      det only:    {sorted(h[:12] for h in r.deterministic_only)}")
        if r.llm_only:
            click.echo(f"      LLM only:    {sorted(h[:12] for h in r.llm_only)}")
        if r.llm_analysis:
            click.echo(f"      analysis:    {r.llm_analysis}")
        for h, rationale in r.llm_rationales.items():
            if rationale:
                click.echo(f"      pick  {h[:12]}: {rationale}")
        for rej in r.llm_rejections:
            click.echo(f"      rejct {rej.commit_hash[:12]}: {rej.reason}")


@cli.command()
@click.option("--month", required=True)
@click.option("--streams", default="google", show_default=True)
@click.option("--from-disk", type=click.Path(path_type=Path))
@click.option("--no-fixfinder", is_flag=True, help="Skip the fix-finder pass.")
@click.option("--no-llm", is_flag=True, help="Skip LLM rerank within the fix-finder pass.")
@click.pass_context
def pipeline(ctx: click.Context, month: str, streams: str, from_disk: Path | None,
             no_fixfinder: bool, no_llm: bool) -> None:
    """Run ingest → resolve → fixfinder → inspect → classify in one call."""
    ctx.invoke(ingest, month=month, streams=streams, from_disk=from_disk)
    ctx.invoke(resolve)
    if not no_fixfinder:
        ctx.invoke(fixfinder, component=(), no_llm=no_llm)
    ctx.invoke(inspect)
    ctx.invoke(classify)


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--device", "device_key", required=True,
              type=click.Choice(sorted(per_device.DEVICE_PROFILES.keys())))
@click.option("--output-dir", type=click.Path(path_type=Path),
              default=Path("reports") / "devices", show_default=True)
@click.pass_context
def report(ctx: click.Context, device_key: str, output_dir: Path) -> None:
    """Render per-device open-CVE markdown report."""
    path = per_device.write_report(device_key, db_path=ctx.obj["db"], output_dir=output_dir)
    click.echo(f"  wrote {path}  ({path.stat().st_size} bytes)")


@cli.command(name="report-all")
@click.option("--output-dir", type=click.Path(path_type=Path),
              default=Path("reports") / "devices", show_default=True)
@click.pass_context
def report_all(ctx: click.Context, output_dir: Path) -> None:
    """Render reports for every known device profile."""
    for k in sorted(per_device.DEVICE_PROFILES.keys()):
        path = per_device.write_report(k, db_path=ctx.obj["db"], output_dir=output_dir)
        click.echo(f"  {k}: {path}  ({path.stat().st_size} bytes)")


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------

@cli.command(name="eval-fixfinder")
@click.option("--sample", default=20, show_default=True, type=int,
              help="How many confirmed CVEs to hold out and try to re-discover.")
@click.option("--seed", default=None, type=int, help="RNG seed for reproducible sampling.")
@click.option("--component", default=None, help="Restrict the eval to one bulletin component.")
@click.option("--cve", "cve_filter", multiple=True,
              help="Use these specific CVEs as the held-out sample (overrides --sample).")
@click.option("--no-llm", is_flag=True, help="Skip LLM rerank in the eval run.")
@click.option("--unfiltered", is_flag=True,
              help="Disable subject-keyword speculative filter for this eval.")
@click.option("--model", default=ff_llm.DEFAULT_MODEL, show_default=True)
@click.option("--llm-concurrency", default=ff_llm.DEFAULT_LLM_CONCURRENCY, show_default=True,
              type=int)
@click.option("--verbose-cve/--no-verbose-cve", default=True, show_default=True,
              help="Print per-CVE diagnostic lines.")
@click.pass_context
def eval_fixfinder(ctx: click.Context, sample: int, seed: int | None,
                   component: str | None, cve_filter: tuple[str, ...],
                   no_llm: bool, unfiltered: bool, model: str,
                   llm_concurrency: int, verbose_cve: bool) -> None:
    """Hold out N confirmed CVEs, re-run the pipeline against them, score.

    Always rolls back DB changes — your live catalog is untouched.
    """
    from absp.fixfinder import eval as ff_eval
    conn = store.connect(ctx.obj["db"])
    if cve_filter:
        cve_ids = list(cve_filter)
    else:
        cve_ids = ff_eval.sample_confirmed(conn, n=sample, seed=seed, component=component)
    click.echo(f"  evaluating {len(cve_ids)} CVEs"
               f"{f' (component={component})' if component else ''}"
               f" use_llm={not no_llm} model={model}")
    if not cve_ids:
        click.echo("  no eligible CVEs to sample"); return

    summary = ff_eval.run_eval(
        conn, cve_ids, use_llm=not no_llm, model=model, unfiltered=unfiltered,
        llm_concurrency=llm_concurrency,
    )
    agg = summary.aggregate()
    click.echo(f"  recall@1={agg['recall@1']:.0%}  recall@all={agg['recall@all']:.0%}  "
               f"strict_full={agg['strict_full_set']:.0%}  fp_rate={agg['fp_rate_within_hits']:.0%}  "
               f"no_candidates={agg['no_candidates']}/{agg['n']}")
    if verbose_cve:
        for r in summary.by_cve:
            mark = "✓" if r.recall_at_1 else ("~" if r.recall_any else "✗")
            sub = f"/{r.sub_component}" if r.sub_component else ""
            top = f"{r.top_pick[:12]}@{r.top_confidence:.2f}" if r.top_pick else r.note or "—"
            tail = ""
            if r.recall_any and not r.recall_at_1:
                tail = f"  (truth ⊂ picks but top-pick wrong)"
            elif not r.recall_any and r.picked:
                tail = f"  fp={len(r.false_positives)}"
            click.echo(f"  {mark} {r.cve_id} [{r.component}{sub}] picked={top} truth={sorted(h[:12] for h in r.truth)}{tail}")


@cli.command(name="eval-sweep")
@click.option("--sample", default=20, show_default=True, type=int,
              help="CVEs per seed.")
@click.option("--seeds", default="1,2,3", show_default=True,
              help="Comma-separated list of RNG seeds; one eval run per seed.")
@click.option("--component", default=None, help="Restrict to one bulletin component.")
@click.option("--no-llm", is_flag=True, help="Skip LLM rerank in every run.")
@click.option("--unfiltered", is_flag=True, help="Disable speculative subject-keyword filter.")
@click.option("--model", default=ff_llm.DEFAULT_MODEL, show_default=True)
@click.option("--llm-concurrency", default=ff_llm.DEFAULT_LLM_CONCURRENCY, show_default=True,
              type=int)
@click.pass_context
def eval_sweep(ctx: click.Context, sample: int, seeds: str, component: str | None,
                no_llm: bool, unfiltered: bool, model: str, llm_concurrency: int) -> None:
    """Run eval-fixfinder across multiple RNG seeds and aggregate.

    Reports mean ± standard-deviation across seeds for each metric. Use to
    measure whether prompt/code changes actually move the needle vs run-to-run
    sample noise.
    """
    from absp.fixfinder import eval as ff_eval
    import statistics
    seed_list = [int(s.strip()) for s in seeds.split(",") if s.strip()]
    conn = store.connect(ctx.obj["db"])
    metric_keys = ("recall@1", "recall@all", "strict_full_set", "fp_rate_within_hits")
    per_seed: list[dict] = []
    for seed in seed_list:
        cve_ids = ff_eval.sample_confirmed(conn, n=sample, seed=seed, component=component)
        click.echo(f"  seed={seed}  sampled={len(cve_ids)} CVEs")
        if not cve_ids:
            continue
        summary = ff_eval.run_eval(
            conn, cve_ids,
            use_llm=not no_llm, model=model, unfiltered=unfiltered,
            llm_concurrency=llm_concurrency,
        )
        agg = summary.aggregate()
        per_seed.append(agg)
        click.echo(f"    recall@1={agg['recall@1']:.0%}  recall@all={agg['recall@all']:.0%}  "
                   f"strict_full={agg['strict_full_set']:.0%}  "
                   f"fp_rate={agg['fp_rate_within_hits']:.0%}  "
                   f"no_candidates={agg['no_candidates']}/{agg['n']}")
    if not per_seed:
        click.echo("  no seeds ran"); return

    click.echo("")
    click.echo(f"  Aggregate over {len(per_seed)} seeds:")
    for k in metric_keys:
        vals = [s[k] for s in per_seed]
        mean = statistics.mean(vals)
        stdev = statistics.stdev(vals) if len(vals) > 1 else 0.0
        click.echo(f"    {k:24s}  mean={mean:.0%}  ±stdev={stdev:.0%}  "
                   f"(values: {[f'{v:.0%}' for v in vals]})")


@cli.command(name="window-tune")
@click.option("--cve", "cve_filter", multiple=True,
              help="CVEs to evaluate. If omitted, samples up to --sample confirmed CVEs.")
@click.option("--sample", default=10, show_default=True, type=int,
              help="When --cve not given, sample this many random already-confirmed CVEs.")
@click.option("--days", "days_list", multiple=True, type=int,
              default=(30, 90, 180, 365, 730, 1095),
              help="Window-before-bulletin sizes (days) to evaluate.")
@click.option("--unfiltered", is_flag=True,
              help="Disable subject-keyword filter — measures the raw date-window candidate pool.")
@click.pass_context
def window_tune(ctx: click.Context, cve_filter: tuple[str, ...], sample: int,
                days_list: tuple[int, ...], unfiltered: bool) -> None:
    """Sweep the speculative date-window cap and report candidate counts + recall.

    For each window size, walk the search universe of the chosen CVEs and report:
    - **candidates**: total speculative candidates produced
    - **recall**: fraction of CVEs whose deterministic-known fix commit appears
      in the speculative pool (i.e., the LLM would have a chance of picking it).

    Output guides the choice of ``MAX_WINDOW_DAYS_BEFORE`` for the production path.
    """
    import json as _json
    conn = store.connect(ctx.obj["db"])
    if cve_filter:
        wanted = set(cve_filter)
    else:
        rows = conn.execute(
            """SELECT DISTINCT cve_id FROM cve
               WHERE fix_state = 'confirmed' AND cve_id IN (
                 SELECT cve_id FROM fix_commit
               ) ORDER BY RANDOM() LIMIT ?""",
            (sample,),
        ).fetchall()
        wanted = {r["cve_id"] for r in rows}
    if not wanted:
        click.echo("  no CVEs to evaluate")
        return
    click.echo(f"  evaluating {len(wanted)} CVEs across windows={list(days_list)}"
               f"{' (unfiltered)' if unfiltered else ''}")

    # Pre-load each CVE's known-good fix_commit hashes (the ground truth we
    # measure recall against).
    truth: dict[str, set[str]] = {}
    targets: list[ff_candidates.PendingCVE] = _load_audit_targets(conn, wanted)
    for cid in wanted:
        rows = conn.execute(
            "SELECT commit_hash FROM fix_commit WHERE cve_id = ?", (cid,)
        ).fetchall()
        truth[cid] = {r["commit_hash"] for r in rows}

    click.echo("  days  candidates  cves_with_truth_in_pool  recall")
    for days in sorted(days_list):
        ff_candidates.MAX_WINDOW_DAYS_BEFORE = days  # monkeypatch the cap for this run
        cands = ff_candidates.find_candidates(
            conn, pending=targets, speculative=True, unfiltered=unfiltered,
        )
        # Per-CVE: did any candidate hash match the truth?
        per_cve: dict[str, set[str]] = {}
        for c in cands:
            per_cve.setdefault(c.cve_id, set()).add(c.commit_hash)
        hits = sum(1 for cid in wanted if truth.get(cid, set()) & per_cve.get(cid, set()))
        recall = hits / len(wanted) if wanted else 0.0
        click.echo(f"  {days:5d}  {len(cands):10d}  {hits:23d}  {recall:.0%}")


@cli.command(name="vuln-classify")
@click.option("--cve", "cve_filter", multiple=True,
              help="Specific CVE IDs to classify (repeatable). Default: every confirmed CVE that doesn't yet have a classification.")
@click.option("--reclassify", is_flag=True, help="Re-classify already-classified CVEs.")
@click.option("--model", default=ff_llm.DEFAULT_MODEL, show_default=True)
@click.option("--llm-concurrency", default=ff_llm.DEFAULT_LLM_CONCURRENCY, show_default=True,
              type=int)
@click.pass_context
def vuln_classify(ctx: click.Context, cve_filter: tuple[str, ...], reclassify: bool,
                   model: str, llm_concurrency: int) -> None:
    """LLM classify confirmed CVEs by vuln_type / trigger_surface / exploit_primitive."""
    conn = store.connect(ctx.obj["db"])
    stats = inspect_classify.classify_cves(
        conn,
        cve_ids=list(cve_filter) if cve_filter else None,
        model=model,
        concurrency=llm_concurrency,
        only_unclassified=not reclassify,
    )
    click.echo(f"  considered: {stats['considered']}  classified: {stats['classified']}")


@cli.command(name="report-cves")
@click.option("--output-dir", type=click.Path(path_type=Path),
              default=Path("reports"), show_default=True)
@click.option("--cve", "cve_filter", multiple=True,
              help="Render only these CVEs.")
@click.option("--all-states", is_flag=True,
              help="Render even pending/vendor-closed CVEs (default: confirmed only).")
@click.pass_context
def report_cves(ctx: click.Context, output_dir: Path, cve_filter: tuple[str, ...],
                all_states: bool) -> None:
    """Render per-CVE markdown reports under reports/YYYY-MM/CVE-XXXX-XXXX.md."""
    conn = store.connect(ctx.obj["db"])
    stats = report_per_cve.write_per_cve_reports(
        conn,
        output_root=output_dir,
        only_confirmed=not all_states,
        cve_ids=list(cve_filter) if cve_filter else None,
    )
    click.echo(f"  considered: {stats['considered']}  written: {stats['written']}")


@cli.command(name="patterns")
@click.option("--output-dir", type=click.Path(path_type=Path),
              default=Path("reports") / "patterns", show_default=True)
@click.option("--no-llm", is_flag=True,
              help="Skip the LLM pattern extraction; emit deterministic briefs only.")
@click.option("--model", default=ff_llm.DEFAULT_MODEL, show_default=True)
@click.option("--llm-concurrency", default=2, show_default=True, type=int)
@click.pass_context
def patterns(ctx: click.Context, output_dir: Path, no_llm: bool,
              model: str, llm_concurrency: int) -> None:
    """Build per-(component, sub_component) vulnerability pattern briefs.

    Each bucket gets a markdown brief: distribution of vuln_types / trigger
    surfaces / exploit primitives, hot files and functions, and (when
    --no-llm is not set) LLM-extracted recurring code-shape patterns per
    vuln_type cluster of size ≥3.
    """
    conn = store.connect(ctx.obj["db"])
    buckets = patterns_aggregate.build_buckets(conn)
    click.echo(f"  built {len(buckets)} buckets covering {sum(b.n for b in buckets)} CVEs")

    import json as _json
    patterns_cache = output_dir / "_patterns_cache.json"

    patterns_by_bucket: dict | None = None
    if no_llm:
        # Reuse a previous LLM extraction if one is on disk; cheap re-render.
        if patterns_cache.exists():
            patterns_by_bucket = _json.loads(patterns_cache.read_text())
            click.echo(f"  reusing cached patterns from {patterns_cache}")
        else:
            click.echo(f"  --no-llm and no cache at {patterns_cache} — emitting deterministic-only briefs")
    else:
        click.echo(f"  extracting patterns (model={model}, concurrency={llm_concurrency})")

        def _progress(done: int, total: int, label: str) -> None:
            click.echo(f"    [{done}/{total}] {label}", err=True)

        patterns_by_bucket = patterns_extract.extract_all(
            buckets, model=model, concurrency=llm_concurrency, progress=_progress,
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        patterns_cache.write_text(_json.dumps(patterns_by_bucket, indent=2))
        click.echo(f"  cached extracted patterns to {patterns_cache}")

    stats = patterns_render.write_briefs(buckets, patterns_by_bucket, output_dir)
    click.echo(f"  wrote {stats['written']} briefs + INDEX.md to {output_dir}")

    json_stats = patterns_serialize.write_json_sidecars(
        buckets, patterns_by_bucket, output_dir,
    )
    click.echo(f"  wrote {json_stats['written']} JSON sidecars + INDEX.json")


@cli.command(name="clone-repos")
@click.option("--project", "projects", multiple=True,
              help="Specific AOSP project(s) to clone (repeatable). If omitted, "
                   "clones every project we have ≥1 confirmed bulletin-link fix for.")
@click.option("--update", is_flag=True, help="Also fetch updates for already-cloned repos.")
@click.option("--include-rare", is_flag=True,
              help="Include projects with only 1 historical fix (default: skip).")
@click.option("--max-disk-gb", type=float, default=80.0, show_default=True,
              help="Abort cloning if disk usage exceeds this many GB.")
@click.pass_context
def clone_repos(ctx: click.Context, projects: tuple[str, ...], update: bool,
                include_rare: bool, max_disk_gb: float) -> None:
    """Clone or update bare blobless mirrors of AOSP projects.

    Used by the local-clone fix-finder backend to bypass Gitiles entirely
    for Bug:-trailer search.
    """
    from absp.resolve import git_local
    conn = store.connect(ctx.obj["db"])
    if projects:
        target_projects = list(projects)
    else:
        min_fixes = 1 if include_rare else 2
        rows = conn.execute(
            """SELECT fc.project, COUNT(*) n FROM fix_commit fc
               WHERE fc.source = 'bulletin-link'
               GROUP BY fc.project HAVING n >= ?
               ORDER BY n DESC""", (min_fixes,)
        ).fetchall()
        target_projects = [r["project"] for r in rows
                            if r["project"].startswith(("platform/", "kernel/"))]

    click.echo(f"  target projects: {len(target_projects)}")
    cloned, fetched, failed = 0, 0, 0
    for proj in target_projects:
        bytes_now = git_local.disk_usage()
        if bytes_now / 1e9 > max_disk_gb:
            click.echo(f"  ABORT: disk usage {bytes_now/1e9:.1f}GB exceeds cap {max_disk_gb}GB")
            break
        if git_local.is_cloned(proj):
            if update:
                ok = git_local.fetch(proj)
                fetched += int(ok)
                if not ok:
                    failed += 1
                click.echo(f"  [{'fetch-ok' if ok else 'fetch-fail'}] {proj}")
            continue
        click.echo(f"  cloning {proj} ...")
        ok = git_local.clone(proj)
        cloned += int(ok)
        if not ok:
            failed += 1
        click.echo(f"  [{'clone-ok' if ok else 'clone-fail'}] {proj} (disk={git_local.disk_usage()/1e9:.2f}GB)")
    final_disk = git_local.disk_usage()
    click.echo(f"  done. cloned={cloned} fetched={fetched} failed={failed}  disk={final_disk/1e9:.2f}GB")


# ---------------------------------------------------------------------------
# clones — reproducibility manifest (scripts/clones.yaml)
# ---------------------------------------------------------------------------

_CLONES_MANIFEST = Path("scripts") / "clones.yaml"


def _load_clones_manifest(path: Path = _CLONES_MANIFEST) -> dict:
    import yaml
    if not path.exists():
        raise click.ClickException(f"clones manifest not found at {path}")
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict) or "projects" not in data:
        raise click.ClickException(f"{path}: missing top-level `projects:` list")
    return data


@cli.group()
def clones() -> None:
    """Manage the local AOSP clone corpus via scripts/clones.yaml."""


@clones.command(name="manifest-sync")
@click.option("--fetch", is_flag=True,
              help="Also fetch updates for projects that are already cloned.")
@click.option("--max-disk-gb", type=float, default=80.0, show_default=True)
@click.option("--manifest", "manifest_path", type=click.Path(path_type=Path),
              default=_CLONES_MANIFEST, show_default=True)
@click.pass_context
def clones_manifest_sync(ctx: click.Context, fetch: bool,
                         max_disk_gb: float, manifest_path: Path) -> None:
    """Materialise data/clones/ from the manifest. Idempotent."""
    from absp.resolve import git_local
    manifest = _load_clones_manifest(manifest_path)
    projects = list(manifest["projects"])
    click.echo(f"  manifest projects: {len(projects)}")
    cloned, fetched, present, failed = 0, 0, 0, 0
    for proj in projects:
        if git_local.disk_usage() / 1e9 > max_disk_gb:
            click.echo(f"  ABORT: disk usage exceeds cap {max_disk_gb}GB")
            break
        if git_local.is_cloned(proj):
            present += 1
            if fetch:
                ok = git_local.fetch(proj)
                fetched += int(ok)
                if not ok:
                    failed += 1
                click.echo(f"  [{'fetch-ok' if ok else 'fetch-fail'}] {proj}")
            continue
        click.echo(f"  cloning {proj} ...")
        ok = git_local.clone(proj)
        cloned += int(ok)
        if not ok:
            failed += 1
        click.echo(f"  [{'clone-ok' if ok else 'clone-fail'}] {proj}")
    final = git_local.disk_usage()
    click.echo(f"  done. present={present} cloned={cloned} fetched={fetched} "
               f"failed={failed}  disk={final/1e9:.2f}GB")


@clones.command(name="manifest-list")
@click.option("--manifest", "manifest_path", type=click.Path(path_type=Path),
              default=_CLONES_MANIFEST, show_default=True)
def clones_manifest_list(manifest_path: Path) -> None:
    """Show per-project clone status against the manifest."""
    from absp.resolve import git_local
    manifest = _load_clones_manifest(manifest_path)
    projects = list(manifest["projects"])
    on_disk = sum(1 for p in projects if git_local.is_cloned(p))
    click.echo(f"manifest: {len(projects)} projects, {on_disk} on disk\n")
    for p in projects:
        mark = "OK " if git_local.is_cloned(p) else "MISS"
        click.echo(f"  [{mark}] {p}")


@clones.command(name="manifest-add")
@click.argument("project")
@click.option("--manifest", "manifest_path", type=click.Path(path_type=Path),
              default=_CLONES_MANIFEST, show_default=True)
def clones_manifest_add(project: str, manifest_path: Path) -> None:
    """Append PROJECT to the manifest in sorted order, preserving format."""
    import yaml
    manifest = _load_clones_manifest(manifest_path)
    if project in manifest["projects"]:
        click.echo(f"already in manifest: {project}")
        return
    text = manifest_path.read_text()
    lines = text.splitlines(keepends=True)
    # Find the "projects:" line, then re-emit the section sorted with the new
    # entry inserted. Preserves all comments above the projects: section.
    pidx = next(i for i, ln in enumerate(lines) if ln.strip() == "projects:")
    head = "".join(lines[: pidx + 1])
    projects = sorted(set(manifest["projects"]) | {project})
    body = "".join(f"  - {p}\n" for p in projects)
    manifest_path.write_text(head + body)
    click.echo(f"added: {project}  (manifest now has {len(projects)} projects)")


@cli.command()
@click.pass_context
def doctor(ctx: click.Context) -> None:
    """Run database integrity / anomaly checks.

    Surfaces ingestion bugs and parser regressions:
    - confirmed CVEs with no fix_commit
    - non-canonical fix_state values
    - bulletin_run rows that never got parser_status='parsed'
    - CVE references with malformed buganizer_id values
    - vendor advisories without an advisory_id or CVE
    - fix_commit author dates implausibly distant from bulletin month
    """
    conn = store.connect(ctx.obj["db"])

    def _q(label: str, sql: str, params: tuple = ()) -> int:
        rows = conn.execute(sql, params).fetchall()
        n = len(rows) if isinstance(rows, list) else 0
        marker = "✓" if n == 0 else "⚠"
        click.echo(f"  {marker} {label}: {n}")
        for r in rows[:3]:
            click.echo(f"      {dict(r)}")
        return n

    total_anomalies = 0
    total_anomalies += _q(
        "confirmed CVEs with NO fix_commit",
        """SELECT cve_id, first_seen_month, bulletin_component, notes
           FROM cve c WHERE c.fix_state='confirmed' AND NOT EXISTS
             (SELECT 1 FROM fix_commit fc WHERE fc.cve_id=c.cve_id) LIMIT 5""",
    )
    total_anomalies += _q(
        "non-canonical fix_state",
        """SELECT cve_id, fix_state FROM cve WHERE fix_state NOT IN
           ('pending','candidate','confirmed','vendor-closed','linux-upstream') LIMIT 5""",
    )
    total_anomalies += _q(
        "bulletin_run never parsed",
        "SELECT id, month, stream, parser_status FROM bulletin_run WHERE parser_status='pending' LIMIT 5",
    )
    total_anomalies += _q(
        "CVE references with empty raw_text",
        "SELECT cve_id, ref_type FROM cve_reference WHERE raw_text IS NULL OR raw_text='' LIMIT 5",
    )
    total_anomalies += _q(
        "vendor advisory without ID and CVE",
        "SELECT vendor, severity, technology_area FROM vendor_advisory WHERE vendor_advisory_id IS NULL AND cve_id IS NULL LIMIT 5",
    )
    # All author_date values are normalized to ISO 8601 on write + backfill.
    total_anomalies += _q(
        "fix_commit author_date > 365 days after bulletin",
        """SELECT fc.cve_id, fc.commit_hash, fc.author_date, c.first_seen_month FROM fix_commit fc
           JOIN cve c ON c.cve_id=fc.cve_id
           WHERE fc.author_date IS NOT NULL
             AND substr(fc.author_date,1,10) > date(c.first_seen_month, '+365 days') LIMIT 5""",
    )
    total_anomalies += _q(
        "fix_commit author_date with non-ISO format (should be 0 after normalization)",
        """SELECT id, cve_id, author_date FROM fix_commit
           WHERE author_date IS NOT NULL
             AND author_date NOT GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*' LIMIT 5""",
    )
    total_anomalies += _q(
        "duplicate (cve_id, vendor, vendor_advisory_id) combos",
        """SELECT cve_id, vendor, vendor_advisory_id, COUNT(*) c
           FROM vendor_advisory GROUP BY cve_id, vendor, vendor_advisory_id HAVING c > 1 LIMIT 5""",
    )

    click.echo("")
    click.echo(f"  total anomalies: {total_anomalies}")


@cli.command()
@click.pass_context
def stats(ctx: click.Context) -> None:
    """Print database content summary."""
    conn = store.connect(ctx.obj["db"])
    rows = conn.execute("SELECT COUNT(*) AS c FROM bulletin_run").fetchone()
    click.echo(f"  bulletin_run rows: {rows['c']}")
    click.echo("  CVEs by fix_state:")
    for r in conn.execute("SELECT fix_state, COUNT(*) c FROM cve GROUP BY fix_state ORDER BY c DESC"):
        click.echo(f"    {r['fix_state']:18s} {r['c']}")
    click.echo("  fix_commits:")
    rows = conn.execute("SELECT COUNT(*) c, SUM(CASE WHEN bug_trailer IS NOT NULL THEN 1 ELSE 0 END) wbug FROM fix_commit").fetchone()
    click.echo(f"    total={rows['c']}, with Bug:-trailer={rows['wbug']}")
    click.echo("  multi-commit CVEs:")
    for r in conn.execute("SELECT cve_id, COUNT(*) c FROM fix_commit GROUP BY cve_id HAVING c>1 ORDER BY c DESC LIMIT 5"):
        click.echo(f"    {r['cve_id']}: {r['c']} commits")
    # Hunt-loop state: candidates + triage events
    n_cand = conn.execute("SELECT COUNT(*) c FROM candidate").fetchone()["c"]
    click.echo(f"  candidates: {n_cand}")
    if n_cand:
        click.echo("  candidates by state:")
        # Show all four known states explicitly, even if count is 0, so the
        # "no rows in old states" acceptance check is grep-able.
        seen = {r["state"]: r["c"] for r in conn.execute(
            "SELECT state, COUNT(*) c FROM candidate GROUP BY state ORDER BY c DESC")}
        for s in store.HUNT_STATES:
            click.echo(f"    {s:14s} {seen.get(s, 0)}")
        other = {k: v for k, v in seen.items() if k not in store.HUNT_STATES}
        if other:
            click.echo("  candidates with unknown states (BUG, should be 0):")
            for k, v in sorted(other.items()):
                click.echo(f"    {k:14s} {v}")
    n_events = conn.execute("SELECT COUNT(*) c FROM triage_event").fetchone()["c"]
    if n_events:
        total_cost = conn.execute(
            "SELECT COALESCE(SUM(cost_usd), 0) c FROM triage_event WHERE cost_usd IS NOT NULL"
        ).fetchone()["c"]
        click.echo(f"  triage_events: {n_events}  total spend: ${total_cost:.2f}")


@cli.command(name="poc-batch")
@click.option("--state", default="triage-needed", show_default=True,
              help="Candidate state to process.")
@click.option("--limit", type=int, default=None,
              help="Process at most N candidates (useful for smoke tests).")
@click.option("--workspace", type=click.Path(), default="data/poc_workspace",
              show_default=True, help="Per-candidate project dirs go here.")
@click.option("--concurrency", type=int, default=1, show_default=True)
@click.option("--no-compile", is_flag=True,
              help="Skip the assembleDebug step; only generate + persist specs.")
@click.option("--java-home", envvar="JAVA_HOME", default=None,
              help="JDK 17 root. Defaults to $JAVA_HOME.")
@click.option("--android-sdk-root", envvar="ANDROID_HOME", default=None,
              help="Android SDK root. Defaults to $ANDROID_HOME.")
@click.option("--aosp-root", envvar="ABSP_AOSP_ROOT", type=click.Path(), default=None,
              help="Root of the AOSP `frameworks/base` checkout (the parent that "
                   "contains 'services/', 'core/', etc.). Used to enrich each "
                   "candidate with ±25 lines of source context for the generator. "
                   "Falls back to $ABSP_AOSP_ROOT.")
@click.option("--timeout", "timeout_s", type=int, default=600, show_default=True,
              help="Per-candidate assemble timeout, seconds.")
@click.pass_context
def poc_batch(ctx: click.Context, state: str, limit: int | None, workspace: str,
              concurrency: int, no_compile: bool,
              java_home: str | None, android_sdk_root: str | None,
              aosp_root: str | None,
              timeout_s: int) -> None:
    """Generate PoC specs + (optionally) compile them. Updates evidence_json.

    Candidates outside the path/identifier-injection attack model
    (query_id ∉ {P1..P6, E3}) are short-circuited at the gate with
    `evidence_json.reason = "attack_model_mismatch"` and skip the LLM call.
    """
    from absp.poc.batch import run_batch
    from pathlib import Path
    aosp_path = Path(aosp_root) if aosp_root else None
    if aosp_path and not aosp_path.exists():
        click.echo(f"warning: --aosp-root {aosp_path} doesn't exist; source_context disabled",
                   err=True)
        aosp_path = None
    summary = run_batch(
        state=state, limit=limit,
        workspace=Path(workspace),
        java_home=java_home, android_sdk_root=android_sdk_root,
        concurrency=concurrency,
        compile_enabled=not no_compile,
        timeout_s=timeout_s,
        aosp_root=aosp_path,
    )
    click.echo("")
    click.echo("=== poc-batch summary ===")
    click.echo(f"  candidates:       {summary['candidates']}")
    click.echo(f"  out-of-model:     {summary.get('out_of_model', 0)} (skipped at gate)")
    click.echo(f"  specs generated:  {summary['specs_generated']}")
    click.echo(f"  specs failed:     {summary['specs_failed']}")
    click.echo(f"  builds ok:        {summary['builds_ok']}")
    click.echo(f"  builds failed:    {summary['builds_failed']}")
    if summary.get("builds_skipped"):
        click.echo(f"  builds skipped:   {summary['builds_skipped']} (--no-compile)")
    click.echo(f"  tokens in/out:    {summary['tokens_in']:,} / {summary['tokens_out']:,}")
    click.echo(f"  elapsed:          {summary['elapsed_s']}s")
    click.echo(f"  workspace:        {summary['workspace']}")
    if aosp_path:
        click.echo(f"  aosp_root:        {aosp_path}")


@cli.command()
@click.option("--since", required=True, help="ISO date YYYY-MM-DD; only events at or after this date are summed.")
@click.option("--by", "group_by", type=click.Choice(["model", "action", "candidate", "day"]),
              default="model", show_default=True)
@click.option("--limit", type=int, default=25, show_default=True)
@click.pass_context
def cost(ctx: click.Context, since: str, group_by: str, limit: int) -> None:
    """Report LLM spend reconstructed from triage_event rows."""
    conn = store.connect(ctx.obj["db"])
    # Validate date format conservatively (we want YYYY-MM-DD).
    try:
        import datetime as _dt
        _dt.date.fromisoformat(since)
    except ValueError as e:
        raise click.UsageError(f"--since must be YYYY-MM-DD: {e}") from None

    total = conn.execute(
        "SELECT COUNT(*) n, COALESCE(SUM(cost_usd),0) c, COALESCE(SUM(tokens_in),0) ti, COALESCE(SUM(tokens_out),0) to_ "
        "FROM triage_event WHERE ts >= ?",
        (since,),
    ).fetchone()
    click.echo(f"Total since {since}: ${total['c']:.4f} across {total['n']} events "
               f"({total['ti']:,} in / {total['to_']:,} out tokens)")

    if not total["n"]:
        return

    if group_by == "model":
        rows = conn.execute(
            "SELECT COALESCE(model, '(none)') k, COUNT(*) n, COALESCE(SUM(cost_usd),0) c, "
            "       COALESCE(SUM(tokens_in),0) ti, COALESCE(SUM(tokens_out),0) to_ "
            "FROM triage_event WHERE ts >= ? GROUP BY model ORDER BY c DESC LIMIT ?",
            (since, limit),
        ).fetchall()
    elif group_by == "action":
        rows = conn.execute(
            "SELECT COALESCE(action, '(none)') k, COUNT(*) n, COALESCE(SUM(cost_usd),0) c, "
            "       COALESCE(SUM(tokens_in),0) ti, COALESCE(SUM(tokens_out),0) to_ "
            "FROM triage_event WHERE ts >= ? GROUP BY action ORDER BY c DESC LIMIT ?",
            (since, limit),
        ).fetchall()
    elif group_by == "candidate":
        rows = conn.execute(
            "SELECT CAST(candidate_id AS TEXT) k, COUNT(*) n, COALESCE(SUM(cost_usd),0) c, "
            "       COALESCE(SUM(tokens_in),0) ti, COALESCE(SUM(tokens_out),0) to_ "
            "FROM triage_event WHERE ts >= ? GROUP BY candidate_id ORDER BY c DESC LIMIT ?",
            (since, limit),
        ).fetchall()
    else:  # day
        rows = conn.execute(
            "SELECT substr(ts, 1, 10) k, COUNT(*) n, COALESCE(SUM(cost_usd),0) c, "
            "       COALESCE(SUM(tokens_in),0) ti, COALESCE(SUM(tokens_out),0) to_ "
            "FROM triage_event WHERE ts >= ? GROUP BY substr(ts,1,10) ORDER BY k DESC LIMIT ?",
            (since, limit),
        ).fetchall()
    click.echo(f"By {group_by}:")
    click.echo(f"  {'key':<45s}  {'events':>7s}  {'cost':>10s}  {'in tok':>10s}  {'out tok':>10s}")
    for r in rows:
        k = (r["k"] or "(none)")[:45]
        click.echo(f"  {k:<45s}  {r['n']:>7d}  ${r['c']:>9.4f}  {r['ti']:>10,}  {r['to_']:>10,}")


# Shared module-level helpers for codeql + sinks groups. PR4.5 introduced
# the multi-catalog pivot — both groups need to talk about sink_class.
_SINK_CLASS_CHOICES = ["file_uri", "state_mutation", "control_transfer"]


def _default_sinks_json(sink_class: str) -> Path:
    if sink_class == "file_uri":
        return Path("data") / "sinks.json"
    return Path("data") / f"sinks-{sink_class.replace('_', '-')}.json"


def _queries_for_suite(query_id: str, query_ids: tuple[str, ...]) -> list[str]:
    """Resolve a `--query` value to a list of query ids. Recognises the
    per-sink-class suite aliases (file_uri_all / state_mutation_all /
    control_transfer_all) plus 'all' and a bare id."""
    if query_id == "all":
        return list(query_ids)
    if query_id == "file_uri_all":
        return [q for q in query_ids
                if not q.startswith("SM") and not q.startswith("CT")]
    if query_id == "state_mutation_all":
        return [q for q in query_ids if q.startswith("SM")]
    if query_id == "control_transfer_all":
        return [q for q in query_ids if q.startswith("CT")]
    return [query_id]


# ---------------------------------------------------------------------------
# codeql — PR4 sink-scoped query bank (Q1..Q6) + PR4.5 SM1
# ---------------------------------------------------------------------------

@cli.group()
def codeql() -> None:
    """Build, sync, run, and validate the sink-scoped CodeQL queries."""


@codeql.command(name="sync")
@click.option("--sink-class", "sink_class",
              type=click.Choice(_SINK_CLASS_CHOICES),
              default="file_uri", show_default=True)
@click.option("--sinks-json", "sinks_json",
              type=click.Path(path_type=Path), default=None,
              help="Defaults to data/sinks.json for file_uri, "
                   "data/sinks-state-mutation.json for state_mutation, "
                   "data/sinks-control-transfer.json for control_transfer.")
def codeql_sync(sink_class: str, sinks_json: Path | None) -> None:
    """Regenerate the sink-class data extension YAML from its JSON mirror."""
    from absp.codeql import sync as cq_sync
    if sinks_json is None:
        sinks_json = _default_sinks_json(sink_class)
    n = cq_sync.write_sinks_model_yml(sinks_json, sink_class=sink_class)
    click.echo(f"codeql sync [{sink_class}]: wrote {n} sink tuples")


@codeql.command(name="build")
@click.option("--aosp-path", "aosp_path",
              type=click.Path(exists=True, file_okay=False, path_type=Path),
              envvar="ABSP_AOSP_ROOT",
              required=True)
@click.option("--aosp-tag", "aosp_tag", required=True,
              help="Tag used as the DB directory name (e.g. android-16.0.0_r4).")
@click.pass_context
def codeql_build(ctx: click.Context, aosp_path: Path, aosp_tag: str) -> None:
    """Build a CodeQL DB at data/codeql/<tag>/."""
    from absp.codeql import build as cq_build
    res = cq_build.build_database(aosp_path, aosp_tag)
    if res.exit_code != 0:
        click.echo(f"codeql build FAILED ({res.elapsed_seconds:.1f}s, exit={res.exit_code})",
                   err=True)
        click.echo(res.stderr_tail, err=True)
        ctx.exit(1)
    click.echo(f"codeql build OK at {res.db_path} ({res.elapsed_seconds:.1f}s)")


@codeql.command(name="run")
@click.option("--query", "query_id", default="all",
              help="Q1|Q4|Q5|Q6|SM1|CT1|file_uri_all|state_mutation_all"
                   "|control_transfer_all|all")
@click.option("--aosp-tag", "aosp_tag", default="android-16.0.0_r4",
              show_default=True)
@click.option("--sarif-dir", "sarif_dir",
              type=click.Path(path_type=Path),
              default=Path("reports") / "codeql" / "pr4")
@click.pass_context
def codeql_run(ctx: click.Context, query_id: str, aosp_tag: str,
               sarif_dir: Path) -> None:
    """Run the selected queries against the built DB and upsert candidates."""
    from absp.codeql import DB_ROOT, QUERY_IDS
    from absp.codeql import run as cq_run
    db_path = DB_ROOT / aosp_tag
    if not db_path.exists():
        raise click.ClickException(
            f"CodeQL DB not found at {db_path}. Run `absp codeql build` first."
        )
    queries = _queries_for_suite(query_id, QUERY_IDS)
    bad = [q for q in queries if q not in QUERY_IDS]
    if bad:
        raise click.BadParameter(f"unknown query id(s): {bad}")
    conn = store.connect(ctx.obj["db"])
    summaries = cq_run.run_and_upsert(db_path, conn,
                                       queries=queries, sarif_dir=sarif_dir)
    total_up = sum(s.upserted for s in summaries)
    click.echo(f"\ncodeql run summary:")
    for s in summaries:
        click.echo(f"  {s.query_id}: raw={s.raw_results} upserted={s.upserted} "
                   f"elapsed={s.elapsed_seconds:.1f}s")
    click.echo(f"total upserted: {total_up}")


@codeql.command(name="validate")
@click.option("--manifest", "manifest_path",
              type=click.Path(path_type=Path),
              default=Path("scripts") / "codeql_litmus.yml",
              show_default=True)
@click.option("--corpus", "corpus", default="calibration",
              type=click.Choice(["calibration", "heldout", "all"]),
              show_default=True,
              help="Which slice of the manifest to validate against.")
@click.option("--sink-class", "sink_class",
              type=click.Choice(_SINK_CLASS_CHOICES + ["all"]),
              default="all", show_default=True,
              help="Restrict to one catalog (file_uri / state_mutation / "
                   "control_transfer).")
@click.option("--query", "query_id", default="all",
              help="Q1|Q4|Q5|Q6|SM1|CT1|file_uri_all|state_mutation_all"
                   "|control_transfer_all|all")
def codeql_validate(manifest_path: Path, corpus: str,
                    sink_class: str, query_id: str) -> None:
    """Run the validate cycle. Builds pre+post-fix DBs per CVE — heavy."""
    from absp.codeql import QUERY_IDS
    from absp.codeql import validate as cq_val
    queries = _queries_for_suite(query_id, QUERY_IDS)
    bad = [q for q in queries if q not in QUERY_IDS]
    if bad:
        raise click.BadParameter(f"unknown / reserved query id(s): {bad}")
    # Sink-class filter narrows queries further if requested.
    if sink_class == "file_uri":
        queries = [q for q in queries
                   if not q.startswith("SM") and not q.startswith("CT")]
    elif sink_class == "state_mutation":
        queries = [q for q in queries if q.startswith("SM")]
    elif sink_class == "control_transfer":
        queries = [q for q in queries if q.startswith("CT")]
    out = cq_val.validate_all(manifest_path, corpus=corpus, queries=queries)
    click.echo(f"validation report -> {out}")


# ---------------------------------------------------------------------------
# sinks — Stage A semgrep + Stage B Sonnet sink-catalog builder (PR3)
# ---------------------------------------------------------------------------

@cli.group()
def sinks() -> None:
    """Build and refresh the canonical sink catalog (data/sinks.json + sink table)."""


@sinks.command(name="build")
@click.option("--aosp-path", "aosp_path",
              type=click.Path(exists=True, file_okay=False, path_type=Path),
              envvar="ABSP_AOSP_ROOT",
              required=True,
              help="AOSP root containing frameworks-base/, packages/providers/, etc.")
@click.option("--aosp-tag", "aosp_tag", default=None,
              help="AOSP tag for provenance (e.g. android-16.0.0_r4).")
@click.option("--dry-run", is_flag=True,
              help="Run Stage A only; print first 20 hits without classifying.")
@click.option("--sink-class", "sink_class",
              type=click.Choice(_SINK_CLASS_CHOICES),
              default="file_uri", show_default=True,
              help="Which catalog to populate.")
@click.option("--sinks-json", "sinks_json",
              type=click.Path(path_type=Path), default=None,
              help="Mirror path (defaults to data/sinks.json or data/sinks-<class>.json).")
@click.pass_context
def sinks_build(ctx: click.Context, aosp_path: Path, aosp_tag: str | None,
                dry_run: bool, sink_class: str, sinks_json: Path | None) -> None:
    """Full sweep — semgrep across the AOSP corpus + LLM trust-context classify."""
    import absp.sinks.sweep as sinks_sweep
    conn = store.connect(ctx.obj["db"])
    if sinks_json is None:
        sinks_json = _default_sinks_json(sink_class)
    written = sinks_sweep.sweep(aosp_path, aosp_tag, conn,
                                 sink_class=sink_class, dry_run=dry_run)
    click.echo(f"sinks[{sink_class}]: wrote {written} rows"
               + (" (dry-run)" if dry_run else ""))
    if not dry_run:
        sinks_sweep.write_sinks_json(conn, sinks_json, sink_class=sink_class)
        click.echo(f"sinks[{sink_class}]: mirrored -> {sinks_json}")


@sinks.command(name="refresh")
@click.option("--aosp-path", "aosp_path",
              type=click.Path(exists=True, file_okay=False, path_type=Path),
              envvar="ABSP_AOSP_ROOT",
              required=True)
@click.option("--aosp-tag", "aosp_tag", default=None)
@click.option("--sink-class", "sink_class",
              type=click.Choice(_SINK_CLASS_CHOICES),
              default="file_uri", show_default=True)
@click.option("--sinks-json", "sinks_json",
              type=click.Path(path_type=Path), default=None)
@click.pass_context
def sinks_refresh(ctx: click.Context, aosp_path: Path,
                  aosp_tag: str | None, sink_class: str,
                  sinks_json: Path | None) -> None:
    """Re-classify sinks whose source file sha256 changed since the last build."""
    import absp.sinks.sweep as sinks_sweep
    conn = store.connect(ctx.obj["db"])
    if sinks_json is None:
        sinks_json = _default_sinks_json(sink_class)
    written = sinks_sweep.refresh(aosp_path, aosp_tag, conn, sink_class=sink_class)
    click.echo(f"sinks[{sink_class}]: refreshed {written} rows")
    sinks_sweep.write_sinks_json(conn, sinks_json, sink_class=sink_class)
    click.echo(f"sinks[{sink_class}]: mirrored -> {sinks_json}")


@sinks.command(name="show")
@click.option("--file", "file_filter", default=None,
              help="Only show sinks under this file path substring.")
@click.option("--sink-type", "sink_type_filter", default=None)
@click.option("--limit", default=50, type=int)
@click.pass_context
def sinks_show(ctx: click.Context, file_filter: str | None,
               sink_type_filter: str | None, limit: int) -> None:
    """Pretty-print the sink table (for spot checks)."""
    conn = store.connect(ctx.obj["db"])
    sql = ("SELECT file, function, lineno, sink_type, trust_check, "
           "untrusted_params, confidence FROM sink")
    conds, args = [], []
    if file_filter:
        conds.append("file LIKE ?")
        args.append(f"%{file_filter}%")
    if sink_type_filter:
        conds.append("sink_type = ?")
        args.append(sink_type_filter)
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    sql += " ORDER BY file, lineno LIMIT ?"
    args.append(limit)
    rows = conn.execute(sql, args).fetchall()
    click.echo(f"{'file':<60s} {'func':<35s} {'line':>5s}  "
               f"{'type':<28s} {'trust':<36s} params")
    for r in rows:
        f = r["file"]
        f = ("..." + f[-57:]) if len(f) > 60 else f
        click.echo(f"{f:<60s} {r['function'][:35]:<35s} {r['lineno']:>5d}  "
                   f"{r['sink_type']:<28s} {r['trust_check']:<36s} "
                   f"{r['untrusted_params']}")


if __name__ == "__main__":
    cli(obj={})
