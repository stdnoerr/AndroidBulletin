#!/usr/bin/env bash
# Monthly Android Security Bulletin pipeline.
#
# Pulls fresh data for the current month plus the previous one (catches
# late-breaking pushes / amendments), runs the full pipeline, generates
# per-CVE + per-device reports.
#
# Cron entry: `0 9 * * 1 /path/to/AndroidBulletin/scripts/monthly.sh`
# (Mondays 09:00; bulletins drop first Monday of each month, occasionally Tue).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Activate the project venv if not already active.
if [[ -z "${VIRTUAL_ENV:-}" && -d ".venv" ]]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

LOG_DIR="$ROOT/logs"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/monthly-$(date -u +%Y-%m-%d).log"

# Compute current month and previous month in YYYY-MM form.
THIS_MONTH=$(date -u +%Y-%m)
PREV_MONTH=$(date -u -d "$(date -u +%Y-%m-01) -1 day" +%Y-%m 2>/dev/null \
            || date -u -v-1m +%Y-%m)

STREAMS="${STREAMS:-android,pixel,samsung,mediatek}"
DEVICES="${DEVICES:-pixel7 a34_5g}"

echo "[$(date -u +%FT%TZ)] === monthly pipeline start ===" | tee -a "$LOG"
echo "  this=$THIS_MONTH  prev=$PREV_MONTH  streams=$STREAMS" | tee -a "$LOG"

run() {
  echo "[$(date -u +%FT%TZ)] $ $*" | tee -a "$LOG"
  "$@" 2>&1 | tee -a "$LOG"
}

# Refresh local clones for fix-finder (cheap once cloned; just fetches deltas).
# Skip with SKIP_CLONE_UPDATE=1 for fast runs when you know clones are recent.
if [[ -z "${SKIP_CLONE_UPDATE:-}" ]]; then
  run absp clone-repos --update || true
fi

for MONTH in "$PREV_MONTH" "$THIS_MONTH"; do
  echo "[$(date -u +%FT%TZ)] --- month $MONTH ---" | tee -a "$LOG"
  run absp ingest --month "$MONTH" --streams "$STREAMS" || true
done

run absp resolve || true
run absp fixfinder --no-llm || true   # deterministic-only by default; LLM is opt-in
run absp inspect || true
run absp classify || true

# Render reports.
run absp vuln-classify || true
run absp report-cves || true
for d in $DEVICES; do
  run absp report --device "$d" || true
done

# Wrap up: stats summary.
run absp stats || true

echo "[$(date -u +%FT%TZ)] === monthly pipeline done ===" | tee -a "$LOG"
