#!/usr/bin/env bash
# Refresh local data caches used by the fix-finder + classifier.
#
# Two distinct caches:
#   data/clones/         bare blobless AOSP mirrors used by the local-clone
#                        fix-finder backend (Bug:-trailer search). Updated
#                        with `git fetch` per repo.
#   data/manifest_cache/ Gitiles JSON metadata + raw .patch text (gitiles +
#                        codelinaro). Append-only — entries only grow stale
#                        when a commit is rebased upstream, which is rare.
#
# Run weekly (or before a monthly pipeline run). Cheap once clones are seeded.
#
# Cron entry: `0 3 * * 1 /path/to/AndroidBulletin/scripts/refresh_manifest.sh`

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -z "${VIRTUAL_ENV:-}" && -d ".venv" ]]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

LOG_DIR="$ROOT/logs"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/refresh-manifest-$(date -u +%Y-%m-%d).log"

echo "[$(date -u +%FT%TZ)] === refresh start ===" | tee -a "$LOG"

# Update local clones (git fetch per repo). Idempotent + cheap with blobless.
absp clone-repos --update 2>&1 | tee -a "$LOG"

# Report cache footprint so disk creep is visible.
{
  echo "--- cache sizes ---"
  du -sh data/clones data/manifest_cache 2>/dev/null || true
  echo "--- clone count ---"
  find data/clones -maxdepth 1 -name '*.git' -type d | wc -l
} | tee -a "$LOG"

echo "[$(date -u +%FT%TZ)] === refresh done ===" | tee -a "$LOG"
