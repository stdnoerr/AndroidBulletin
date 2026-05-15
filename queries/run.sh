#!/usr/bin/env bash
# Run all queries against a CodeQL DB and emit findings counts + paths.
#
# Usage:  ./run.sh <db-path> [stock|corpus|all]
#         (mode default = all)
set -e

DB="${1:-/home/abdr/dbs/aosp-fwkbase-r4}"
MODE="${2:-all}"
QUERIES_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${QUERIES_DIR}/results"
mkdir -p "$OUT"

run_one() {
    local q="$1"
    local id
    id=$(basename "$q" .ql)
    local sarif="${OUT}/${id}.sarif"
    local json="${OUT}/${id}.json"
    echo "=== ${id} ==="
    codeql database analyze "$DB" "$q" \
        --format=sarif-latest --output="$sarif" \
        --threads=0 --rerun >/dev/null 2>&1
    # Convert sarif to a flat finding list
    jq -r '.runs[].results[]? | "\(.locations[0].physicalLocation.artifactLocation.uri):\(.locations[0].physicalLocation.region.startLine)\t\(.message.text)"' "$sarif" > "$json"
    local count
    count=$(wc -l < "$json")
    printf "  %d findings  →  %s\n" "$count" "$json"
}

if [[ "$MODE" == "stock" || "$MODE" == "all" ]]; then
    echo "==== STOCK QUERIES (codeql/java-queries security pack) ===="
    codeql database analyze "$DB" \
        codeql/java-queries:codeql-suites/java-security-extended.qls \
        --format=sarif-latest --output="${OUT}/_stock.sarif" \
        --threads=0 --rerun >/dev/null 2>&1 || true
    jq -r '.runs[].results[]? | "\(.ruleId)\t\(.locations[0].physicalLocation.artifactLocation.uri):\(.locations[0].physicalLocation.region.startLine)"' "${OUT}/_stock.sarif" > "${OUT}/_stock.tsv"
    echo "  $(wc -l < "${OUT}/_stock.tsv") stock findings → ${OUT}/_stock.tsv"
    echo "  per-rule:"
    cut -f1 "${OUT}/_stock.tsv" | sort | uniq -c | sort -rn | head -20 | sed 's/^/    /'
fi

if [[ "$MODE" == "corpus" || "$MODE" == "all" ]]; then
    echo
    echo "==== HUNT QUERIES (corpus + external) ===="
    for q in "$QUERIES_DIR"/codeql/[PE]*.ql; do
        run_one "$q"
    done
fi

echo
echo "==== Semgrep ===="
mkdir -p "$OUT/semgrep"
SRC="$(cd "$(dirname "$DB")/.." && pwd)"
SRC="/home/abdr/aosp/frameworks-base"
EXCL="--exclude=**/test/** --exclude=**/tests/** --exclude=**/perftests/**"
for r in "$QUERIES_DIR"/semgrep/*.yml; do
    id=$(basename "$r" .yml)
    out="${OUT}/semgrep/${id}.json"
    semgrep --metrics=off --quiet --config "$r" $EXCL --json "$SRC" 2>/dev/null > "$out"
    n=$(jq -r '.results | length' "$out")
    printf "  %-50s %d hits\n" "$id" "$n"
done
