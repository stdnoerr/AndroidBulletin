"""CodeQL hunt pack — PR4.

Six sink-scoped queries that consume the PR3 sink catalog and emit
candidates into the `candidate` table. Each query is scoped to a single
attack-model variant.

Layout:
    absp/codeql/
      queries/Q1..Q6.ql       — the queries
      lib/*.qll               — shared predicates (Sinks, AttackSurface,
                                TrustGates, PathSanitizers)
      extensions/sinks.model.yml — auto-generated from data/sinks.json
      qlpack.yml              — pack manifest
      README.md               — per-query CVE mapping

The Python side (build.py, run.py, sync.py, validate.py) wraps the CodeQL
CLI for use under `absp codeql ...`.

Callers should import these as submodules:
    from absp.codeql import sync, run, build, validate
"""
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent
QUERIES_DIR = PACK_DIR / "queries"
LIB_DIR = PACK_DIR / "lib"
EXTENSIONS_DIR = PACK_DIR / "extensions"
QLPACK_YML = PACK_DIR / "qlpack.yml"
SINKS_MODEL_YML = EXTENSIONS_DIR / "sinks.model.yml"

# Path under data/ where built DBs live.
DB_ROOT = Path("data") / "codeql"

# The four query IDs PR4 ships. Q2 and Q3 are reserved-unused — historical
# corpus fixes for NIO Paths.get/Path.resolve (Q2) and ContentProvider#openFile
# (Q3) converge on the same gate set as Q1's, so Q1 was widened to cover both
# instead of splitting the bug class. Q2/Q3 IDs may be claimed by future
# bug classes that don't fit Q1's shape.
QUERY_IDS = ("Q1", "Q4", "Q5", "Q6", "SM1", "CT1")
RESERVED_QUERY_IDS = ("Q2", "Q3")

# Slug -> code mapping, for normalize_query_id round-tripping.
QUERY_SLUGS = {
    "path-injection":                       "Q1",
    "clear-identity-no-auth":               "Q4",
    "stub-no-perm-check":                   "Q5",
    "cross-user-id-to-path":                "Q6",
    # PR4.5
    "state-write-no-gate":                  "SM1",
    "state-write-no-perm":                  "SM1",   # legacy slug pre-collapse
    # PR4.6
    "control-transfer-no-caller-consumption": "CT1",
    # legacy slugs from the pre-revision brief — fold to CT1
    "transfer-input-no-uid":                "CT1",
    "start-activity-for-caller-unverified": "CT1",
    "pending-intent-flag-override":         "CT1",
}
