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

# The six query IDs PR4 introduces. Used by the run + validate orchestrators
# and by absp/poc/__init__.py's IN_MODEL_PIDS expansion.
QUERY_IDS = ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6")

# Slug -> code mapping, for normalize_query_id round-tripping.
QUERY_SLUGS = {
    "path-injection-new-file":     "Q1",
    "path-injection-nio":          "Q2",
    "content-provider-open-file":  "Q3",
    "identity-clear-no-gate":      "Q4",
    "stub-no-perm-check":          "Q5",
    "cross-user-id-to-path":       "Q6",
}
