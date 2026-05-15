# Static-analysis queries

Two-engine setup. Each query carries frontmatter linking back to its
source pattern (corpus bucket or external citation) so we can audit
provenance later.

## Layout

```
queries/
├── semgrep/             # syntactic patterns; .yml rules
└── codeql/              # cross-procedural dataflow; .ql files + qlpack
```

## Naming convention

`{pid}-{slug}.{ext}` where `pid` matches the plan-file ID (P1, P2, ..., E1,
...). One file per pattern; do not bundle.

## Frontmatter

Every Semgrep rule's top-level `metadata` and every CodeQL query's `@`-tag
header must carry:

- `source` — `corpus:<bucket>` or `external:<citation>`
- `plan_id` — the `P{n}` or `E{n}` from the plan file
- `source_cves` — list of CVE IDs the query was *derived* from (must catch
  these on their respective AOSP tags during validation)
- `broadened_from_exemplar` — short note on what was generalized

This keeps the queries traceable to the patterns they came from when the
plan file evolves.

## Validation

Before deploying any query against current AOSP, validate locally:

1. Catches each `source_cves` entry on the AOSP tag where it was filed
2. Catches ≥1 sibling CVE in the same bucket (corpus queries only)
3. Reasonable hit count on current AOSP (>0, ideally <500 raw)

Validation harness lives at `scripts/validate_query.py` (TBD).
