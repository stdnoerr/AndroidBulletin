"""Static-analysis-augmented bug hunting.

Pipeline:
    queries (Semgrep + CodeQL) → findings JSON
        → context extraction (file:line ± N lines)
        → two-pass LLM FP filter (corpus-aware + corpus-blind)
        → triage markdown
"""
