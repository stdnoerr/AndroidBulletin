"""Sink catalog — canonical list of sensitive file/URI callsites in AOSP
Java framework + their trust-context classification.

Built by ``absp sinks build`` (Stage A semgrep + Stage B Sonnet); consumed
by PR4's CodeQL query bank, which scopes hunts to this target set rather
than re-discovering sinks per query.

Persistence: SQLite ``sink`` table + on-disk ``data/sinks.json`` mirror.

Callers import the submodule directly (``import absp.sinks.sweep``) to
avoid shadowing the submodule attribute on the package.
"""
