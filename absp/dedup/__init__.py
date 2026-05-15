"""De-dup index: given a (file_path, function_name) site under audit, return
known CVEs that touched the same site. Drives the "is this candidate already
fixed?" decision in the hunt loop.

Public API:
    from absp.dedup import lookup, CVEMatch
"""
from absp.dedup.lookup import CVEMatch, lookup, normalize_path

__all__ = ["CVEMatch", "lookup", "normalize_path"]
