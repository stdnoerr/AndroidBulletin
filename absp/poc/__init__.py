"""PoC generation + runtime verification for hunt-loop candidates.

The pipeline:
    candidate (triage-needed) → attack-model gate → generator → PoCSpec JSON →
    template instantiation → Gradle build → (Phase 3: deploy + assert) →
    candidate.state ∈ {verified, dead}

Phase 2 (this iteration) goes as far as compile. Deploy + on-device assert is
Phase 3.

Attack model
------------
The current Phase 2 templates only model `path/identifier-injection` attacks
(caller controls a String identifier or path that flows into a privileged
operation). Candidates outside that model are short-circuited at the gate so
we don't waste Sonnet calls on bug classes our runtime can't verify.

In-model query IDs: P1..P6 (corpus PM/AM/WM bucket queries) plus E3
(path traversal). The set is small on purpose — additions should ship with a
matching template under absp/poc/templates/<name>/.
"""
import re

from absp.poc.schema import (
    PoCSpec,
    Sink,
    Payload,
    Evidence,
    SinkType,
    EvidenceType,
    validate_spec,
)

# In-model query IDs. Update when a new template lands.
#  P1..P6 / E3  — corpus-derived R1/R2 queries (template: path_injection_v1)
#  Q1, Q4..Q6   — PR4 sink-scoped queries (4 only; Q2/Q3 reserved-unused
#                 because Q1 widened to absorb their bug class).
IN_MODEL_PIDS: frozenset[str] = frozenset({
    "P1", "P2", "P3", "P4", "P5", "P6", "E3",
    "Q1", "Q4", "Q5", "Q6",
    # PR4.5 state_mutation
    "SM1",
    # PR4.6 control_transfer
    "CT1",
})


_SLUG_TO_PID = {
    # Mirror absp.hunt.load._SLUG_TO_PID; kept here so this module is
    # self-contained for the gate. The PoC pipeline doesn't import load.py.
    "stub-no-identity-check":         "P1",
    "packagename-no-uid-ownership":   "P2",
    "flags-or-without-mask":          "P4",
    "cleared-identity-taint":         "E1",
    "path-traversal-caller-uri":      "E3",
    "wm-stub-no-perm-check":          "P5",
    "callinguid-vs-ownerid-missing":  "P6",
    "isuserunlocked-missing":         "E5",
    "install-grant-no-user-restriction": "P8",
    "pi-launchflags-from-caller":     "P10",
    "bal-guard-missing":              "P12",
    # PR4 sink-scoped queries — slug form lives in absp/codeql/__init__.py
    # under QUERY_SLUGS; mirrored here for the same self-containedness reason.
    "path-injection":                 "Q1",
    "clear-identity-no-auth":         "Q4",
    "stub-no-perm-check":             "Q5",
    "cross-user-id-to-path":          "Q6",
    # PR4.5 state_mutation
    "state-write-no-gate":            "SM1",
    "state-write-no-perm":            "SM1",   # legacy slug pre-collapse
    "state-write-pkg-unverified":     "SM1",   # legacy SM2 slug
    "clear-before-state-write":       "SM1",   # legacy SM3 slug
    # PR4.6 control_transfer
    "control-transfer-no-caller-consumption": "CT1",
    "transfer-input-no-uid":          "CT1",   # legacy CT1 slug
    "start-activity-for-caller-unverified": "CT1",   # legacy CT2 slug
    "pending-intent-flag-override":   "CT1",   # legacy CT3 slug
}


def normalize_query_id(query_id: str) -> str | None:
    """Map a candidate.query_id (as stored in the DB) to a canonical PID
    (P1, P2, ..., E1, E2, ...). Returns None if the id doesn't classify.

    Existing DB rows have a mix of:
      - "P1" / "E3" / "P5"               (post-PR1 normalized writes)
      - "BAL-GUARD-MISSING"              (upper-kebab-case slug fallback in load.py)
      - "callinguid-vs-ownerid-missing"  (raw @id slug)
      - "java/toctou-race-condition"     (stock query)
    """
    if not query_id:
        return None
    qid = query_id.strip()
    # Direct PID/QID/SMn/CTn form: P1..P12, E1..E6 (PoC corpus),
    # Q1/Q4/Q5/Q6 (PR4), SM1.. (PR4.5+), CT1.. (PR4.6+).
    if (re.fullmatch(r"[PEQ]\d{1,2}", qid)
            or re.fullmatch(r"SM\d{1,2}", qid)
            or re.fullmatch(r"CT\d{1,2}", qid)):
        return qid
    # Lowercase slug form
    if qid.lower() in _SLUG_TO_PID:
        return _SLUG_TO_PID[qid.lower()]
    # Upper-kebab fallback (`WM-STUB-NO-PERM-CHECK`); rejoin to slug
    if "-" in qid and qid.upper() == qid:
        return _SLUG_TO_PID.get(qid.lower())
    return None


def is_in_attack_model(query_id: str) -> bool:
    pid = normalize_query_id(query_id)
    return pid is not None and pid in IN_MODEL_PIDS


__all__ = [
    "PoCSpec", "Sink", "Payload", "Evidence",
    "SinkType", "EvidenceType", "validate_spec",
    "IN_MODEL_PIDS", "normalize_query_id", "is_in_attack_model",
]
