"""Tests for absp.poc.schema — every SinkType branch + the new Evidence
hardening rules.

Acceptance: at least 6 cases, covering each SinkType and ≥3 rejection paths.
"""
from __future__ import annotations

import json
import pytest
from pydantic import ValidationError

from absp.poc import (
    PoCSpec,
    SinkType,
    EvidenceType,
    validate_spec,
    IN_MODEL_PIDS,
    is_in_attack_model,
    normalize_query_id,
)


# ---------------------------------------------------------------------------
# happy-path fixtures (one per SinkType)
# ---------------------------------------------------------------------------

def _systemservice_spec() -> dict:
    return {
        "sink": {
            "type": "SystemService",
            "service_class": "android.content.pm.PackageInstaller",
            "method": "requestChecksums",
        },
        "payload": {"param_name": "name", "value": "../../etc/hosts"},
        "evidence": {
            "type": "checksum_returned",
            "assertion": "outcome.returnedList != null && outcome.returnedList!!.isNotEmpty()",
        },
        "target_method": "PackageInstallerSession.requestChecksums",
    }


def _contentprovider_spec() -> dict:
    return {
        "sink": {
            "type": "ContentProvider",
            "authority": "content://com.android.providers.media",
            "method": "query",
        },
        "payload": {"param_name": "selection", "value": "1=1"},
        "evidence": {
            "type": "return_value_check",
            "assertion": "(outcome.returnValue as? Int) != null && (outcome.returnValue as Int) > 0",
        },
    }


def _binderstub_spec() -> dict:
    return {
        "sink": {
            "type": "BinderStub",
            "binder_iface": "android.content.pm.IPackageInstaller",
            "method": "openSession",
        },
        "payload": {"param_name": "sessionId", "value": "0"},
        "evidence": {
            "type": "exception_class",
            "assertion": "outcome.threwClass == \"java.lang.SecurityException\"",
        },
    }


# ---------------------------------------------------------------------------
# happy-path acceptance (one per SinkType)
# ---------------------------------------------------------------------------

def test_systemservice_branch_accepts():
    spec = validate_spec(_systemservice_spec())
    assert spec.sink.type is SinkType.SYSTEM_SERVICE
    assert spec.sink.service_class == "android.content.pm.PackageInstaller"
    assert spec.sink.authority is None
    assert spec.sink.binder_iface is None
    assert spec.evidence.type is EvidenceType.CHECKSUM_RETURNED


def test_contentprovider_branch_accepts():
    spec = validate_spec(_contentprovider_spec())
    assert spec.sink.type is SinkType.CONTENT_PROVIDER
    assert spec.sink.authority.startswith("content://")
    assert spec.sink.service_class is None
    assert spec.sink.binder_iface is None


def test_binderstub_branch_accepts():
    spec = validate_spec(_binderstub_spec())
    assert spec.sink.type is SinkType.BINDER_STUB
    assert spec.sink.binder_iface == "android.content.pm.IPackageInstaller"
    assert spec.sink.authority is None
    assert spec.sink.service_class is None


# ---------------------------------------------------------------------------
# Sink validator: type ↔ identifier coherence
# ---------------------------------------------------------------------------

def test_reject_systemservice_with_authority():
    """SystemService must use service_class, not authority."""
    s = _systemservice_spec()
    s["sink"]["authority"] = "content://wrong"
    with pytest.raises(ValidationError) as ei:
        validate_spec(s)
    assert "authority must not be set" in str(ei.value)


def test_reject_binderstub_missing_iface():
    """BinderStub without binder_iface is rejected."""
    s = _binderstub_spec()
    del s["sink"]["binder_iface"]
    with pytest.raises(ValidationError) as ei:
        validate_spec(s)
    assert "binder_iface is required" in str(ei.value)


# ---------------------------------------------------------------------------
# Evidence validator: hardened rejection rules
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_char,bad_assertion", [
    (";",  "outcome.returnValue != null;"),
    ("\n", "outcome.returnValue != null\n&& outcome.returnedString == \"x\""),
    ("{",  "outcome.details.let { it.isNotEmpty() }"),
    ("}",  "outcome.details.let { it.isNotEmpty() }"),
    ("`",  "outcome.`returnValue` != null"),
])
def test_reject_dangerous_chars_in_assertion(bad_char: str, bad_assertion: str):
    """Each forbidden char ({, }, ;, \\n, backtick) must be rejected."""
    s = _systemservice_spec()
    s["evidence"]["assertion"] = bad_assertion
    with pytest.raises(ValidationError):
        validate_spec(s)


def test_reject_oversized_assertion():
    """Assertions longer than 300 chars are rejected."""
    s = _systemservice_spec()
    s["evidence"]["assertion"] = "outcome.returnValue != null && (" + "true && " * 50 + "true)"
    with pytest.raises(ValidationError) as ei:
        validate_spec(s)
    assert "exceeds 300 chars" in str(ei.value)


def test_reject_empty_assertion():
    s = _systemservice_spec()
    s["evidence"]["assertion"] = "   "
    with pytest.raises(ValidationError):
        validate_spec(s)


# ---------------------------------------------------------------------------
# Payload validator
# ---------------------------------------------------------------------------

def test_payload_empty_value_ok():
    """An empty payload.value is legal (we may want to test null/empty handling)."""
    s = _systemservice_spec()
    s["payload"]["value"] = ""
    spec = validate_spec(s)
    assert spec.payload.value == ""


def test_payload_missing_param_name_rejected():
    s = _systemservice_spec()
    s["payload"]["param_name"] = ""
    with pytest.raises(ValidationError):
        validate_spec(s)


# ---------------------------------------------------------------------------
# Attack-model gate helpers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("qid,expected", [
    ("P1", True),
    ("P2", True),
    ("P3", True),
    ("P4", True),
    ("P5", True),
    ("P6", True),
    ("E3", True),
    # Out of attack model
    ("E1", False),
    ("E2", False),
    ("E5", False),
    ("E6", False),
    ("P7", False),
    ("P10", False),
    ("P12", False),
    ("java/toctou-race-condition", False),
    ("WM-STUB-NO-PERM-CHECK", True),          # P5 via upper-kebab slug
    ("callinguid-vs-ownerid-missing", True),  # P6 via lowercase slug
    ("", False),
    ("not-a-known-thing", False),
])
def test_attack_model_gate(qid: str, expected: bool):
    assert is_in_attack_model(qid) == expected


def test_normalize_query_id_known_forms():
    assert normalize_query_id("P1") == "P1"
    assert normalize_query_id("E3") == "E3"
    assert normalize_query_id("WM-STUB-NO-PERM-CHECK") == "P5"
    assert normalize_query_id("wm-stub-no-perm-check") == "P5"
    assert normalize_query_id("java/toctou-race-condition") is None
    assert normalize_query_id("") is None
