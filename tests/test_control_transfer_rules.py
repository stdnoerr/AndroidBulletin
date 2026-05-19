"""Tests for absp/sinks/rules-control-transfer.yml — parses, every rule
has the required metadata, sink_types align with the SinkClassConfig.

Mirrors tests/test_state_mutation_rules.py one-for-one.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from absp.sinks.sweep import SINK_CLASS_CONFIGS


RULES_PATH = Path(__file__).resolve().parent.parent / "absp" / "sinks" / "rules-control-transfer.yml"


def test_control_transfer_rules_yaml_parses():
    assert RULES_PATH.exists(), "rules-control-transfer.yml is missing"
    doc = yaml.safe_load(RULES_PATH.read_text())
    assert isinstance(doc, dict)
    assert "rules" in doc and isinstance(doc["rules"], list)
    assert len(doc["rules"]) >= 5, "expected at least 5 control_transfer rule families"


def test_every_rule_carries_required_metadata():
    doc = yaml.safe_load(RULES_PATH.read_text())
    for rule in doc["rules"]:
        meta = rule.get("metadata") or {}
        assert meta.get("sink_class") == "control_transfer", \
            f"rule {rule.get('id')} missing or wrong sink_class"
        assert "sink_type" in meta, \
            f"rule {rule.get('id')} missing sink_type metadata"


def test_rule_to_type_map_covers_every_rule():
    """absp.sinks.sweep.SINK_CLASS_CONFIGS['control_transfer'].rule_to_type
    must include every rule id from the YAML — otherwise the sweep
    silently drops hits whose check_id isn't recognized."""
    doc = yaml.safe_load(RULES_PATH.read_text())
    rule_ids = {r["id"] for r in doc["rules"]}
    mapped = set(SINK_CLASS_CONFIGS["control_transfer"].rule_to_type.keys())
    missing = rule_ids - mapped
    assert not missing, f"rules without rule_to_type entry: {missing}"


def test_rule_ids_unique():
    doc = yaml.safe_load(RULES_PATH.read_text())
    rule_ids = [r["id"] for r in doc["rules"]]
    assert len(rule_ids) == len(set(rule_ids)), \
        "duplicate rule ids in rules-control-transfer.yml"


def test_pattern_or_pattern_either_present():
    doc = yaml.safe_load(RULES_PATH.read_text())
    for rule in doc["rules"]:
        has = ("pattern" in rule) or ("pattern-either" in rule)
        assert has, f"rule {rule.get('id')} has no pattern / pattern-either"


def test_sink_types_recognised_by_store():
    """Every metadata.sink_type must appear in absp.db.store.SINK_TYPES,
    otherwise the sweep's upsert raises ValueError."""
    from absp.db.store import SINK_TYPES
    doc = yaml.safe_load(RULES_PATH.read_text())
    for rule in doc["rules"]:
        st = rule["metadata"]["sink_type"]
        assert st in SINK_TYPES, \
            f"sink_type {st!r} (rule {rule['id']}) not in SINK_TYPES"


def test_pr462_activity_start_rule_includes_obtainstarter():
    """PR 4.6.2 — sink-activity-start-privileged must catch the
    ActivityStarter Builder origin (`obtainStarter`) so CT1 sees
    CVE-2025-48627's call chain."""
    text = RULES_PATH.read_text()
    assert "obtainStarter" in text, \
        "sink-activity-start-privileged must match $X.obtainStarter(...)"


def test_pr462_pending_intent_rule_includes_addflags():
    """PR 4.6.2 — sink-pending-intent-flags must catch the
    dispatch-time apply (`addFlags(getPendingIntentLaunchFlags())`) so
    CT1 sees CVE-2023-20918's gated site."""
    text = RULES_PATH.read_text()
    assert "addFlags" in text, \
        "sink-pending-intent-flags must match $INTENT.addFlags($X.getPendingIntentLaunchFlags())"
    assert "getPendingIntentLaunchFlags" in text


def test_pr462_ast_shape_predicate_covers_new_sinks():
    """PR 4.6.2 — ControlTransferSinks.qll's AST-shape predicate
    (`isControlTransferSinkByShape`) must include the new patterns so
    the validation-mode wildcard fallback recognises them."""
    qll = (Path(__file__).resolve().parent.parent
           / "absp" / "codeql" / "lib"
           / "ControlTransferSinks.qll").read_text()
    assert "obtainStarter" in qll, \
        "AST-shape predicate must include obtainStarter for activity_start"
    assert "addFlags" in qll, \
        "AST-shape predicate must include addFlags for pending_intent_override"
