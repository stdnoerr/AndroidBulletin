"""Tests for absp/sinks/rules-state-mutation.yml — parses, every rule has
the required metadata, sink_types align with the SinkClassConfig.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from absp.sinks.sweep import SINK_CLASS_CONFIGS


RULES_PATH = Path(__file__).resolve().parent.parent / "absp" / "sinks" / "rules-state-mutation.yml"


def test_state_mutation_rules_yaml_parses():
    assert RULES_PATH.exists(), "rules-state-mutation.yml is missing"
    doc = yaml.safe_load(RULES_PATH.read_text())
    assert isinstance(doc, dict)
    assert "rules" in doc and isinstance(doc["rules"], list)
    assert len(doc["rules"]) >= 4, "expected at least 4 state_mutation rule families"


def test_every_rule_carries_required_metadata():
    doc = yaml.safe_load(RULES_PATH.read_text())
    for rule in doc["rules"]:
        meta = rule.get("metadata") or {}
        assert meta.get("sink_class") == "state_mutation", \
            f"rule {rule.get('id')} missing or wrong sink_class"
        assert "sink_type" in meta, \
            f"rule {rule.get('id')} missing sink_type metadata"


def test_rule_to_type_map_covers_every_rule():
    """absp.sinks.sweep.SINK_CLASS_CONFIGS['state_mutation'].rule_to_type
    must include every rule id from the YAML — otherwise the sweep
    silently drops hits whose check_id isn't recognized."""
    doc = yaml.safe_load(RULES_PATH.read_text())
    rule_ids = {r["id"] for r in doc["rules"]}
    mapped = set(SINK_CLASS_CONFIGS["state_mutation"].rule_to_type.keys())
    missing = rule_ids - mapped
    assert not missing, f"rules without rule_to_type entry: {missing}"


def test_rule_ids_unique():
    doc = yaml.safe_load(RULES_PATH.read_text())
    rule_ids = [r["id"] for r in doc["rules"]]
    assert len(rule_ids) == len(set(rule_ids)), \
        "duplicate rule ids in rules-state-mutation.yml"


def test_pattern_or_pattern_either_present():
    """Each rule must have a `pattern` or `pattern-either` — semgrep
    silently ignores rules with neither."""
    doc = yaml.safe_load(RULES_PATH.read_text())
    for rule in doc["rules"]:
        has = ("pattern" in rule) or ("pattern-either" in rule)
        assert has, f"rule {rule.get('id')} has no pattern / pattern-either"
