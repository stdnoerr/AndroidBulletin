"""Tests for absp.codeql.sync — extensions/sinks.model.yml round-trip.

Acceptance:
  - The data extension YAML matches CodeQL's schema (extensions: list with
    addsTo + data fields).
  - Every sink row in data/sinks.json (or the test fixture) becomes a tuple
    in the YAML, no drops.
  - The tuple shape matches what Sinks.qll expects.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from absp.codeql.sync import build_extension_payload, write_sinks_model_yml


def _fixture_sinks() -> list[dict]:
    return [
        {
            "file": "frameworks-base/services/X.java",
            "function": "doIt",
            "lineno": 42,
            "sink_type": "new_File",
            "trust_check": "assertCallerIsOwnerRootOrVerifier",
            "untrusted_params": ["name"],
            "confidence": "high",
            "reasoning": "caller-controlled name flows to File ctor",
            "aosp_tag": "android-16.0.0_r4",
        },
        {
            "file": "packages/providers/MediaProvider/src/Y.java",
            "function": "openFile",
            "lineno": 200,
            "sink_type": "content_provider_open_file",
            "trust_check": "other",
            "untrusted_params": ["uri", "mode"],
            "confidence": "medium",
            "reasoning": "enforceTree(uri) is structural, not a permission check",
            "aosp_tag": "android-16.0.0_r4",
        },
    ]


def test_payload_shape_matches_codeql_data_ext_schema():
    payload = build_extension_payload(_fixture_sinks())
    assert "extensions" in payload
    assert isinstance(payload["extensions"], list)
    ext = payload["extensions"][0]
    assert ext["addsTo"]["pack"] == "absp/codeql"
    assert ext["addsTo"]["extensible"] == "catalogSink"
    assert isinstance(ext["data"], list)


def test_every_sink_becomes_at_least_one_tuple():
    payload = build_extension_payload(_fixture_sinks())
    rows = payload["extensions"][0]["data"]
    # Each fixture row has a tree-prefixed path, so sync emits 2 variants
    # per sink (original + tree-relative). 2 sinks => 4 tuples.
    assert len(rows) == 4
    files = {r[0] for r in rows}
    # Both the original (data-aosp-relative) and the DB-source-root-relative
    # form should be present.
    assert "frameworks-base/services/X.java" in files
    assert "services/X.java" in files
    assert "packages/providers/MediaProvider/src/Y.java" in files
    assert "src/Y.java" in files


def test_tuple_field_order_matches_qll_predicate():
    """Sinks.qll declares: catalogSink(file, lineno, sinkType, function,
    trustCheck, confidence). The YAML data row must match that order
    positionally — CodeQL doesn't field-name the tuples."""
    payload = build_extension_payload([_fixture_sinks()[0]])
    row = payload["extensions"][0]["data"][0]
    assert row[0] == "frameworks-base/services/X.java"   # file
    assert row[1] == 42                                  # lineno (int)
    assert row[2] == "new_File"                          # sinkType
    assert row[3] == "doIt"                              # function
    assert row[4] == "assertCallerIsOwnerRootOrVerifier" # trustCheck
    assert row[5] == "high"                              # confidence


def test_lineno_is_int_not_string():
    """CodeQL extensible predicates type-check tuple cols; lineno is
    declared `int` so YAML must emit an integer, not a string."""
    payload = build_extension_payload(_fixture_sinks())
    for row in payload["extensions"][0]["data"]:
        assert isinstance(row[1], int)


def test_round_trip_yaml_parses(tmp_path):
    """write_sinks_model_yml + yaml.safe_load gets us back the same data.
    Two fixture sinks × two path-variants each = four tuples."""
    sinks_path = tmp_path / "sinks.json"
    sinks_path.write_text(json.dumps({"schema_version": 1, "sinks": _fixture_sinks()}))
    out = tmp_path / "ext.model.yml"
    n = write_sinks_model_yml(sinks_path, out)
    assert n == 4
    text = out.read_text()
    assert text.startswith("# AUTO-GENERATED")
    parsed = yaml.safe_load(text)
    assert parsed["extensions"][0]["addsTo"]["extensible"] == "catalogSink"
    assert len(parsed["extensions"][0]["data"]) == 4


def test_real_sinks_json_round_trips_if_present():
    """If data/sinks.json exists (from a prior `absp sinks build`), every
    sink produces at least one tuple. Tree-prefixed paths produce 2 (the
    original + the source-root-relative variant)."""
    sj = Path("data/sinks.json")
    if not sj.exists():
        pytest.skip("data/sinks.json not present; run absp sinks build first")
    raw = json.loads(sj.read_text())
    payload = build_extension_payload(raw["sinks"])
    n_out = len(payload["extensions"][0]["data"])
    n_in = len(raw["sinks"])
    assert n_out >= n_in
    assert n_out <= 2 * n_in
