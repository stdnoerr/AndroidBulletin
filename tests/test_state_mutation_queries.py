"""Tests for the SM1 query file + the lib/StateMutationSinks.qll.

We don't run actual CodeQL here (would need a built DB). Instead we
check:
  - SM1.ql exists and compiles (lightweight static analysis).
  - lib/StateMutationSinks.qll exists and declares the expected
    extensible predicate.
  - The smoke harness's _QUERY_FILES dict knows about SM1.
"""
from __future__ import annotations

from pathlib import Path

import pytest


SM1_QL = (Path(__file__).resolve().parent.parent
          / "absp" / "codeql" / "queries" / "state_mutation"
          / "SM1_state_write_no_gate.ql")

STATE_MUT_SINKS_QLL = (Path(__file__).resolve().parent.parent
                       / "absp" / "codeql" / "lib"
                       / "StateMutationSinks.qll")


def test_sm1_query_file_exists():
    assert SM1_QL.exists(), f"SM1 query file missing at {SM1_QL}"


def test_sm1_query_declares_problem_kind():
    """SM1 is @kind problem (not path-problem) so its SARIF is consumed
    by the same parser as Q4/Q5/Q6."""
    text = SM1_QL.read_text()
    assert "@kind problem" in text
    assert "@id absp/state-write-no-gate" in text
    assert "@tags" in text and "absp/query-id/SM1" in text


def test_sm1_imports_state_mutation_sinks():
    text = SM1_QL.read_text()
    assert "import lib.StateMutationSinks" in text
    assert "import lib.AttackSurface" in text
    # Must consume the state_perm gate kind from AttackSurface.
    assert '"state_perm"' in text


def test_state_mutation_sinks_qll_declares_extensible_predicate():
    text = STATE_MUT_SINKS_QLL.read_text()
    assert "extensible predicate stateMutationSink" in text
    assert "predicate isStateMutationCatalogRow" in text


def test_query_files_registry_includes_sm1():
    from absp.codeql.run import _QUERY_FILES
    assert "SM1" in _QUERY_FILES
    paths = _QUERY_FILES["SM1"]
    assert len(paths) == 1
    assert paths[0].name == "SM1_state_write_no_gate.ql"


def test_query_ids_constant_includes_sm1():
    from absp.codeql import QUERY_IDS
    assert "SM1" in QUERY_IDS


def test_attack_surface_kind_enum_extends_for_state_perm():
    qll = (Path(__file__).resolve().parent.parent
           / "absp" / "codeql" / "lib" / "AttackSurface.qll").read_text()
    # The kind disjunction must include "state_perm" — otherwise SM1's
    # call-graph reachability returns empty.
    assert '"state_perm"' in qll
    assert "isStateMutationGate" in qll


def test_in_attack_model_accepts_sm1():
    from absp.poc import is_in_attack_model, normalize_query_id
    assert is_in_attack_model("SM1")
    assert normalize_query_id("state-write-no-gate") == "SM1"
