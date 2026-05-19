"""Static tests for the CT1 query file + lib/ControlTransferSinks.qll +
lib/ControlTransferGates.qll.

Like test_state_mutation_queries.py, no real CodeQL execution here —
the synthetic-DB unit test for the gate predicate lives in
tests/test_control_transfer_gates.py and is skipped if codeql isn't
available.
"""
from __future__ import annotations

from pathlib import Path

import pytest


CT1_QL = (Path(__file__).resolve().parent.parent
          / "absp" / "codeql" / "queries" / "control_transfer"
          / "CT1_caller_identity_not_consumed.ql")

CT_SINKS_QLL = (Path(__file__).resolve().parent.parent
                / "absp" / "codeql" / "lib"
                / "ControlTransferSinks.qll")

CT_GATES_QLL = (Path(__file__).resolve().parent.parent
                / "absp" / "codeql" / "lib"
                / "ControlTransferGates.qll")


def test_ct1_query_file_exists():
    assert CT1_QL.exists(), f"CT1 query file missing at {CT1_QL}"


def test_ct1_query_declares_problem_kind():
    text = CT1_QL.read_text()
    assert "@kind problem" in text
    assert "@id absp/control-transfer-no-caller-consumption" in text
    assert "@tags" in text and "absp/query-id/CT1" in text


def test_ct1_imports_control_transfer_sinks():
    """CT1 consumes the control_transfer catalog. After PR 4.6.1 it
    imports the path-graph module which in turn imports
    ControlTransferSinks / AttackSurface / ControlTransferGates — we
    accept either the direct or transitive import shape."""
    text = CT1_QL.read_text()
    has_pathgraph = "import lib.ControlTransferPathGraph" in text
    has_direct = ("import lib.ControlTransferSinks" in text
                  and "import lib.AttackSurface" in text)
    assert has_pathgraph or has_direct, (
        "CT1 must import either ControlTransferPathGraph (PR 4.6.1) "
        "or both ControlTransferSinks + AttackSurface (PR 4.6)")


def test_ct1_is_path_problem_query():
    """PR 4.6.1: CT1 is now @kind path-problem so each finding carries
    an explicit (entry, sink) path that the validate harness can diff."""
    text = CT1_QL.read_text()
    assert "@kind path-problem" in text, \
        "CT1 must be @kind path-problem after PR 4.6.1"
    # Path-problem queries select (sink, source, sink, message).
    # Look for the four-column select rather than the two-column one.
    assert "select sinkExpr, source, sink" in text or \
           "select sink, source, sink" in text, \
        "CT1's select must emit (sink, source, sink, message) for path-problem"


def test_ct_pathgraph_qll_present():
    """ControlTransferPathGraph.qll exposes the custom call-chain
    PathGraph used by CT1 after PR 4.6.1."""
    qll = (Path(__file__).resolve().parent.parent
           / "absp" / "codeql" / "lib"
           / "ControlTransferPathGraph.qll")
    assert qll.exists(), "ControlTransferPathGraph.qll missing"
    text = qll.read_text()
    assert "newtype TCtPathNode" in text
    assert "query predicate edges" in text
    assert "ungatedCallEdge" in text


def test_control_transfer_sinks_qll_declares_extensible_predicate():
    text = CT_SINKS_QLL.read_text()
    assert "extensible predicate controlTransferSink" in text
    assert "predicate isControlTransferCatalogRow" in text
    assert "predicate isControlTransferSinkByShape" in text


def test_control_transfer_gates_qll_declares_unified_predicate():
    text = CT_GATES_QLL.read_text()
    assert "predicate isCallerIdentityConsumed" in text
    assert "predicate methodConsumesCallerIdentity" in text
    assert "predicate isCallerIdentityExpr" in text
    # Each of the five branch helpers must be present so it is clear
    # that the unified predicate is genuinely covering all five idioms.
    for branch in (
        "branchPermCheckDominates",
        "branchEqualityDominates",
        "branchSinkArgDirect",
        "branchNamedPredicateDominates",
        "branchBuilderSetter",
    ):
        assert branch in text, f"missing branch helper: {branch}"


def test_query_files_registry_includes_ct1():
    from absp.codeql.run import _QUERY_FILES
    assert "CT1" in _QUERY_FILES
    paths = _QUERY_FILES["CT1"]
    assert len(paths) == 1
    assert paths[0].name == "CT1_caller_identity_not_consumed.ql"


def test_query_ids_constant_includes_ct1():
    from absp.codeql import QUERY_IDS
    assert "CT1" in QUERY_IDS


def test_attack_surface_kind_enum_extends_for_control_transfer():
    qll = (Path(__file__).resolve().parent.parent
           / "absp" / "codeql" / "lib" / "AttackSurface.qll").read_text()
    # The kind disjunction in `methodHasGate` must include
    # "control_transfer" — otherwise CT1's call-graph reachability
    # returns empty.
    assert '"control_transfer"' in qll
    assert "methodConsumesCallerIdentity" in qll


def test_in_attack_model_accepts_ct1():
    from absp.poc import is_in_attack_model, normalize_query_id
    assert is_in_attack_model("CT1")
    assert normalize_query_id(
        "control-transfer-no-caller-consumption") == "CT1"
    # Legacy slugs from the pre-revision brief must also fold to CT1
    # (collapse from CT2/CT3 -> CT1).
    assert normalize_query_id("transfer-input-no-uid") == "CT1"
    assert normalize_query_id("pending-intent-flag-override") == "CT1"
