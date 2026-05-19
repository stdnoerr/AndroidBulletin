"""Dynamic unit test for ControlTransferGates::isCallerIdentityConsumed.

Per the PR 4.6 maintainer-revised brief (2026-05-19), CT1 collapses to
a single gate predicate that recognises five distinct fix idioms. This
test verifies the predicate fires on synthetic Java fixtures mirroring
each idiom and is silent on a no-gate baseline.

Process:
  1. Build a CodeQL DB from tests/fixtures/control_transfer/src using
     CodeQL's bundled JDK (the system JDK is too new — major class
     version mismatch with the extractor).
  2. Run absp/codeql/queries/_test/ct1_gate_predicate.ql against the DB.
  3. Parse the BQRS / CSV output. For every sink call site recorded
     under a fixture filename, assert the verdict matches the per-fixture
     expectation.

The test is skipped if `codeql` isn't on PATH so the standard pytest
suite stays runnable on machines without CodeQL.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "control_transfer"
SRC_DIR = FIXTURE_DIR / "src"
DB_DIR = FIXTURE_DIR / "db"
QLPACK_DIR = REPO_ROOT / "absp" / "codeql"
TEST_QUERY = QLPACK_DIR / "queries" / "_test" / "ct1_gate_predicate.ql"

# Per-fixture expectation: file basename -> set of sink-method names that
# MUST fire GATED for that file (anything else, including extra calls,
# must fire UNGATED). For Baseline_NoGate every call must fire UNGATED.
EXPECTED_GATED: dict[str, set[str]] = {
    "Idiom1_OwnerUidEquality.java": {"transferToHost"},
    "Idiom2_PermCheckPlusHelper.java": {"injectInputEvent"},
    "Idiom3_BuilderSetter.java": {
        "setRealCallingPid", "setRealCallingUid", "startNextMatchingActivity",
    },
    "Idiom4_CompositeOrGate.java": {"killBackgroundProcesses"},
    "Idiom5_NamedPredicate.java": {"send"},
    # PR 4.6.2 — CVE-2025-48627 (CT1's catalog gap fix). The fix
    # captures Binder.getCallingUid() and threads it into
    # setRealCallingUid; the entry method's `obtainStarter` catalog
    # sink is reached with branch (e) firing.
    "Idiom6_ActivityStarterBuilder.java": {"obtainStarter", "setRealCallingUid"},
    "Idiom6_ActivityStarterBuilderPreFix.java": set(),  # arg is r.launchedFromUid
    # PR 4.6.2 — CVE-2023-20918 (CT1's catalog gap fix). isCallerRecents
    # is a named caller predicate consuming Binder.getCallingUid().
    "Idiom7_PendingIntentAddFlags.java": {"addFlags"},
    "Idiom7_PendingIntentAddFlagsPreFix.java": set(),  # unconditional
    "Baseline_NoGate.java": set(),  # nothing should fire GATED here
}


def _codeql_available() -> bool:
    return shutil.which("codeql") is not None


def _bundled_jdk_dir() -> Path | None:
    for candidate in (
        Path("/opt/codeql/tools/linux64/java"),
        Path("/opt/android-studio/jbr"),
    ):
        if (candidate / "bin" / "java").exists():
            return candidate
    return None


@pytest.fixture(scope="module")
def codeql_db() -> Path:
    if not _codeql_available():
        pytest.skip("codeql not on PATH")
    jdk = _bundled_jdk_dir()
    if jdk is None:
        pytest.skip("no compatible bundled JDK (need ≤21 for extractor)")

    # Rebuild only if any fixture source is newer than the DB.
    sources = sorted(SRC_DIR.rglob("*.java"))
    if DB_DIR.exists():
        db_mtime = (DB_DIR / "codeql-database.yml").stat().st_mtime \
            if (DB_DIR / "codeql-database.yml").exists() else 0
        latest_src = max((s.stat().st_mtime for s in sources), default=0)
        if db_mtime >= latest_src:
            return DB_DIR
        shutil.rmtree(DB_DIR, ignore_errors=True)

    env = os.environ.copy()
    env["JAVA_HOME"] = str(jdk)
    env["PATH"] = f"{jdk / 'bin'}:{env.get('PATH', '')}"

    proc = subprocess.run(
        [
            "codeql", "database", "create",
            "--language=java",
            f"--source-root={SRC_DIR}",
            "--build-mode=none",
            "--overwrite",
            str(DB_DIR),
        ],
        env=env, capture_output=True, text=True, timeout=300,
    )
    if proc.returncode != 0:
        pytest.skip(f"DB build failed: {proc.stderr[-500:]}")
    return DB_DIR


def _decode_bqrs(bqrs_path: Path) -> list[dict]:
    """Parse codeql bqrs to a list of {file, sink_method, verdict}.

    BQRS entity tuples carry only a `label` (no URL), so we recover the
    fixture file name from the second column, which embeds the
    declaring class name in the form
        "<verdict>: <ClassName>::<methodName> -> <sinkMethod>".
    The class name + ".java" is the fixture basename by convention.
    """
    proc = subprocess.run(
        ["codeql", "bqrs", "decode", "--format=json", str(bqrs_path)],
        capture_output=True, text=True, timeout=60,
    )
    proc.check_returncode()
    payload = json.loads(proc.stdout)
    select_key = next(iter(payload))
    rows = payload[select_key]["tuples"]
    out = []
    for row in rows:
        verdict_msg = row[1]
        verdict, _, label = verdict_msg.partition(":")
        # label like " Idiom1_OwnerUidEquality::transferTouchGesture -> transferToHost"
        class_part, _, sink_method = label.strip().partition("->")
        class_name = class_part.split("::", 1)[0].strip()
        out.append({
            "file": f"{class_name}.java",
            "sink_method": sink_method.strip(),
            "verdict": verdict.strip(),
        })
    return out


@pytest.fixture(scope="module")
def gate_results(codeql_db: Path) -> list[dict]:
    bqrs = FIXTURE_DIR / "gate_results.bqrs"
    proc = subprocess.run(
        [
            "codeql", "query", "run",
            f"--database={codeql_db}",
            f"--output={bqrs}",
            str(TEST_QUERY),
        ],
        capture_output=True, text=True, timeout=180,
    )
    if proc.returncode != 0:
        pytest.fail(f"query run failed: {proc.stderr[-500:]}")
    return _decode_bqrs(bqrs)


@pytest.mark.parametrize("fixture_file", sorted(EXPECTED_GATED.keys()))
def test_isCallerIdentityConsumed_per_fixture(
        gate_results: list[dict], fixture_file: str) -> None:
    expected_gated = EXPECTED_GATED[fixture_file]
    rows = [r for r in gate_results if r["file"] == fixture_file]
    assert rows, (
        f"no sink calls reported for {fixture_file}; check that the "
        f"fixture compiles and the sink names match Sinks.java")
    gated_methods = {r["sink_method"] for r in rows if r["verdict"] == "GATED"}
    ungated_methods = {r["sink_method"] for r in rows if r["verdict"] == "UNGATED"}

    # Every method we expect to be gated must appear in `gated_methods`.
    missing = expected_gated - gated_methods
    assert not missing, (
        f"{fixture_file}: expected GATED for {missing} but saw UNGATED. "
        f"Full rows: {rows}")

    # No method we don't expect should appear in `gated_methods` (for
    # baseline this means `gated_methods` must be empty).
    unexpected = gated_methods - expected_gated
    assert not unexpected, (
        f"{fixture_file}: unexpected GATED verdicts for {unexpected}. "
        f"Full rows: {rows}")

    # Sanity — together the verdicts should cover every reported row.
    assert gated_methods | ungated_methods == {r["sink_method"] for r in rows}
