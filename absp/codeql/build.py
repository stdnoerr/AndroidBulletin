"""Wrap `codeql database create` for the AOSP corpus.

Java extraction needs JDK 17 or 21 — the system JDK on Arch is currently
25 which CodeQL's javac rejects ("Unsupported Java specification version
25"). We force JAVA_HOME if a known-good JDK is on disk.

Usage from CLI:
    absp codeql build --aosp-path data/aosp --aosp-tag android-16.0.0_r4

IMPORTANT — full-tree requirement:
    `--aosp-path` MUST point at a full AOSP source tree containing
    frameworks/base + every relevant packages/ subtree. A per-project
    source root (e.g. just `data/aosp/packages/providers/MediaProvider`)
    will NOT work for Q1..Q6: CodeQL can't resolve `*.Stub` or
    `ContentProvider` supertypes without `frameworks/base` in scope,
    so `AttackSurface::isExposed` silently returns empty and every
    query produces 0 hits.

    For per-CVE validation DBs, this means building a full AOSP tree at
    each (parent_sha, fix_sha) — see absp.codeql.validate.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from absp.codeql import DB_ROOT

log = logging.getLogger(__name__)

# Candidate JDK paths, in priority order. First one that exists wins.
_JDK_SEARCH_PATHS = [
    Path.home() / ".local" / "share" / "jdk" / "jdk-17.0.2",
    Path.home() / ".local" / "share" / "jdk" / "jdk-21",
    Path("/usr/lib/jvm/java-17-openjdk"),
    Path("/usr/lib/jvm/java-21-openjdk"),
]


@dataclass
class BuildResult:
    db_path: Path
    elapsed_seconds: float
    exit_code: int
    stderr_tail: str


def _resolve_jdk() -> Path | None:
    for p in _JDK_SEARCH_PATHS:
        if (p / "bin" / "javac").exists():
            return p
    return None


def _codeql_bin() -> str:
    found = shutil.which("codeql")
    if found:
        return found
    raise RuntimeError("codeql CLI not found on PATH")


def build_database(
    aosp_path: Path,
    aosp_tag: str,
    *,
    db_root: Path = DB_ROOT,
    overwrite: bool = True,
    jdk_path: Path | None = None,
) -> BuildResult:
    """Run `codeql database create` and return its outcome.

    aosp_path  — directory holding frameworks-base/, packages/, ... (the
                 same root the PR3 sweep used).
    aosp_tag   — used as the DB directory name (data/codeql/<aosp_tag>).
    """
    import time
    aosp_path = Path(aosp_path).resolve()
    dest = (db_root / aosp_tag).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    jdk = jdk_path or _resolve_jdk()
    if jdk is not None:
        env["JAVA_HOME"] = str(jdk)
        env["PATH"] = f"{jdk / 'bin'}:{env.get('PATH','')}"
        log.info("using JDK at %s", jdk)
    else:
        log.warning("no compatible JDK found; relying on system javac "
                    "(CodeQL needs <=21).")

    # Force IPv4 for all spawned JVMs (Gradle daemon, dep-graph plugin).
    # On hosts where DNS returns both v4 and v6 for repo.maven.apache.org
    # but only v4 is routable, the Gradle daemon spawned by CodeQL's
    # autobuilder hangs in a retry loop hitting v6 first. preferIPv4Stack
    # makes it pick v4 immediately. Curl and a bare HttpURLConnection
    # both fall back gracefully — only the Gradle config doesn't.
    existing = env.get("JAVA_TOOL_OPTIONS", "")
    flag = "-Djava.net.preferIPv4Stack=true"
    if flag not in existing:
        env["JAVA_TOOL_OPTIONS"] = (existing + " " + flag).strip()

    cmd = [
        _codeql_bin(), "database", "create", str(dest),
        "--language=java", "--build-mode=none",
        f"--source-root={aosp_path}",
    ]
    if overwrite:
        cmd.append("--overwrite")

    log.info("running: %s", " ".join(cmd))
    t0 = time.monotonic()
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    elapsed = time.monotonic() - t0

    return BuildResult(
        db_path=dest,
        elapsed_seconds=elapsed,
        exit_code=proc.returncode,
        stderr_tail=(proc.stderr or "")[-2000:],
    )
