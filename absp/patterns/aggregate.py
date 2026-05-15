"""Build per-(component, sub_component) buckets from the catalog.

Pure DB queries + frequency analysis. No LLM, no network. The output is
deterministic and feeds both the markdown brief renderer and (later) the
LLM pattern extractor.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)


@dataclass(slots=True)
class FixCommitMeta:
    project: str
    commit_hash: str
    subject: str
    files_changed: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CVERow:
    cve_id: str
    severity: str | None
    type: str | None
    bulletin_section: str | None
    affected_versions: list[str]
    first_seen_month: str
    vuln_type: str
    trigger_surface: str
    exploit_primitive: str
    confidence: float
    rationale: str
    classify_model: str
    # Per-commit fix metadata (backports get one entry each).
    fix_commits: list[FixCommitMeta] = field(default_factory=list)
    # Functions touched, aggregated across all fix_commits via diff parse.
    functions_touched: list[str] = field(default_factory=list)

    # Compat shims for the existing renderer (uses these names).
    @property
    def files_changed(self) -> list[str]:
        out: list[str] = []
        for fc in self.fix_commits:
            out.extend(fc.files_changed)
        return out

    @property
    def fix_projects(self) -> list[str]:
        return [fc.project for fc in self.fix_commits]

    @property
    def fix_hashes(self) -> list[str]:
        return [fc.commit_hash for fc in self.fix_commits]

    @property
    def fix_subjects(self) -> list[str]:
        return [fc.subject for fc in self.fix_commits]


@dataclass(slots=True)
class Bucket:
    component: str
    sub_component: str  # "" if unspecified
    cves: list[CVERow] = field(default_factory=list)

    @property
    def n(self) -> int:
        return len(self.cves)

    @property
    def slug(self) -> str:
        c = _slugify(self.component)
        s = _slugify(self.sub_component) if self.sub_component else "_unspecified"
        return f"{c}/{s}"

    @property
    def display(self) -> str:
        return f"{self.component} / {self.sub_component or '(unspecified)'}"

    def vuln_type_counts(self) -> Counter:
        return Counter(c.vuln_type for c in self.cves)

    def trigger_surface_counts(self) -> Counter:
        return Counter(c.trigger_surface for c in self.cves)

    def exploit_primitive_counts(self) -> Counter:
        return Counter(c.exploit_primitive for c in self.cves)

    def severity_counts(self) -> Counter:
        return Counter(c.severity or "(unknown)" for c in self.cves)

    def hot_files(self, *, min_count: int = 2) -> list[tuple[str, int]]:
        c: Counter = Counter()
        for cve in self.cves:
            for f in cve.files_changed:
                c[f] += 1
        return [(f, n) for f, n in c.most_common() if n >= min_count]

    def hot_functions(self, *, min_count: int = 2) -> list[tuple[str, int]]:
        c: Counter = Counter()
        for cve in self.cves:
            # de-dupe within a single CVE so a file with 3 hunks in one func
            # doesn't inflate the bucket-wide count.
            for fn in set(cve.functions_touched):
                c[fn] += 1
        return [(fn, n) for fn, n in c.most_common() if n >= min_count]

    def cves_by_vuln_type(self) -> dict[str, list[CVERow]]:
        out: dict[str, list[CVERow]] = {}
        for c in self.cves:
            out.setdefault(c.vuln_type, []).append(c)
        return out


_SLUG_RE = re.compile(r"[^A-Za-z0-9]+")


def _slugify(s: str) -> str:
    s = _SLUG_RE.sub("_", s.strip()).strip("_")
    return s or "_"


def build_buckets(conn: sqlite3.Connection) -> list[Bucket]:
    """Return one Bucket per (component, sub_component) combination that
    contains at least one classified CVE. Confirmed-only — pending CVEs are
    excluded since their pattern would be uncertain.
    """
    rows = conn.execute(
        """SELECT c.cve_id, c.severity, c.type, c.bulletin_section,
                  c.affected_versions, c.first_seen_month,
                  c.bulletin_component, c.sub_component,
                  cc.vuln_type, cc.trigger_surface, cc.exploit_primitive,
                  cc.confidence, cc.rationale, cc.model AS classify_model
           FROM cve c
           JOIN cve_classification cc ON cc.cve_id = c.cve_id
           WHERE c.fix_state = 'confirmed'
             AND c.bulletin_component IS NOT NULL
             AND c.bulletin_component != ''"""
    ).fetchall()

    by_key: dict[tuple[str, str], Bucket] = {}
    for r in rows:
        comp = r["bulletin_component"]
        sub = (r["sub_component"] or "").strip()
        key = (comp, sub)
        if key not in by_key:
            by_key[key] = Bucket(component=comp, sub_component=sub)

        try:
            affected = json.loads(r["affected_versions"]) if r["affected_versions"] else []
        except (TypeError, json.JSONDecodeError):
            affected = []
        by_key[key].cves.append(CVERow(
            cve_id=r["cve_id"],
            severity=r["severity"],
            type=r["type"],
            bulletin_section=r["bulletin_section"],
            affected_versions=affected,
            first_seen_month=r["first_seen_month"],
            vuln_type=r["vuln_type"],
            trigger_surface=r["trigger_surface"],
            exploit_primitive=r["exploit_primitive"],
            confidence=float(r["confidence"]),
            rationale=r["rationale"] or "",
            classify_model=r["classify_model"] or "",
        ))

    # Hydrate fix_commit metadata per CVE in one batch query.
    cve_ids = [c.cve_id for b in by_key.values() for c in b.cves]
    if cve_ids:
        ph = ",".join(["?"] * len(cve_ids))
        commit_rows = conn.execute(
            f"""SELECT cve_id, project, commit_hash, subject, files_changed
                FROM fix_commit
                WHERE cve_id IN ({ph})""",
            cve_ids,
        ).fetchall()
        commits_by_cve: dict[str, list] = {}
        for cr in commit_rows:
            commits_by_cve.setdefault(cr["cve_id"], []).append(cr)
        # Splice into the CVE rows.
        for b in by_key.values():
            for c in b.cves:
                for cr in commits_by_cve.get(c.cve_id, []):
                    try:
                        files = json.loads(cr["files_changed"]) if cr["files_changed"] else []
                    except (TypeError, json.JSONDecodeError):
                        files = []
                    c.fix_commits.append(FixCommitMeta(
                        project=cr["project"],
                        commit_hash=cr["commit_hash"],
                        subject=cr["subject"] or "",
                        files_changed=files,
                    ))

    # Hydrate function names per CVE (joined from inspect/extract output cached
    # in fix_commit.diff_summary if present, else extracted on demand from the
    # cached patch text). We pull from the patches cache directly to avoid
    # an extra DB hit.
    _hydrate_functions(by_key.values())

    return sorted(by_key.values(), key=lambda b: (-b.n, b.component, b.sub_component))


def _hydrate_functions(buckets) -> None:
    """Populate ``CVERow.functions_touched`` by parsing cached patches.
    Best-effort — silently skip any patch we can't read.
    """
    from absp.inspect.extract import parse_patch
    patch_root = Path("data") / "manifest_cache" / "patches"
    cl_root = Path("data") / "manifest_cache" / "codelinaro"
    for b in buckets:
        for c in b.cves:
            for project, sha in zip(c.fix_projects, c.fix_hashes):
                if not project or not sha:
                    continue
                patch_text = _read_cached_patch(patch_root, cl_root, project, sha)
                if not patch_text:
                    continue
                try:
                    for f in parse_patch(patch_text):
                        c.functions_touched.extend(f.functions)
                except Exception:  # noqa: BLE001
                    continue


def _read_cached_patch(patch_root: Path, cl_root: Path, project: str, sha: str) -> str:
    if project.startswith("clo/"):
        p = cl_root / "git.codelinaro.org" / project / f"{sha}.patch"
        if p.exists():
            return p.read_text(errors="replace")
        return ""
    p = patch_root / "android.googlesource.com" / project / f"{sha}.patch"
    if p.exists():
        return p.read_text(errors="replace")
    return ""
