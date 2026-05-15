"""Map (project, files_changed) → (component, sub_component) using the curated
``path_prefix_map.yaml`` rules. First-match-wins per file; the commit's overall
sub_component is the most common per-file label.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable

import yaml

log = logging.getLogger(__name__)

RULES_PATH = Path(__file__).resolve().parent / "path_prefix_map.yaml"


@dataclass(frozen=True, slots=True)
class Rule:
    project: str
    path: str           # may be empty → match any path within the project
    component: str
    sub_component: str


@lru_cache(maxsize=1)
def load_rules(path: Path = RULES_PATH) -> tuple[Rule, ...]:
    raw = yaml.safe_load(path.read_text())
    rules: list[Rule] = []
    for entry in raw or []:
        rules.append(Rule(
            project=entry["project"],
            path=(entry.get("path") or "") or "",
            component=entry["component"],
            sub_component=entry["sub_component"],
        ))
    return tuple(rules)


def classify_file(project: str, file_path: str, rules: Iterable[Rule] | None = None) -> tuple[str, str] | None:
    rules = rules if rules is not None else load_rules()
    for r in rules:
        if r.project != project:
            continue
        if r.path == "" or file_path.startswith(r.path):
            return r.component, r.sub_component
    return None


def classify_commit(project: str, files_changed: list[str]) -> tuple[str | None, str | None]:
    """Pick the dominant (component, sub_component) for a commit.

    All files vote; the most-common label wins. Ties broken by file order.
    """
    if not files_changed:
        # Fall through to a project-only rule (path == "") if one exists.
        for r in load_rules():
            if r.project == project and r.path == "":
                return r.component, r.sub_component
        return None, None

    rules = load_rules()
    labels: list[tuple[str, str]] = []
    for fp in files_changed:
        m = classify_file(project, fp, rules)
        if m:
            labels.append(m)
    if not labels:
        return None, None
    # Pick most common; Counter preserves insertion order for ties.
    counter = Counter(labels)
    (comp, sub), _ = counter.most_common(1)[0]
    return comp, sub


def classify_files_only(project: str, files_changed: list[str]) -> tuple[str | None, str | None]:
    return classify_commit(project, files_changed)


# ---------------------------------------------------------------------------
# DB integration
# ---------------------------------------------------------------------------

def apply_to_db(conn: sqlite3.Connection) -> dict[str, int]:
    """For every CVE with at least one fix_commit, derive sub_component from the
    commits' (project, files_changed) and update the ``cve`` row.

    Bulletin's section heading is preserved as ``bulletin_component`` and is
    authoritative; we only fill in ``sub_component`` (and update
    ``bulletin_component`` if it is currently NULL — e.g., for Pixel-only
    bulletins where the section was 'Pixel' generic).
    """
    n_updated = 0
    cur = conn.execute(
        """SELECT cve_id, GROUP_CONCAT(project, '|') AS projects,
                  GROUP_CONCAT(files_changed, '|||') AS files
           FROM fix_commit
           GROUP BY cve_id"""
    )
    for row in cur.fetchall():
        cve_id = row["cve_id"]
        projects = row["projects"].split("|") if row["projects"] else []
        files_blobs = row["files"].split("|||") if row["files"] else []
        all_labels: list[tuple[str, str]] = []
        for proj, fblob in zip(projects, files_blobs):
            try:
                files = json.loads(fblob) if fblob else []
            except json.JSONDecodeError:
                files = []
            comp, sub = classify_commit(proj, files)
            if comp and sub:
                all_labels.append((comp, sub))
        if not all_labels:
            continue
        counter = Counter(all_labels)
        (comp, sub), _ = counter.most_common(1)[0]
        conn.execute(
            "UPDATE cve SET sub_component = COALESCE(sub_component, ?), updated_at = datetime('now') WHERE cve_id = ?",
            (sub, cve_id),
        )
        n_updated += 1
    return {"updated": n_updated}
