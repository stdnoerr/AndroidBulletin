"""Load findings from SARIF (CodeQL) or Semgrep JSON into Finding objects."""
from __future__ import annotations

import json
import re
from pathlib import Path

from absp.hunt.fp_filter import Finding
from absp.hunt.registry import lookup as lookup_meta


# CodeQL @id is "absp/<slug>". Map slug → plan_id. Keep in sync with the
# `queries/codeql/*.ql` @id directives.
_SLUG_TO_PID = {
    # R1
    "stub-no-identity-check":         "P1",
    "packagename-no-uid-ownership":   "P2",
    "flags-or-without-mask":          "P4",
    "cleared-identity-taint":         "E1",
    "path-traversal-caller-uri":      "E3",
    # R2
    "wm-stub-no-perm-check":          "P5",
    "callinguid-vs-ownerid-missing":  "P6",
    "isuserunlocked-missing":         "E5",
    # R3 (extension)
    "install-grant-no-user-restriction": "P8",
    "pi-launchflags-from-caller":     "P10",
    "bal-guard-missing":              "P12",
}


def _pid_for_codeql_rule(rule_id: str) -> str:
    """Extract plan_id from a CodeQL @id, falling back to the rule_id itself."""
    # rule_id is typically "absp/path-traversal-caller-uri" or "java/path-injection"
    if rule_id.startswith("absp/"):
        slug = rule_id.split("/", 1)[1]
        return _SLUG_TO_PID.get(slug, slug.upper())
    # Stock CodeQL rules — keep the full rule_id so registry matches
    return rule_id


def load_codeql_sarif(sarif_path: Path) -> list[Finding]:
    data = json.loads(sarif_path.read_text())
    out = []
    for run_idx, run in enumerate(data.get("runs", [])):
        for r_idx, result in enumerate(run.get("results", [])):
            rule_id = result.get("ruleId", "")
            pid = _pid_for_codeql_rule(rule_id)
            meta = lookup_meta(pid)
            locs = result.get("locations") or []
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {})
            uri = phys.get("artifactLocation", {}).get("uri", "")
            region = phys.get("region", {})
            line = region.get("startLine", 0)
            end_line = region.get("endLine")
            msg = result.get("message", {}).get("text", "")
            out.append(Finding(
                finding_id=f"{pid}#{r_idx}",
                query_id=pid,
                source=meta["source"],
                source_bucket=meta["source_bucket"],
                source_cves=meta["source_cves"],
                file_path=uri,
                line=int(line),
                end_line=int(end_line) if end_line else None,
                message=msg,
            ))
    return out


def load_semgrep_json(json_path: Path) -> list[Finding]:
    data = json.loads(json_path.read_text())
    out = []
    for r_idx, result in enumerate(data.get("results", [])):
        check_id = result.get("check_id", "")
        # Semgrep check_id like "rules.E2-pi-mutable-implicit-intent.pi-mutable-implicit-intent"
        # or just the rule id field. Map to PID via filename or content.
        pid = _semgrep_pid(check_id, json_path)
        meta = lookup_meta(pid)
        msg = result.get("extra", {}).get("message", "")
        out.append(Finding(
            finding_id=f"{pid}#{r_idx}",
            query_id=pid,
            source="semgrep" if meta["source"] in {"corpus", "external"} else meta["source"],
            source_bucket=meta["source_bucket"],
            source_cves=meta["source_cves"],
            file_path=result.get("path", ""),
            line=int(result.get("start", {}).get("line", 0)),
            end_line=int(result.get("end", {}).get("line", 0)) or None,
            message=msg,
        ))
    return out


def _semgrep_pid(check_id: str, source_file: Path) -> str:
    """Derive plan_id from semgrep check_id or source filename."""
    # Source filename "P3-string-persist...json" or just "P3.json"
    name = source_file.stem
    m = re.match(r"^([PE]\d+)(?:-|\.|$|_)", name)
    if m:
        return m.group(1)
    # Try check_id — Semgrep emits `path.to.rule.E2-name.id`; look for [PE]\d+
    m = re.search(r"\b([PE]\d+)\b", check_id)
    if m:
        return m.group(1)
    return check_id
