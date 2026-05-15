"""Two-pass LLM FP filter for static-analysis findings.

Pass 1 (corpus-aware): Sonnet sees the source pattern brief + finding context.
Pass 2 (corpus-blind): Haiku sees only the finding context.

Disagreements between the two are the most interesting cases — they surface
both pattern-confirmation bias (aware-keep + blind-kill) and pattern-blindness
(aware-kill + blind-keep).
"""
from __future__ import annotations

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable

from absp.hunt.llm_proxy import LLMClient

log = logging.getLogger(__name__)

# Models per pass — corpus-aware needs careful judgment, corpus-blind is sanity check.
# Both available via LiteLLM proxy.
MODEL_AWARE = "claude-sonnet-4-6"
MODEL_BLIND = "claude-haiku-4-5@20251001"

CONTEXT_BEFORE = 25
CONTEXT_AFTER = 25
ENCLOSING_METHOD_LINES = 80      # try to expand to enclosing method when feasible


@dataclass
class Finding:
    """Normalized finding from any engine."""
    finding_id: str        # unique within a run, e.g. "P1#0"
    query_id: str          # P1, P2, ..., E1, ..., or stock rule id
    source: str            # "corpus" | "external" | "stock" | "semgrep"
    source_bucket: str | None  # e.g. "Framework / PackageManager"; None for non-corpus
    source_cves: list[str] = field(default_factory=list)
    file_path: str = ""
    line: int = 0
    end_line: int | None = None
    message: str = ""      # query message at finding site


@dataclass
class FilterVerdict:
    verdict: str            # "real" | "maybe" | "kill"
    reason: str
    confidence: float
    raw: str = ""           # raw model text for debug
    model: str = ""
    in_tokens: int = 0
    out_tokens: int = 0


@dataclass
class FilterResult:
    finding: Finding
    aware: FilterVerdict | None = None
    blind: FilterVerdict | None = None
    agree: bool | None = None
    disagreement_kind: str | None = None  # e.g. "aware-keep,blind-kill"
    context: str = ""        # the actual code shown to the LLM


SYSTEM_AWARE = (
    "You are auditing static-analysis findings in Android framework Java code (AOSP) "
    "for real security vulnerabilities. Each finding includes a 'pattern' that produced "
    "it; the pattern is informational only. You MUST evaluate the actual code, not "
    "whether it superficially resembles the pattern. Most findings are false positives — "
    "be skeptical. Possible verdicts: "
    "'real' (clearly looks like a real bug), "
    "'maybe' (suspicious, needs human review), "
    "'kill' (clearly a false positive: defensive code is in place, finding is in test/dead code, "
    "the pattern doesn't actually apply, or the operation is not security-sensitive in this context). "
    "Output strictly: {\"verdict\":\"real|maybe|kill\",\"reason\":\"<one sentence>\",\"confidence\":0.0-1.0}"
)

SYSTEM_BLIND = (
    "You are auditing Android framework Java code (AOSP) for real security vulnerabilities. "
    "You will be shown a code snippet with a flagged location. Judge whether THIS CODE "
    "(independent of any analyzer's reasoning) represents a real vulnerability. Most "
    "snippets are FALSE POSITIVES — be skeptical. Verdicts: "
    "'real' (clearly a real bug visible in this snippet), "
    "'maybe' (looks suspicious, would need more context), "
    "'kill' (no realistic vuln visible: defensive code present, test or build-time code, "
    "operation not security-sensitive, or simply not a bug). "
    "Output strictly: {\"verdict\":\"real|maybe|kill\",\"reason\":\"<one sentence>\",\"confidence\":0.0-1.0}"
)


# ---------- prompts ----------

def _build_aware_user(f: Finding, context: str, brief_text: str) -> str:
    cve_line = f", source CVEs: {', '.join(f.source_cves)}" if f.source_cves else ""
    parts = [
        f"Query: {f.query_id} ({f.source}{cve_line})",
        f"Bucket: {f.source_bucket}" if f.source_bucket else "",
        "",
        "Pattern (background; do NOT use as proof):",
        brief_text or "(no pattern brief available)",
        "",
        f"Finding location: {f.file_path}:{f.line}",
        f"Analyzer message: {f.message}" if f.message else "",
        "",
        "Code:",
        "```java",
        context,
        "```",
        "",
        "Verdict?",
    ]
    return "\n".join(p for p in parts if p != "")


def _build_blind_user(f: Finding, context: str) -> str:
    parts = [
        f"Code at {f.file_path}:{f.line}",
        "",
        "```java",
        context,
        "```",
        "",
        "Is there a real security vulnerability visible at the flagged location? Verdict?",
    ]
    return "\n".join(parts)


# ---------- parsing ----------

_VERDICT_RE = re.compile(r'\{[^{}]*"verdict"\s*:\s*"(real|maybe|kill)".*?\}', re.DOTALL)


def _parse_verdict(raw: str, model: str, in_t: int, out_t: int) -> FilterVerdict:
    """Parse the JSON object from a possibly-noisy response."""
    if not raw:
        return FilterVerdict(verdict="maybe", reason="empty response", confidence=0.0,
                             raw=raw, model=model, in_tokens=in_t, out_tokens=out_t)
    # Try JSON code-fence
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, re.DOTALL)
    if m:
        candidate = m.group(1)
    else:
        m2 = _VERDICT_RE.search(raw)
        candidate = m2.group(0) if m2 else raw
    try:
        d = json.loads(candidate)
        return FilterVerdict(
            verdict=str(d.get("verdict", "maybe")).lower(),
            reason=str(d.get("reason", ""))[:300],
            confidence=float(d.get("confidence", 0.5)),
            raw=raw, model=model, in_tokens=in_t, out_tokens=out_t,
        )
    except Exception:
        # Fallback: text scan
        verdict = "maybe"
        low = raw.lower()
        if '"verdict": "kill"' in low or '"verdict":"kill"' in low or " kill" in low[:200]:
            verdict = "kill"
        elif '"verdict": "real"' in low or '"verdict":"real"' in low or " real" in low[:200]:
            verdict = "real"
        return FilterVerdict(verdict=verdict, reason="unparsed",
                             confidence=0.3, raw=raw, model=model,
                             in_tokens=in_t, out_tokens=out_t)


# ---------- driver ----------

class FPFilter:
    def __init__(self, *, source_root: Path, brief_root: Path | None = None,
                 model_aware: str = MODEL_AWARE, model_blind: str = MODEL_BLIND,
                 concurrency: int = 4, dry_run: bool = False):
        self.source_root = source_root
        self.brief_root = brief_root  # e.g. reports/patterns/
        self.model_aware = model_aware
        self.model_blind = model_blind
        self.concurrency = concurrency
        self.dry_run = dry_run
        self.client = LLMClient(prefer="litellm")

    # --- context extraction ---
    def _extract_context(self, f: Finding) -> str:
        path = self.source_root / f.file_path
        if not path.exists():
            return f"<source not found at {path}>"
        try:
            lines = path.read_text(errors="replace").splitlines()
        except Exception as e:
            return f"<read error: {e}>"
        n = len(lines)
        line_idx = max(0, f.line - 1)
        start = max(0, line_idx - CONTEXT_BEFORE)
        end = min(n, line_idx + CONTEXT_AFTER + 1)

        # If the finding-line is inside a method, expand to the enclosing method
        # by walking backwards for `{` after method-signature-looking line, and
        # forwards for the matching `}`. Cheap heuristic; OK to be approximate.
        method_re = re.compile(
            r'^\s*(public|private|protected)\s+.*\([^)]*\)\s*(?:throws[^{]*)?\{?\s*$'
        )
        # walk back to find method header
        for i in range(line_idx, max(0, line_idx - ENCLOSING_METHOD_LINES), -1):
            if method_re.match(lines[i]):
                start = i
                break
        # walk forward to find balanced `}` (very approximate: brace count)
        depth = 0
        seen_open = False
        for i in range(start, min(n, start + ENCLOSING_METHOD_LINES + 100)):
            for ch in lines[i]:
                if ch == "{":
                    depth += 1
                    seen_open = True
                elif ch == "}":
                    depth -= 1
                    if seen_open and depth == 0 and i > line_idx:
                        end = i + 1
                        break
            if seen_open and depth == 0 and i > line_idx:
                end = min(n, i + 2)
                break

        # Build numbered slice
        out = []
        for i in range(start, end):
            marker = ">>" if i == line_idx else "  "
            out.append(f"{i+1:5d} {marker} {lines[i]}")
        return "\n".join(out)

    def _load_brief(self, bucket: str | None) -> str:
        if not bucket or not self.brief_root:
            return ""
        comp, _, sub = bucket.partition(" / ")
        comp_dir = self.brief_root / comp.replace(" ", "_")
        if not comp_dir.exists():
            return ""
        slug = (sub or "_unspecified").replace(" ", "_").replace("/", "_")
        # Match approximately
        for cand in comp_dir.glob("*.md"):
            stem = cand.stem.lower().replace("_", " ")
            if sub and sub.lower().replace(" ", "") in stem.replace(" ", ""):
                return cand.read_text()[:6000]  # cap at 6KB
        # Fallback to "_unspecified" if nothing matched
        for cand in comp_dir.glob("_unspecified.md"):
            return cand.read_text()[:6000]
        return ""

    # --- single-finding filtering ---
    def filter_one(self, f: Finding) -> FilterResult:
        ctx = self._extract_context(f)
        result = FilterResult(finding=f, context=ctx)

        if self.dry_run:
            return result

        # corpus-aware pass
        brief = self._load_brief(f.source_bucket) if f.source in {"corpus", "semgrep"} else ""
        try:
            r1 = self.client.call(
                system=SYSTEM_AWARE,
                user=_build_aware_user(f, ctx, brief),
                model=self.model_aware,
            )
            result.aware = _parse_verdict(r1.text, r1.model, r1.in_tokens, r1.out_tokens)
        except Exception as e:
            log.warning("aware pass failed for %s: %s", f.finding_id, e)
            result.aware = FilterVerdict(verdict="maybe", reason=f"error: {e}",
                                          confidence=0.0, model=self.model_aware)

        # corpus-blind pass
        try:
            r2 = self.client.call(
                system=SYSTEM_BLIND,
                user=_build_blind_user(f, ctx),
                model=self.model_blind,
            )
            result.blind = _parse_verdict(r2.text, r2.model, r2.in_tokens, r2.out_tokens)
        except Exception as e:
            log.warning("blind pass failed for %s: %s", f.finding_id, e)
            result.blind = FilterVerdict(verdict="maybe", reason=f"error: {e}",
                                          confidence=0.0, model=self.model_blind)

        # Agreement
        result.agree = (result.aware.verdict == result.blind.verdict)
        if not result.agree:
            result.disagreement_kind = f"aware-{result.aware.verdict},blind-{result.blind.verdict}"
        return result

    # --- batch ---
    def filter_batch(self, findings: Iterable[Finding], *,
                     progress_cb=None) -> list[FilterResult]:
        findings = list(findings)
        results: list[FilterResult | None] = [None] * len(findings)
        total = len(findings)

        def _go(i: int, f: Finding):
            return i, self.filter_one(f)

        with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            futs = [pool.submit(_go, i, f) for i, f in enumerate(findings)]
            done = 0
            for fut in as_completed(futs):
                try:
                    i, r = fut.result()
                    results[i] = r
                except Exception as e:
                    log.exception("filter task crashed: %s", e)
                done += 1
                if progress_cb:
                    progress_cb(done, total)
        return [r for r in results if r is not None]


def serialize(results: list[FilterResult]) -> list[dict]:
    out = []
    for r in results:
        d = {
            "finding": asdict(r.finding),
            "context": r.context,
            "aware": asdict(r.aware) if r.aware else None,
            "blind": asdict(r.blind) if r.blind else None,
            "agree": r.agree,
            "disagreement_kind": r.disagreement_kind,
        }
        out.append(d)
    return out
