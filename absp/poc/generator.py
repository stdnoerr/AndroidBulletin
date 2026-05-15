"""LLM-driven PoC spec generator.

Single Sonnet 4.6 call per candidate. The model is given the candidate's
file/function/source context plus a fixed instruction template; it must
emit a JSON object that round-trips through `absp.poc.schema.PoCSpec`.

Failure modes:
    - Pydantic validation failure → one retry with a corrective message.
    - Second failure → return (None, "poc_gen_failed: <reason>").
    - LLM transport failure → return (None, "poc_gen_failed: transport").

The caller (absp.poc.batch) writes the result onto the candidate row's
`evidence_json` regardless, so a triage record exists either way.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from absp.hunt.llm_proxy import LLMClient
from absp.poc.schema import PoCSpec, validate_spec

log = logging.getLogger(__name__)

_DEFAULT_MODEL = "claude-sonnet-4-6"


# Few-shot example for the prompt. F1 case (PackageInstallerSession.requestChecksums).
_EXAMPLE_F1 = {
    "sink": {
        "type": "SystemService",
        "service_class": "android.content.pm.PackageInstaller",
        "method": "requestChecksums",
    },
    "payload": {
        "param_name": "name",
        "value": "../../../../../../../../etc/hosts",
    },
    "evidence": {
        "type": "checksum_returned",
        "assertion": "outcome.returnedList != null && outcome.returnedList!!.isNotEmpty()",
    },
    "target_method": "PackageInstallerSession.requestChecksums",
    "rationale": "name flows to new File(stageDir, name); a non-empty checksum list proves the path escaped stageDir.",
}


_SYSTEM = """\
You translate Android static-analysis findings into runtime PoC specs.

The output MUST be a single JSON object matching this schema (no markdown,
no prose, no code fences):

{
  "sink": {
    "type": "ContentProvider" | "BinderStub" | "SystemService",
    "authority":      "...",   // ONLY when type == ContentProvider
    "binder_iface":   "...",   // ONLY when type == BinderStub
    "service_class":  "...",   // ONLY when type == SystemService
    "method": "<method to invoke on the sink>"
  },
  "payload": {
    "param_name": "<parameter name carrying the attack value>",
    "value": "<the attack string>"
  },
  "evidence": {
    "type": "file_read" | "file_write" | "checksum_returned" | "exception_class" | "return_value_check",
    "assertion": "<one-line Kotlin expression returning Boolean>"
  },
  "target_method": "<Class.method>",       // informational, can mirror the finding's enclosing method
  "rationale": "<one-line natural-language note>"
}

Rules:
- Pick the sink that best matches the finding. If the function is on a
  *Stub class (AIDL binder), use BinderStub. If it's a Settings/Provider
  query path with a `content://` URI, use ContentProvider. Otherwise prefer
  SystemService and name a public API class.
- For path-traversal findings (sink ends in new File / openFile / etc.),
  payload.value is a relative traversal like `../../../../etc/hosts`.
- For unbounded-collection findings, payload.value is a long string or
  a count-trigger; evidence.type is usually `exception_class` or
  `return_value_check`.
- For permission-bypass findings, payload.value can be any benign string; the
  evidence is usually `return_value_check` (the operation succeeded when it
  shouldn't have).
- `evidence.assertion` is a Kotlin one-liner bound to a variable named
  `outcome` of type `CallOutcome` with fields:
    outcome.returnValue: Any?,  outcome.returnedString: String?,
    outcome.returnedList: List<*>?,  outcome.throwable: Throwable?,
    outcome.threwClass: String?,  outcome.details: Map<String, Any?>
  Hard limits — the schema rejects anything that violates these:
    * single line, no \n, max 300 chars
    * NO `;` (no statement terminators)
    * NO `{` or `}` (no lambdas / block bodies / template expansions)
    * NO backticks (no raw identifiers)
  Must return Boolean.
- If the finding doesn't map cleanly to any sink/evidence combo, still emit
  a best-effort spec — the batch runner will compile and record results.

Output: JSON only.
"""


@dataclass
class GenerationResult:
    spec: PoCSpec | None
    raw_text: str
    tokens_in: int
    tokens_out: int
    failure_reason: str | None  # None on success


def _build_user_prompt(candidate: dict, example: dict = _EXAMPLE_F1) -> str:
    """Build the per-candidate user message."""
    parts: list[str] = []
    parts.append("Static-analysis finding:")
    parts.append(f"  query_id:     {candidate.get('query_id') or '?'}")
    parts.append(f"  source:       {candidate.get('source') or '?'}")
    if candidate.get("source_bucket"):
        parts.append(f"  bucket:       {candidate['source_bucket']}")
    parts.append(f"  file:         {candidate.get('file_path') or '?'}")
    parts.append(f"  line:         {candidate.get('line') or '?'}")
    if candidate.get("message"):
        parts.append(f"  message:      {candidate['message']}")
    if candidate.get("aware_reason"):
        parts.append(f"  aware_reason: {candidate['aware_reason']}")
    if candidate.get("blind_reason"):
        parts.append(f"  blind_reason: {candidate['blind_reason']}")
    src = candidate.get("source_context")
    if src:
        parts.append("\nCode at the finding (±25 lines):\n```java")
        parts.append(src)
        parts.append("```")
    parts.append("\nExample for a similar finding (PackageInstallerSession.requestChecksums path traversal):")
    parts.append("```json")
    parts.append(json.dumps(example, indent=2))
    parts.append("```")
    parts.append("\nNow emit the JSON for THIS finding.")
    return "\n".join(parts)


def _strip_code_fence(s: str) -> str:
    """LLMs sometimes wrap JSON in ``` despite instructions. Strip defensively."""
    s = s.strip()
    if s.startswith("```"):
        # Drop the leading ``` (and optional `json`)
        first_nl = s.find("\n")
        s = s[first_nl + 1:] if first_nl != -1 else s[3:]
        if s.endswith("```"):
            s = s[: -3]
    return s.strip()


def _attempt(client: LLMClient, model: str, system: str, user: str,
             candidate_id: int | None) -> tuple[PoCSpec | None, str, int, int, str | None]:
    """One LLM call + validate. Returns (spec, raw, in, out, failure)."""
    try:
        resp = client.call(
            system=system, user=user, model=model,
            max_tokens=2048, temperature=0.0,
            action="llm-poc-gen",
            candidate_id=candidate_id,
        )
    except Exception as e:
        return None, "", 0, 0, f"transport: {type(e).__name__}: {str(e)[:200]}"

    raw = resp.text
    try:
        parsed = json.loads(_strip_code_fence(raw))
    except Exception as e:
        return None, raw, resp.in_tokens, resp.out_tokens, f"json_decode: {e}"

    try:
        spec = validate_spec(parsed)
    except Exception as e:
        return None, raw, resp.in_tokens, resp.out_tokens, f"validation: {str(e)[:300]}"

    return spec, raw, resp.in_tokens, resp.out_tokens, None


def generate(candidate: dict, *,
             client: LLMClient | None = None,
             model: str = _DEFAULT_MODEL) -> GenerationResult:
    """Produce a PoCSpec for a candidate row (as dict from sqlite Row).

    Single Sonnet call. On schema validation failure we retry once with a
    corrective system message that includes the first failure's reason.
    """
    if client is None:
        client = LLMClient(prefer="litellm")
    user = _build_user_prompt(candidate)

    spec, raw, in_t, out_t, failure = _attempt(
        client, model, _SYSTEM, user,
        candidate.get("id"),
    )
    if spec is not None:
        return GenerationResult(spec=spec, raw_text=raw,
                                tokens_in=in_t, tokens_out=out_t,
                                failure_reason=None)

    # Retry once with a corrective hint.
    corrective_system = _SYSTEM + (
        f"\n\nIMPORTANT — the previous attempt failed validation. "
        f"Reason: {failure}\nFix the JSON and emit it again, JSON only."
    )
    spec2, raw2, in2, out2, failure2 = _attempt(
        client, model, corrective_system, user + "\n\n(retry)",
        candidate.get("id"),
    )
    if spec2 is not None:
        return GenerationResult(spec=spec2, raw_text=raw2,
                                tokens_in=in_t + in2, tokens_out=out_t + out2,
                                failure_reason=None)

    return GenerationResult(
        spec=None,
        raw_text=raw2 or raw,
        tokens_in=in_t + in2,
        tokens_out=out_t + out2,
        failure_reason=f"poc_gen_failed: first={failure}; retry={failure2}",
    )
