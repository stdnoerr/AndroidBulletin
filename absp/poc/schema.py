"""PoC specification schema.

This is the contract between the spec generator (LLM-driven) and the Kotlin
runtime in the template. A spec must validate against this schema before any
template is instantiated; failures are recorded back onto the candidate row
via `candidate.evidence_json` so the batch runner can short-circuit dead
specs without trying to compile them.

JSON shape:

    {
      "sink": {
        "type": "ContentProvider" | "BinderStub" | "SystemService",
        "authority":      "content://...",    // ContentProvider only
        "binder_iface":   "android.os.IFoo",  // BinderStub only
        "service_class":  "package.service",  // SystemService only
        "method": "requestChecksums"
      },
      "payload": {
        "param_name": "name",
        "value": "../../../etc/hosts"
      },
      "evidence": {
        "type": "file_read" | "file_write" | "checksum_returned"
              | "exception_class" | "return_value_check",
        "assertion": "result is List<*> && (result as List<*>).isNotEmpty()"
      },
      "target_method": "PackageInstallerSession.requestChecksums",  // informational
      "rationale": "free-form one-liner from the generator"
    }
"""
from __future__ import annotations

from enum import Enum
from typing import Any

try:
    from pydantic import BaseModel, Field, model_validator
except ImportError as e:
    raise ImportError(
        "absp.poc requires pydantic >= 2.0. Install with `pip install pydantic`."
    ) from e


class SinkType(str, Enum):
    CONTENT_PROVIDER = "ContentProvider"
    BINDER_STUB = "BinderStub"
    SYSTEM_SERVICE = "SystemService"


class EvidenceType(str, Enum):
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    CHECKSUM_RETURNED = "checksum_returned"
    EXCEPTION_CLASS = "exception_class"
    RETURN_VALUE_CHECK = "return_value_check"


class Sink(BaseModel):
    type: SinkType
    # Exactly one of these three must be populated, matching `type`.
    authority: str | None = None       # ContentProvider only — e.g. "content://media/external"
    binder_iface: str | None = None    # BinderStub only       — e.g. "android.content.pm.IPackageInstaller"
    service_class: str | None = None   # SystemService only    — e.g. "android.content.pm.PackageInstaller"
    method: str

    @model_validator(mode="after")
    def _enforce_one_of(self) -> "Sink":
        """One and only one of authority/binder_iface/service_class is set,
        matching `type`."""
        mapping = {
            SinkType.CONTENT_PROVIDER: "authority",
            SinkType.BINDER_STUB:      "binder_iface",
            SinkType.SYSTEM_SERVICE:   "service_class",
        }
        required = mapping[self.type]
        for k, v in mapping.items():
            value = getattr(self, v)
            if k == self.type:
                if not value:
                    raise ValueError(f"sink.{required} is required when sink.type={self.type.value!r}")
            else:
                if value:
                    raise ValueError(
                        f"sink.{v} must not be set when sink.type={self.type.value!r}"
                    )
        if not self.method:
            raise ValueError("sink.method is required")
        return self


class Payload(BaseModel):
    param_name: str
    value: str  # attack string sent to the sink

    @model_validator(mode="after")
    def _nonempty(self) -> "Payload":
        if not self.param_name:
            raise ValueError("payload.param_name is required")
        # `value` may legitimately be empty (e.g. tests for null/empty input handling),
        # but it must be a string.
        if not isinstance(self.value, str):
            raise ValueError("payload.value must be a string")
        return self


class Evidence(BaseModel):
    type: EvidenceType
    assertion: str  # Kotlin one-liner returning Boolean; eval'd in template's GeneratedAssertion.kt

    # Hardening: the generator output is injected verbatim into
    # `return <assertion>` inside a Kotlin source file. We MUST reject
    # anything that could expand the injection beyond a single expression:
    # statement terminators, block bodies, string-template escapes, or
    # multi-line content.
    _MAX_ASSERTION_CHARS = 300

    @model_validator(mode="after")
    def _assertion_well_formed(self) -> "Evidence":
        a = self.assertion
        if a is None or not a.strip():
            raise ValueError("evidence.assertion is required (Kotlin one-liner)")
        if len(a) > self._MAX_ASSERTION_CHARS:
            raise ValueError(
                f"evidence.assertion exceeds {self._MAX_ASSERTION_CHARS} chars "
                f"(got {len(a)})"
            )
        # Statement-terminator → would let the LLM inject extra statements.
        if ";" in a:
            raise ValueError("evidence.assertion must be a single Kotlin expression, no `;`")
        # Newlines → break codegen and let the LLM inject extra lines.
        if "\n" in a or "\r" in a:
            raise ValueError("evidence.assertion must be a single line, no newlines")
        # Braces → would let the LLM open a block/lambda/closure.
        if "{" in a or "}" in a:
            raise ValueError("evidence.assertion must not contain `{` or `}`")
        # Backticks → Kotlin uses them for raw identifiers; allowing them
        # creates a vector for arbitrary symbol injection. Reject.
        if "`" in a:
            raise ValueError("evidence.assertion must not contain backticks")
        return self


class PoCSpec(BaseModel):
    sink: Sink
    payload: Payload
    evidence: Evidence
    target_method: str | None = None
    rationale: str | None = None
    # Filled in by the batch runner, not by the LLM
    candidate_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True)


def validate_spec(raw: dict[str, Any] | str) -> PoCSpec:
    """Parse + validate a raw dict (or JSON string). Raises pydantic.ValidationError."""
    if isinstance(raw, str):
        import json
        raw = json.loads(raw)
    return PoCSpec.model_validate(raw)
