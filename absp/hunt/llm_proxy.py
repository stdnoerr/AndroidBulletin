"""Single-call LLM client for FP filter; defaults to LiteLLM proxy.

Falls back to Anthropic direct if proxy fails. Honors rate-limit retries
via the existing ``_retry_with_backoff`` helper in fixfinder.llm.

Every successful call emits a `triage_event` row via
:func:`absp.db.store.record_triage_event` so `absp cost` can attribute
spend per model / action / candidate.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

# Reuse retry/backoff from fixfinder
from absp.fixfinder.llm import _retry_with_backoff, _is_rate_limited

log = logging.getLogger(__name__)


def _try_record_event(conn, *, action, model, in_tokens, out_tokens, candidate_id=None, extra=None):
    """Best-effort write to triage_event. Never raise to caller — billing
    bookkeeping must not break the hunt loop."""
    if conn is None:
        return
    try:
        from absp.db import store
        store.record_triage_event(
            conn,
            action=action,
            candidate_id=candidate_id,
            model=model,
            tokens_in=in_tokens,
            tokens_out=out_tokens,
            extra=extra,
        )
    except Exception as e:
        log.debug("triage_event write failed: %s", e)


def _load_env() -> None:
    """Walk up from cwd looking for .env; load it. Idempotent."""
    if os.environ.get("_ABSP_HUNT_ENV_LOADED"):
        return
    cur = Path.cwd().resolve()
    for _ in range(8):
        env = cur / ".env"
        if env.exists():
            for line in env.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                v = v.strip().strip("'\"")
                os.environ.setdefault(k.strip(), v)
            os.environ["_ABSP_HUNT_ENV_LOADED"] = "1"
            return
        if cur.parent == cur:
            return
        cur = cur.parent


@dataclass
class LLMResponse:
    text: str
    backend: str
    model: str
    in_tokens: int = 0
    out_tokens: int = 0


def _have_litellm() -> bool:
    return bool(os.environ.get("LITELLM_BASE_URL") and os.environ.get("LITELLM_API_KEY"))


def _have_anthropic() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))


class LLMClient:
    """OpenAI-compatible client for LiteLLM, with Anthropic fallback.

    Passes `conn` to enable triage_event accounting. If `conn` is None, every
    `call(..., conn=conn)` may also pass its own connection; otherwise the
    client opens one lazily on first call to the default DB.
    """

    def __init__(self, prefer: str = "litellm", *, conn: sqlite3.Connection | None = None):
        _load_env()
        self.prefer = prefer
        self._litellm = None
        self._anthropic = None
        self._conn = conn
        self._owns_conn = False
        self._setup()

    def _ensure_conn(self) -> sqlite3.Connection | None:
        """Return a DB conn for triage_event writes. Opens default on first need.
        Returns None if we can't open one (e.g. tests with no DB)."""
        if self._conn is not None:
            return self._conn
        try:
            from absp.db import store
            self._conn = store.connect()
            self._owns_conn = True
        except Exception as e:
            log.debug("triage_event conn open failed: %s", e)
            self._conn = None
        return self._conn

    def _setup(self):
        if self.prefer == "litellm" and _have_litellm():
            try:
                from openai import OpenAI
                self._litellm = OpenAI(
                    api_key=os.environ["LITELLM_API_KEY"],
                    base_url=os.environ["LITELLM_BASE_URL"].rstrip("/"),
                )
                log.info("LiteLLM proxy ready: %s", os.environ["LITELLM_BASE_URL"])
            except Exception as e:
                log.warning("LiteLLM init failed: %s; will try anthropic", e)
        if _have_anthropic():
            try:
                import anthropic
                self._anthropic = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
            except Exception as e:
                log.warning("Anthropic init failed: %s", e)

    def call(self, *, system: str, user: str, model: str,
             max_tokens: int = 4096, temperature: float = 0.0,
             action: str = "llm-call",
             candidate_id: int | None = None,
             extra: dict | None = None) -> LLMResponse:
        """Single-call dispatch. Returns LLMResponse.

        Tries LiteLLM first if configured, otherwise Anthropic. On 429/529 the
        rate-limit retry kicks in. On other errors, fall through to fallback.

        Every successful response writes a triage_event row tagged with
        `action` and optionally `candidate_id`.
        """
        # try LiteLLM
        if self._litellm is not None:
            def _go():
                resp = self._litellm.chat.completions.create(
                    model=model,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    messages=[
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                )
                text = resp.choices[0].message.content or ""
                usage = getattr(resp, "usage", None)
                in_t = getattr(usage, "prompt_tokens", 0) if usage else 0
                out_t = getattr(usage, "completion_tokens", 0) if usage else 0
                return LLMResponse(text=text, backend="litellm", model=model,
                                    in_tokens=in_t, out_tokens=out_t)
            try:
                resp = _retry_with_backoff(_go)
                _try_record_event(self._ensure_conn(),
                                  action=action, model=model,
                                  in_tokens=resp.in_tokens, out_tokens=resp.out_tokens,
                                  candidate_id=candidate_id,
                                  extra={"backend": "litellm", **(extra or {})})
                return resp
            except Exception as e:
                log.warning("LiteLLM call failed (%s); falling back to anthropic", e)

        # fallback: Anthropic SDK
        if self._anthropic is not None:
            def _go():
                msg = self._anthropic.messages.create(
                    model=model,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    system=system,
                    messages=[{"role": "user", "content": user}],
                )
                text = "".join(b.text for b in msg.content if hasattr(b, "text"))
                in_t = getattr(msg.usage, "input_tokens", 0)
                out_t = getattr(msg.usage, "output_tokens", 0)
                return LLMResponse(text=text, backend="anthropic", model=model,
                                    in_tokens=in_t, out_tokens=out_t)
            resp = _retry_with_backoff(_go)
            _try_record_event(self._ensure_conn(),
                              action=action, model=model,
                              in_tokens=resp.in_tokens, out_tokens=resp.out_tokens,
                              candidate_id=candidate_id,
                              extra={"backend": "anthropic", **(extra or {})})
            return resp

        raise RuntimeError("No LLM backend available (no LITELLM_*, no ANTHROPIC_API_KEY)")
