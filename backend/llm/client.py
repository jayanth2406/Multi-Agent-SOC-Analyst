"""System 2 LLM client: OpenAI-compatible chat completions with a bounded tool-calling loop.

Used by the Log-Correlation, Threat-Intel and Report agents. It records every tool call and
the token/latency cost so each investigation is auditable and its time can be measured.
The API key is read from settings (SecretStr) and is never logged or put in exceptions.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from backend.config import Settings, get_settings

log = logging.getLogger("soc.llm")
T = TypeVar("T", bound=BaseModel)


class _RateLimiter:
    """Sliding-window limiter shared by every LLMClient in the process (the provider limits per key, not per client)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.stamps: deque[float] = deque()
        self.waited_s = 0.0

    def acquire(self, rpm: int) -> float:
        waited = 0.0
        while True:
            with self.lock:
                now = time.monotonic()
                while self.stamps and now - self.stamps[0] >= 60.0:
                    self.stamps.popleft()
                if len(self.stamps) < max(rpm, 1):
                    self.stamps.append(now)
                    self.waited_s += waited
                    return waited
                sleep = 60.0 - (now - self.stamps[0]) + 0.05
            time.sleep(sleep)
            waited += sleep


_LIMITER = _RateLimiter()


class LLMUnavailable(RuntimeError):
    """The LLM is not configured or the call failed; callers must fall back deterministically."""


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]          # JSON schema
    fn: Callable[..., Any]

    def spec(self) -> dict[str, Any]:
        return {"type": "function", "function": {"name": self.name, "description": self.description,
                                                 "parameters": self.parameters}}


@dataclass
class ToolCallRecord:
    name: str
    arguments: dict[str, Any]
    result_preview: str
    error: str | None = None


@dataclass
class LLMRun:
    content: str
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_s: float = 0.0
    rounds: int = 0
    rate_wait_s: float = 0.0     # time spent waiting for the provider's rate limit (not model time)


class LLMClient:
    def __init__(self, settings: Settings | None = None, transport: httpx.BaseTransport | None = None):
        self.s = settings or get_settings()
        self._transport = transport
        self.last_wait_s = 0.0

    @property
    def available(self) -> bool:
        return self.s.llm_configured

    def _endpoint(self) -> str:
        url = (self.s.llm_api_url or "").rstrip("/")
        return url if url.endswith("/chat/completions") else url + "/chat/completions"

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        if not self.available:
            raise LLMUnavailable("LLM not configured (LLM_API_KEY / LLM_API_URL)")
        headers = {"Authorization": "Bearer " + self.s.llm_api_key.get_secret_value()}  # type: ignore[union-attr]
        last: Exception | None = None
        for attempt in range(5):
            self.last_wait_s += _LIMITER.acquire(self.s.llm_rpm)
            try:
                with httpx.Client(timeout=self.s.llm_timeout_s, transport=self._transport) as c:
                    r = c.post(self._endpoint(), json=body, headers=headers)
                if r.status_code in (429, 500, 502, 503, 504):
                    last = LLMUnavailable(f"HTTP {r.status_code}")
                    try:   # honour the provider's own back-off hint
                        wait = min(float(r.headers.get("retry-after", 2 * (attempt + 1))), 65.0)
                    except ValueError:
                        wait = 2.0 * (attempt + 1)
                    time.sleep(wait)
                    self.last_wait_s += wait
                    continue
                if r.status_code >= 400:
                    raise LLMUnavailable(f"HTTP {r.status_code}")
                return r.json()
            except (httpx.TimeoutException, httpx.TransportError) as e:
                last = LLMUnavailable(type(e).__name__)
                time.sleep(1.0 * (attempt + 1))
        raise last or LLMUnavailable("unknown error")

    # ------------------------------------------------------------------ tool loop

    def run_tools(self, system: str, user: str, tools: list[Tool], *, max_rounds: int | None = None,
                  temperature: float = 0.0) -> LLMRun:
        """Let the model call `tools` until it answers in text (or the round budget is spent)."""
        t0 = time.perf_counter()
        self.last_wait_s = 0.0
        by_name = {t.name: t for t in tools}
        messages: list[dict[str, Any]] = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        run = LLMRun(content="")
        rounds = max_rounds or self.s.llm_max_tool_rounds
        for r in range(rounds + 1):
            body: dict[str, Any] = {"model": self.s.llm_model, "messages": messages, "temperature": temperature,
                                    "max_tokens": 1500}
            if tools and r < rounds:           # last round: force a text answer
                body["tools"] = [t.spec() for t in tools]
            data = self._post(body)
            usage = data.get("usage") or {}
            run.prompt_tokens += int(usage.get("prompt_tokens", 0))
            run.completion_tokens += int(usage.get("completion_tokens", 0))
            run.rounds = r + 1
            msg = data["choices"][0]["message"]
            calls = msg.get("tool_calls") or []
            if not calls:
                run.content = msg.get("content") or ""
                break
            messages.append({"role": "assistant", "content": msg.get("content"), "tool_calls": calls})
            for call in calls:
                name = call["function"]["name"]
                try:
                    args = json.loads(call["function"].get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                rec = ToolCallRecord(name=name, arguments=args, result_preview="")
                tool = by_name.get(name)
                if tool is None:
                    out: Any = {"error": f"unknown tool {name}"}
                    rec.error = "unknown tool"
                else:
                    try:
                        out = tool.fn(**args)
                    except Exception as e:  # tool errors go back to the model, not up the stack
                        out = {"error": f"{type(e).__name__}: {e}"}
                        rec.error = str(e)[:200]
                text = json.dumps(out, default=str)
                rec.result_preview = text[:300]
                run.tool_calls.append(rec)
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": text[:6000]})
        run.latency_s = time.perf_counter() - t0
        run.rate_wait_s = self.last_wait_s
        return run

    # ------------------------------------------------------------------ structured output

    def structured(self, system: str, user: str, schema: type[T], *, retries: int = 1) -> tuple[T, LLMRun]:
        """Ask for JSON matching `schema`; validate with pydantic; retry once with the error."""
        t0 = time.perf_counter()
        self.last_wait_s = 0.0
        spec = json.dumps(schema.model_json_schema())
        sys_prompt = ("%s\n\nReply with ONE JSON object only (no prose, no code fences) matching this JSON Schema:\n%s"
                      % (system, spec))
        messages = [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user}]
        run = LLMRun(content="")
        err = ""
        for _ in range(retries + 1):
            data = self._post({"model": self.s.llm_model, "messages": messages, "temperature": 0.0,
                               "max_tokens": 2500, "response_format": {"type": "json_object"}})
            usage = data.get("usage") or {}
            run.prompt_tokens += int(usage.get("prompt_tokens", 0))
            run.completion_tokens += int(usage.get("completion_tokens", 0))
            run.rounds += 1
            text = (data["choices"][0]["message"].get("content") or "").strip()
            if text.startswith("```"):
                text = text.strip("`").removeprefix("json").strip()
            run.content = text
            try:
                obj = schema.model_validate_json(text)
                run.latency_s = time.perf_counter() - t0
                run.rate_wait_s = self.last_wait_s
                return obj, run
            except (ValidationError, ValueError) as e:
                err = str(e)[:400]
                messages += [{"role": "assistant", "content": text},
                             {"role": "user", "content": "That did not validate: %s\nReturn corrected JSON only." % err}]
        raise LLMUnavailable("structured output failed validation: " + err)
