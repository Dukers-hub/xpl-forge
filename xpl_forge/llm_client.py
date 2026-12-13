"""Minimal LLM client for OpenAI, Anthropic and local Ollama.

Only the Python standard library is used, so xpl-forge keeps a small dependency
set. Configuration comes from environment variables:

======================================  =====================================
Variable                                Meaning
======================================  =====================================
``XPL_FORGE_LLM_PROVIDER``              ``openai``, ``anthropic``, ``ollama``
                                        or ``none`` (offline heuristics)
``XPL_FORGE_MODEL``                     Model name for the selected provider
``OPENAI_API_KEY``                      OpenAI API key
``OPENAI_BASE_URL``                     Override OpenAI base URL
``ANTHROPIC_API_KEY``                   Anthropic API key
``ANTHROPIC_BASE_URL``                  Override Anthropic base URL
``XPL_FORGE_OLLAMA_URL``                Ollama URL, default
                                        ``http://127.0.0.1:11434``
``OLLAMA_HOST``                         Standard Ollama host, used when
                                        ``XPL_FORGE_OLLAMA_URL`` is not set
``XPL_FORGE_LLM_TIMEOUT``               Request timeout in seconds
``XPL_FORGE_OLLAMA_TIMEOUT``            Ollama-only timeout override
======================================  =====================================
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .errors import LLMError

PROVIDERS = ("openai", "anthropic", "ollama", "none")

DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-sonnet-latest",
    "ollama": "qwen2.5-coder:7b",
}

DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "ollama": "http://127.0.0.1:11434",
}

# Local models can take a long time on CPU, so Ollama gets a longer default.
DEFAULT_TIMEOUTS = {"openai": 180.0, "anthropic": 180.0, "ollama": 600.0}

#: USD per one million tokens, ``(input, output)``. Local models are free.
MODEL_PRICING: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1": (2.00, 8.00),
    "o4-mini": (1.10, 4.40),
    "claude-3-5-haiku-latest": (0.80, 4.00),
    "claude-3-5-sonnet-latest": (3.00, 15.00),
    "claude-sonnet-4-5": (3.00, 15.00),
    "claude-opus-4-1": (15.00, 75.00),
}


def pricing_for(provider: str, model: str) -> tuple[float, float] | None:
    """Return ``(input, output)`` USD per million tokens, or ``None``."""

    if provider not in {"openai", "anthropic"}:
        return (0.0, 0.0)
    name = (model or "").strip()
    if name in MODEL_PRICING:
        return MODEL_PRICING[name]
    for key, price in MODEL_PRICING.items():
        if name.startswith(key):
            return price
    return None


def estimate_cost(provider: str, model: str, input_tokens: int, output_tokens: int) -> float:
    """Estimate the USD cost of one reconstruction run."""

    price = pricing_for(provider, model)
    if not price:
        return 0.0
    dollars = (input_tokens * price[0] + output_tokens * price[1]) / 1_000_000
    return round(dollars, 4)

_FENCED_BLOCK_RE = re.compile(
    r"```[ \t]*(?P<language>[A-Za-z0-9_+.#-]*)[ \t]*\r?\n(?P<code>.*?)\r?\n[ \t]*```",
    re.DOTALL,
)


def strip_code_fences(text: str) -> str:
    """Remove Markdown code fences from an LLM response.

    Returns only the fenced code when fences are present. A response without
    fences is returned unchanged (apart from surrounding whitespace). This runs
    before the reconstructor's C++ validation.
    """

    if not text:
        return ""
    cleaned = text.strip()
    if "```" not in cleaned:
        return cleaned

    blocks = [match.group("code").strip() for match in _FENCED_BLOCK_RE.finditer(cleaned)]
    blocks = [block for block in blocks if block]
    if blocks:
        return "\n\n".join(blocks)

    # Fallback for single-line fences or an unterminated fence. Remove the
    # opening fence and its optional language line, then any closing fence.
    without_openers = re.sub(r"```[A-Za-z0-9_+.#-]*[ \t]*\r?\n", "", cleaned)
    return without_openers.replace("```", "").strip()


@dataclass
class LLMConfig:
    """Resolved provider configuration."""

    provider: str = "none"
    model: str = ""
    api_key: str = ""
    base_url: str = ""
    timeout: float = 180.0
    temperature: float = 0.1
    max_tokens: int = 4096
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def enabled(self) -> bool:
        return self.provider in {"openai", "anthropic", "ollama"}


def load_config() -> LLMConfig:
    """Read the provider configuration from the environment."""

    provider = os.environ.get("XPL_FORGE_LLM_PROVIDER", "").strip().lower()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()

    if not provider:
        if anthropic_key:
            provider = "anthropic"
        elif openai_key:
            provider = "openai"
        else:
            provider = "none"
    if provider not in PROVIDERS:
        raise LLMError(
            f"Unknown XPL_FORGE_LLM_PROVIDER={provider!r}. Use one of: {', '.join(PROVIDERS)}."
        )

    model = os.environ.get("XPL_FORGE_MODEL", "").strip() or DEFAULT_MODELS.get(provider, "")
    base_url = os.environ.get("XPL_FORGE_BASE_URL", "").strip()
    if not base_url and provider == "openai":
        base_url = os.environ.get("OPENAI_BASE_URL", "").strip()
    if not base_url and provider == "anthropic":
        base_url = os.environ.get("ANTHROPIC_BASE_URL", "").strip()
    if not base_url and provider == "ollama":
        base_url = os.environ.get("XPL_FORGE_OLLAMA_URL", "").strip()
        if not base_url:
            host = os.environ.get("OLLAMA_HOST", "").strip()
            if host:
                base_url = host if "://" in host else "http://" + host
    if not base_url:
        base_url = DEFAULT_BASE_URLS.get(provider, "")

    timeout_text = os.environ.get("XPL_FORGE_LLM_TIMEOUT", "").strip()
    if provider == "ollama":
        # A local CPU-only model can be slower than a cloud call.
        timeout_text = os.environ.get("XPL_FORGE_OLLAMA_TIMEOUT", "").strip() or timeout_text
    default_timeout = DEFAULT_TIMEOUTS.get(provider, 180.0)
    try:
        timeout = float(timeout_text) if timeout_text else default_timeout
    except ValueError:
        timeout = default_timeout
    if timeout <= 0:
        timeout = default_timeout

    return LLMConfig(
        provider=provider,
        model=model,
        api_key=anthropic_key if provider == "anthropic" else openai_key,
        base_url=base_url.rstrip("/"),
        timeout=timeout,
    )


class LLMClient:
    """Small chat-completion client with retries and clear errors."""

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or load_config()
        if self.config.provider in {"openai", "anthropic"} and not self.config.api_key:
            raise LLMError(
                f"Provider {self.config.provider!r} needs an API key. Set "
                f"{'ANTHROPIC_API_KEY' if self.config.provider == 'anthropic' else 'OPENAI_API_KEY'}, "
                "or set XPL_FORGE_LLM_PROVIDER=none for offline heuristic translation."
            )

    @property
    def available(self) -> bool:
        """True when a provider is configured."""

        return self.config.enabled

    @property
    def label(self) -> str:
        if not self.config.enabled:
            return "offline heuristics"
        return f"{self.config.provider}:{self.config.model}"

    def complete(self, system: str, user: str, max_tokens: int | None = None) -> str:
        """Send one chat request and return the assistant text."""

        if not self.config.enabled:
            raise LLMError(
                "No LLM provider is configured. Set XPL_FORGE_LLM_PROVIDER to openai, "
                "anthropic or ollama, or use offline heuristics."
            )
        if self.config.provider == "openai":
            text = self._openai(system, user, max_tokens)
        elif self.config.provider == "anthropic":
            text = self._anthropic(system, user, max_tokens)
        else:
            text = self._ollama(system, user, max_tokens)
        return strip_code_fences(text)

    def complete_json(self, system: str, user: str) -> dict[str, Any]:
        """Read one JSON object, and surface incomplete responses as failures."""
        response = self.complete(system, user)
        try:
            value = json.loads(response)
        except json.JSONDecodeError as exc:
            raise LLMError(f"The provider did not return a complete JSON object: {exc.msg}") from exc
        if not isinstance(value, dict):
            raise LLMError("The provider response must be a JSON object.")
        return value

    # -- providers -----------------------------------------------------

    def _openai(self, system: str, user: str, max_tokens: int | None) -> str:
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": self.config.temperature,
            "max_tokens": max_tokens or self.config.max_tokens,
        }
        data = self._post_json(
            f"{self.config.base_url}/chat/completions",
            payload,
            headers={"Authorization": f"Bearer {self.config.api_key}"},
        )
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"Unexpected OpenAI response: {_short(data)}") from exc
        if not isinstance(content, str) or not content.strip():
            raise LLMError(f"OpenAI returned an empty message: {_short(data)}")
        return content

    def _anthropic(self, system: str, user: str, max_tokens: int | None) -> str:
        payload = {
            "model": self.config.model,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "temperature": self.config.temperature,
            "max_tokens": max_tokens or self.config.max_tokens,
        }
        data = self._post_json(
            f"{self.config.base_url}/v1/messages",
            payload,
            headers={
                "x-api-key": self.config.api_key,
                "anthropic-version": "2023-06-01",
            },
        )
        blocks = data.get("content") if isinstance(data, dict) else None
        if not isinstance(blocks, list):
            raise LLMError(f"Unexpected Anthropic response: {_short(data)}")
        text = "".join(
            block.get("text", "")
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        )
        if not text.strip():
            raise LLMError(f"Anthropic returned an empty message: {_short(data)}")
        return text

    def _ollama(self, system: str, user: str, max_tokens: int | None) -> str:
        payload = {
            "model": self.config.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "options": {
                "temperature": self.config.temperature,
                "num_predict": max_tokens or self.config.max_tokens,
            },
        }
        data = self._post_json(f"{self.config.base_url}/api/chat", payload, headers={})
        message = data.get("message") if isinstance(data, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise LLMError(
                f"Ollama returned an empty message. Is model {self.config.model!r} pulled? "
                f"Try: ollama pull {self.config.model}. Response: {_short(data)}"
            )
        return content

    # -- transport -----------------------------------------------------

    def _post_json(self, url: str, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"xpl-forge/{__version__}",
        }
        request_headers.update(headers)

        last_error: Exception | None = None
        for attempt in range(3):
            request = urllib.request.Request(url, data=body, headers=request_headers, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=self.config.timeout) as response:
                    raw = response.read().decode("utf-8", errors="replace")
                if not raw.strip():
                    raise LLMError(f"{url} returned an empty response body.")
                try:
                    data = json.loads(raw)
                except ValueError as exc:
                    content_type = "unknown"
                    if getattr(response, "headers", None) is not None:
                        content_type = response.headers.get("Content-Type", "unknown")
                    raise LLMError(
                        f"{url} returned malformed JSON (Content-Type: {content_type}): {raw[:300]}"
                    ) from exc
                if not isinstance(data, dict):
                    raise LLMError(f"{url} returned unexpected JSON: {raw[:300]}")
                return data
            except urllib.error.HTTPError as exc:
                detail = _read_http_error(exc)
                if exc.code in {408, 425, 429, 500, 502, 503, 504} and attempt < 2:
                    last_error = exc
                    time.sleep(_retry_delay(exc, attempt))
                    continue
                if exc.code == 429:
                    raise LLMError(
                        f"{self.config.provider} rate limit (HTTP 429) at {url}. "
                        f"Retry after about {_retry_delay(exc, 0):g}s or set "
                        "XPL_FORGE_LLM_PROVIDER=none. Response: " + detail
                    ) from exc
                raise LLMError(
                    f"{self.config.provider} request failed with HTTP {exc.code}: {detail}"
                ) from exc
            except urllib.error.URLError as exc:
                last_error = exc
                if attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                reason = str(exc.reason)
                if "timed out" in reason.lower() or "timeout" in reason.lower():
                    raise LLMError(
                        f"{self.config.provider} request timed out after {self.config.timeout:g}s. "
                        "Increase XPL_FORGE_LLM_TIMEOUT or XPL_FORGE_OLLAMA_TIMEOUT."
                    ) from exc
                raise LLMError(
                    f"Could not reach {self.config.provider} at {url}: {exc.reason}. "
                    "Check the URL, network and provider status."
                ) from exc
            except TimeoutError as exc:
                last_error = exc
                if attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                raise LLMError(
                    f"{self.config.provider} request timed out after {self.config.timeout:g}s. "
                    "Increase XPL_FORGE_LLM_TIMEOUT or XPL_FORGE_OLLAMA_TIMEOUT."
                ) from exc

        raise LLMError(f"{self.config.provider} request failed: {last_error}")


def _retry_delay(error: urllib.error.HTTPError, attempt: int, cap: float = 60.0) -> float:
    """Return the delay before a retry, honoring a Retry-After header."""

    headers = getattr(error, "headers", None)
    if headers is not None:
        value = headers.get("Retry-After")
        if value:
            try:
                return max(0.0, min(float(value), cap))
            except (TypeError, ValueError):
                pass
    return min(2.0 * (attempt + 1), cap)


def _read_http_error(exc: urllib.error.HTTPError) -> str:
    try:
        body = exc.read().decode("utf-8", errors="replace")
    except Exception:
        body = ""
    return body[:500] or str(exc.reason)


def _short(data: Any, limit: int = 500) -> str:
    text = json.dumps(data)[:limit] if not isinstance(data, str) else data[:limit]
    return text
