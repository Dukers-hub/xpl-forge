"""FastAPI backend for the xpl-forge desktop app.

The server is a thin adapter over the existing modules. It does not duplicate
inspection, decoding, reconstruction, build or patch logic. The CLI remains the
primary interface and does not import this module unless ``xpl-forge gui`` runs.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import io
import json
import os
import threading
import time
import uuid
from collections import deque
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, SecretStr

from . import TOOL_NAME, __version__
from .compiler import build_project
from .config import config_path, read_config, update_config
from .decoder import decode_plugin
from .errors import LLMError, PipelineCancelledError, XplForgeError
from .ghidra_setup import detect_java, find_ghidra, install_ghidra_from_url
from .inspector import inspect_plugin, parse_binary, quick_export_check
from .llm_client import (
    DEFAULT_BASE_URLS,
    DEFAULT_MODELS,
    DEFAULT_TIMEOUTS,
    PROVIDERS,
    LLMClient,
    LLMConfig,
    estimate_cost,
    pricing_for,
)
from .patcher import list_strings, replace_string
from .reconstructor import Reconstructor, explain_function
from .sdk_reference import find_sdk
from .sdk_setup import install_sdk_from_url
from .tester import smoke_test_plugin
from .util import CANCEL_MESSAGE, ProcessRegistry, ensure_dir, package_resource, read_json, read_text

STATIC_DIR = package_resource("static")
STAGES = ("decode", "reconstruct", "build", "run-all")
GHIDRA_INSTALL_STAGE = "ghidra-install"
SDK_INSTALL_STAGE = "sdk-install"
INSTALL_STAGES = (GHIDRA_INSTALL_STAGE, SDK_INSTALL_STAGE)
MAX_UPLOAD_BYTES = 200 * 1024 * 1024
_API_KEY_ENV = {
    "openai_api_key": "OPENAI_API_KEY",
    "anthropic_api_key": "ANTHROPIC_API_KEY",
}
_BASE_URL_LABELS = {
    "openai_base_url": "OpenAI base URL",
    "anthropic_base_url": "Anthropic base URL",
}
_KEY_MASK = "sk-..."
_settings_lock = threading.Lock()

# Rough per-function prompt budget: shared context, SDK prototypes and rules.
PROMPT_TOKENS_PER_FUNCTION = 1400
OUTPUT_TOKENS_PER_FUNCTION = 900
CHARS_PER_TOKEN = 4
_CACHED_STATUSES = {"translated", "repaired", "heuristic"}


# ---------------------------------------------------------------------------
# Persistent settings
# ---------------------------------------------------------------------------

def _default_settings() -> dict[str, Any]:
    provider = os.environ.get("XPL_FORGE_LLM_PROVIDER", "").strip().lower()
    if provider not in PROVIDERS:
        provider = "none"
    try:
        llm_timeout = float(os.environ.get("XPL_FORGE_LLM_TIMEOUT", "180") or 180)
    except ValueError:
        llm_timeout = 180.0
    try:
        ollama_timeout = float(os.environ.get("XPL_FORGE_OLLAMA_TIMEOUT", "600") or 600)
    except ValueError:
        ollama_timeout = 600.0
    return {
        "ghidra_dir": "",
        "sdk_dir": "",
        "llm_provider": provider,
        "llm_model": os.environ.get("XPL_FORGE_MODEL", "").strip(),
        "openai_base_url": os.environ.get("OPENAI_BASE_URL", "").strip(),
        "anthropic_base_url": os.environ.get("ANTHROPIC_BASE_URL", "").strip(),
        "ollama_url": (
            os.environ.get("XPL_FORGE_OLLAMA_URL", "").strip()
            or os.environ.get("OLLAMA_HOST", "").strip()
        ),
        "llm_timeout": llm_timeout,
        "ollama_timeout": ollama_timeout,
    }


def _coerce_timeout(value: Any, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def _valid_base_url(value: str) -> bool:
    if not value:
        return True
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and parsed.username is None
            and not any(character.isspace() or ord(character) < 32 for character in value)
        )
    except ValueError:
        return False


def _valid_api_key(value: str) -> bool:
    return not any(character.isspace() or ord(character) < 32 for character in value)


def _inject_api_keys(settings: dict[str, Any]) -> None:
    for name, variable in _API_KEY_ENV.items():
        key = settings[name]
        if key:
            os.environ[variable] = key


def load_settings() -> dict[str, Any]:
    """Load settings, merging the config file over environment defaults."""

    settings = _default_settings()
    data = read_config()
    for key in settings:
        if key in data and data[key] is not None:
            settings[key] = data[key]

    provider = str(settings.get("llm_provider") or "none").lower()
    settings["llm_provider"] = provider if provider in PROVIDERS else "none"
    settings["llm_timeout"] = _coerce_timeout(settings.get("llm_timeout"), 180.0)
    settings["ollama_timeout"] = _coerce_timeout(settings.get("ollama_timeout"), 600.0)
    for key in (
        "ghidra_dir",
        "sdk_dir",
        "llm_model",
        "openai_base_url",
        "anthropic_base_url",
        "ollama_url",
    ):
        settings[key] = str(settings.get(key) or "")
    for key in _BASE_URL_LABELS:
        url = settings[key].strip()
        settings[key] = url if _valid_base_url(url) else ""
    for name, variable in _API_KEY_ENV.items():
        stored = data.get(name)
        key = stored.strip() if isinstance(stored, str) else ""
        environment = os.environ.get(variable, "").strip()
        if not key or key == _KEY_MASK or not _valid_api_key(key):
            key = environment
        settings[name] = key if key != _KEY_MASK and _valid_api_key(key) else ""
    return settings


def save_settings(patch: dict[str, Any]) -> dict[str, Any]:
    """Validate and persist settings before making saved credentials active."""

    values: dict[str, Any] = {}
    allowed = _default_settings()
    for key, value in patch.items():
        if key in _API_KEY_ENV:
            secret = value.get_secret_value() if isinstance(value, SecretStr) else str(value or "")
            secret = secret.strip()
            if secret and secret != _KEY_MASK:
                if not _valid_api_key(secret):
                    raise HTTPException(400, "API keys must be a single token.")
                values[key] = secret
            continue
        if key not in allowed:
            continue
        if key == "llm_provider":
            provider = str(value or "none").lower()
            if provider not in PROVIDERS:
                raise HTTPException(400, f"Unknown LLM provider: {provider}")
            values[key] = provider
        elif key in {"llm_timeout", "ollama_timeout"}:
            try:
                number = float(value)
            except (TypeError, ValueError) as exc:
                raise HTTPException(400, f"{key} must be a number.") from exc
            if number <= 0:
                raise HTTPException(400, f"{key} must be greater than zero.")
            values[key] = number
        elif key in _BASE_URL_LABELS:
            url = str(value or "").strip()
            if not _valid_base_url(url):
                raise HTTPException(400, f"{_BASE_URL_LABELS[key]} must start with http:// or https:// and include a host.")
            values[key] = url
        else:
            values[key] = str(value or "")

    with _settings_lock:
        update_config(values)
        settings = load_settings()
        _inject_api_keys(settings)
    return settings


def _selected_model(settings: dict[str, Any]) -> tuple[str, str]:
    provider = str(settings.get("llm_provider") or "none")
    model = str(settings.get("llm_model") or DEFAULT_MODELS.get(provider, ""))
    return provider, model


def estimate_reconstruction(
    project_dir: str | Path,
    *,
    full_translate: bool = True,
    filter_libraries: bool = True,
    max_functions: int | None = None,
    provider: str = "none",
    model: str = "",
) -> dict[str, Any]:
    """Count functions and estimate tokens and cost before a reconstruction run."""

    project = Path(project_dir)
    reconstructor = Reconstructor(
        project,
        llm=LLMClient(LLMConfig(provider="none")),
        full_translate=full_translate,
        filter_libraries=filter_libraries,
        max_functions=max_functions,
    )
    units = reconstructor.units
    cached = [unit for unit in units if unit.status in _CACHED_STATUSES]
    pending = [unit for unit in units if unit.status == "pending"]
    input_tokens = sum(
        len(unit.pseudocode) // CHARS_PER_TOKEN + PROMPT_TOKENS_PER_FUNCTION
        for unit in pending
    )
    output_tokens = len(pending) * OUTPUT_TOKENS_PER_FUNCTION
    total = len(reconstructor.callgraph.get("functions", []))
    return {
        "ready": True,
        "project_dir": str(project),
        "provider": provider,
        "model": model,
        "pricing_known": pricing_for(provider, model) is not None,
        "full_translate": full_translate,
        "filter_libraries": filter_libraries,
        "total_functions": total,
        "core_functions": len(units),
        "pruned_functions": reconstructor.pruned_count,
        "cached_functions": len(cached),
        "pending_functions": len(pending),
        "estimated_input_tokens": input_tokens,
        "estimated_output_tokens": output_tokens,
        "estimated_cost_usd": estimate_cost(provider, model, input_tokens, output_tokens),
        "warnings": reconstructor.warnings,
    }


def _code_section_bytes(plugin: Path) -> int:
    """Return the byte size of the ``.text`` code section, or 0."""

    try:
        binary = parse_binary(plugin)
    except XplForgeError:
        return 0
    total = 0
    for section in getattr(binary, "sections", []) or []:
        name = str(getattr(section, "name", "") or "")
        if name in {".text", "__text"} or name.startswith((".text", "__text")):
            total += int(getattr(section, "size", 0) or 0)
    return total


def _pre_decode_estimate(
    project: Path, plugin: Path, provider: str, model: str,
) -> dict[str, Any]:
    """Estimate function count from the code section before a decode run."""

    size = _code_section_bytes(plugin)
    # A typical function is 1.6 KB to 3.6 KB of x86-64 code.
    low = max(1, size // 3600) if size else 0
    high = max(low, size // 1600) if size else 0
    if size:
        size_text = (
            f"{size / (1024 * 1024):.1f} MB" if size >= 1024 * 1024
            else f"{max(1, size // 1024)} KB"
        )
        message = (
            f"Not decoded yet (~{size_text} code section — estimated "
            f"{low:,}–{high:,} functions). Run Inspect + Decode first for an exact "
            "token & cost breakdown."
        )
    else:
        message = (
            "Not decoded yet. Run Inspect + Decode first for an exact token & cost "
            "breakdown."
        )
    return {
        "ready": False,
        "project_dir": str(project),
        "plugin_path": str(plugin),
        "code_section_bytes": size,
        "estimated_functions_low": low,
        "estimated_functions_high": high,
        "provider": provider,
        "model": model,
        "message": message,
    }


def _newest_artifact(project: Path) -> Path | None:
    build_dir = project / "build"
    if not build_dir.is_dir():
        return None
    candidates: list[Path] = []
    for path in build_dir.rglob("*.xpl"):
        try:
            if path.is_file():
                candidates.append(path)
        except OSError:
            continue
    if not candidates:
        return None
    return max(candidates, key=lambda item: item.stat().st_mtime)


def _settings_response(settings: dict[str, Any]) -> dict[str, Any]:
    ghidra = find_ghidra(settings["ghidra_dir"])
    sdk = find_sdk(settings["sdk_dir"])
    java_available, java_21_available = detect_java()
    masked_keys = {name: _KEY_MASK if settings[name] else "" for name in _API_KEY_ENV}
    return {
        "settings": {
            **settings,
            **masked_keys,
            "detected_ghidra_dir": str(ghidra.root) if ghidra else "",
            "ghidra_source": ghidra.source if ghidra else "missing",
            "detected_sdk_dir": str(sdk.root) if sdk else "",
            "sdk_source": sdk.source if sdk else "missing",
            "java_available": java_available,
            "java_21_available": java_21_available,
        },
        "config_path": str(config_path()),
        "api_keys_present": {
            "openai": bool(masked_keys["openai_api_key"]),
            "anthropic": bool(masked_keys["anthropic_api_key"]),
        },
    }


def _make_llm(settings: dict[str, Any], require: bool) -> LLMClient:
    """Build an LLM client from settings plus environment keys."""

    provider = str(settings.get("llm_provider") or "none").lower()
    if provider not in PROVIDERS:
        provider = "none"
    if provider == "none" and require:
        raise HTTPException(
            400,
            "No LLM provider is configured. Choose openai, anthropic or ollama in Settings.",
        )
    model = str(settings.get("llm_model") or DEFAULT_MODELS.get(provider, ""))
    if provider == "openai":
        base_url = str(settings.get("openai_base_url") or DEFAULT_BASE_URLS["openai"])
    elif provider == "anthropic":
        base_url = str(settings.get("anthropic_base_url") or DEFAULT_BASE_URLS["anthropic"])
    elif provider == "ollama":
        base_url = str(settings.get("ollama_url") or DEFAULT_BASE_URLS["ollama"])
        if "://" not in base_url:
            base_url = "http://" + base_url
    else:
        base_url = ""

    timeout = _coerce_timeout(
        settings.get("ollama_timeout" if provider == "ollama" else "llm_timeout"),
        DEFAULT_TIMEOUTS.get(provider, 180.0),
    )
    key_name = f"{provider}_api_key"
    api_key = settings.get(key_name, "")
    if provider in {"openai", "anthropic"} and not api_key:
        message = (
            f"Provider {provider!r} needs an API key. Enter it in Settings or set "
            f"{_API_KEY_ENV[key_name]} in the environment."
        )
        if require:
            raise HTTPException(400, message)
        return LLMClient(LLMConfig(provider="none"))

    try:
        return LLMClient(
            LLMConfig(
                provider=provider,
                model=model,
                api_key=api_key,
                base_url=base_url.rstrip("/"),
                timeout=timeout,
            )
        )
    except LLMError as exc:
        if require:
            raise HTTPException(400, str(exc)) from exc
        return LLMClient(LLMConfig(provider="none"))


# ---------------------------------------------------------------------------
# Job state and log streaming
# ---------------------------------------------------------------------------

class LogBroker:
    """Thread-safe ring buffer of SSE events."""

    def __init__(self, max_events: int = 4000) -> None:
        self._events: deque[tuple[int, dict[str, Any]]] = deque(maxlen=max_events)
        self._next_id = 1
        self._lock = threading.Lock()

    def publish(self, event: dict[str, Any]) -> int:
        with self._lock:
            event_id = self._next_id
            self._next_id += 1
            self._events.append((event_id, event))
            return event_id

    def since(self, cursor: int) -> list[tuple[int, dict[str, Any]]]:
        with self._lock:
            return [(event_id, event) for event_id, event in self._events if event_id > cursor]


@dataclass
class JobState:
    id: str
    stage: str
    status: str = "running"
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    error: str = ""
    project_dir: str = ""
    plugin_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "stage": self.stage,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "error": self.error,
            "project_dir": self.project_dir,
            "plugin_path": self.plugin_path,
        }


@dataclass
class AppState:
    broker: LogBroker = field(default_factory=LogBroker)
    lock: threading.Lock = field(default_factory=threading.Lock)
    job: JobState | None = None
    job_thread: threading.Thread | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    processes: ProcessRegistry = field(default_factory=ProcessRegistry)
    last_plugin: str = ""
    last_project: str = ""


class _JobWriter(io.TextIOBase):
    """Capture stdout/stderr from a worker thread into the SSE broker."""

    def __init__(self, broker: LogBroker, stream: str) -> None:
        self._broker = broker
        self._stream = stream

    def write(self, text: str) -> int:
        if not text:
            return 0
        for line in str(text).splitlines():
            if line.strip():
                self._broker.publish({"type": "log", "stream": self._stream, "line": line})
        return len(text)

    def flush(self) -> None:
        return None


def _log(state: AppState, message: str, stream: str = "stdout") -> None:
    state.broker.publish({"type": "log", "stream": stream, "line": message})


def _execute_stage(state: AppState, stage: str, payload: dict[str, Any]) -> None:
    if stage in INSTALL_STAGES:
        install = install_ghidra_from_url if stage == GHIDRA_INSTALL_STAGE else install_sdk_from_url
        install(payload.get("url"), progress_cb=lambda message: _log(state, message))
        return

    cancel_event = state.cancel_event
    registry = state.processes
    settings = load_settings()
    plugin_text = str(payload.get("plugin_path") or state.last_plugin or "").strip()
    project_text = str(payload.get("project_dir") or state.last_project or "").strip()
    plugin = Path(plugin_text).expanduser() if plugin_text else None
    project = Path(project_text).expanduser() if project_text else None
    sdk_dir = str(payload.get("sdk_dir") or "").strip() or None
    ghidra_dir = str(payload.get("ghidra_dir") or settings["ghidra_dir"] or "").strip() or None
    progress = lambda message: _log(state, message)
    full_translate = bool(payload.get("full_translate", False))
    translation_options = {
        "include_all": bool(payload.get("include_all", False)),
        "max_functions": payload.get("max_functions"),
        "full_translate": full_translate,
        "filter_libraries": bool(payload.get("filter_libraries", True)),
        "single_file": bool(payload.get("single_file", False)),
        "translation_progress": lambda completed, total: state.broker.publish({
            "type": "translation-progress", "completed": completed, "total": total,
        }),
    }

    if stage == "decode":
        if plugin is None:
            raise ValueError("plugin_path is required for decode.")
        target = project or plugin.parent / f"{plugin.stem}-forge"
        result = decode_plugin(
            plugin,
            target,
            ghidra_dir=ghidra_dir,
            allow_fallback=bool(payload.get("allow_fallback", True)),
            timeout=float(payload.get("timeout", 1800.0)),
            progress=progress,
            cancel_event=cancel_event,
            registry=registry,
        )
        state.last_plugin = str(plugin)
        state.last_project = str(target)
        _log(state, f"decode complete: {result.mode}, {result.function_count} function(s)")
        return

    if project is None:
        raise ValueError("project_dir is required for this stage.")

    if stage == "reconstruct":
        reconstructor = Reconstructor(
            project,
            sdk_dir=sdk_dir,
            llm=_make_llm(settings, require=full_translate),
            progress=progress,
            cancel_event=cancel_event,
            **translation_options,
        )
        result = reconstructor.reconstruct()
        state.last_project = str(project)
        _log(
            state,
            f"reconstruct complete: {result.mode}, "
            f"{result.manual_review_total} manual review marker(s)",
        )
        return

    if stage == "build":
        repair = None
        retries = int(payload.get("auto_fix_retries", 3))
        if retries > 0:
            try:
                reconstructor = Reconstructor.for_repair(
                    project,
                    sdk_dir=sdk_dir,
                    llm=_make_llm(settings, require=False),
                    progress=progress,
                    cancel_event=cancel_event,
                )
                if reconstructor.llm.available:
                    repair = reconstructor.repair_function
                else:
                    _log(state, "auto-fix disabled: no LLM provider is configured")
            except XplForgeError as exc:
                _log(state, f"auto-fix disabled: {exc}")
        report = build_project(
            project_dir=project,
            sdk_dir=sdk_dir,
            auto_fix_retries=retries,
            build_dir=payload.get("build_dir") or None,
            generator=payload.get("generator") or None,
            repair_handler=repair,
            progress=progress,
            cancel_event=cancel_event,
            registry=registry,
        )
        state.last_project = str(project)
        _log(state, f"build {report.status}: {report.message}")
        if report.status != "success":
            raise RuntimeError(report.message or "build failed")
        return

    if stage == "run-all":
        if plugin is None:
            raise ValueError("plugin_path is required for run-all.")
        target = project or plugin.parent / f"{plugin.stem}-forge"
        llm = _make_llm(settings, require=full_translate)
        _log(state, f"[1/4] inspect {plugin}")
        inspect_plugin(plugin, target)
        _log(state, f"[2/4] decode {plugin}")
        decoded = decode_plugin(
            plugin,
            target,
            ghidra_dir=ghidra_dir,
            allow_fallback=bool(payload.get("allow_fallback", True)) and not full_translate,
            timeout=float(payload.get("timeout", 1800.0)),
            progress=progress,
            cancel_event=cancel_event,
            registry=registry,
        )
        _log(state, f"decode complete: {decoded.mode}, {decoded.function_count} function(s)")
        _log(state, "[3/4] reconstruct")
        reconstructor = Reconstructor(
            target,
            sdk_dir=sdk_dir,
            llm=llm,
            progress=progress,
            cancel_event=cancel_event,
            **translation_options,
        )
        reconstructed = reconstructor.reconstruct()
        _log(
            state,
            f"reconstruct complete: {reconstructed.manual_review_total} manual review marker(s)",
        )
        _log(state, "[4/4] build")
        report = build_project(
            project_dir=target,
            sdk_dir=sdk_dir,
            auto_fix_retries=int(payload.get("auto_fix_retries", 3)),
            build_dir=payload.get("build_dir") or None,
            generator=payload.get("generator") or None,
            repair_handler=reconstructor.repair_function if reconstructor.llm.available else None,
            progress=progress,
            cancel_event=cancel_event,
            registry=registry,
        )
        state.last_plugin = str(plugin)
        state.last_project = str(target)
        _log(state, f"build {report.status}: {report.message}")
        if report.status != "success":
            raise RuntimeError(report.message or "build failed")
        return

    raise ValueError(f"Unknown stage: {stage}")


def _run_job(state: AppState, job: JobState, payload: dict[str, Any]) -> None:
    state.broker.publish({"type": "job", "status": "started", "job": job.to_dict()})
    status, error = "success", ""
    try:
        if job.stage in INSTALL_STAGES:
            _execute_stage(state, job.stage, payload)
        else:
            with redirect_stdout(_JobWriter(state.broker, "stdout")), redirect_stderr(
                _JobWriter(state.broker, "stderr")
            ):
                _execute_stage(state, job.stage, payload)
    except PipelineCancelledError:
        status, error = "cancelled", ""
        _log(state, CANCEL_MESSAGE)
    except Exception as exc:  # noqa: BLE001 - the message is shown in the UI
        status, error = "failed", str(exc)
        state.broker.publish({"type": "error", "message": error})
    finally:
        with state.lock:
            job.status = status
            job.error = error
            job.finished_at = time.time()
            state.broker.publish({"type": "job", "status": status, "job": job.to_dict()})


def _start_job(state: AppState, stage: str, payload: dict[str, Any]) -> JobState:
    plugin = str(payload.get("plugin_path") or state.last_plugin or "").strip()
    project = str(payload.get("project_dir") or state.last_project or "").strip()
    if stage in {"decode", "run-all"} and not plugin:
        raise HTTPException(400, "plugin_path is required for this stage.")
    if stage in {"reconstruct", "build"} and not project:
        raise HTTPException(400, "project_dir is required for this stage.")

    with state.lock:
        if state.job is not None and state.job.status == "running":
            raise HTTPException(409, "A pipeline job or tool installation is already running.")
        state.cancel_event = threading.Event()
        job = JobState(
            id=uuid.uuid4().hex[:12],
            stage=stage,
            project_dir=project,
            plugin_path=plugin,
        )
        state.job = job
        thread = threading.Thread(
            target=_run_job,
            args=(state, job, payload),
            daemon=True,
            name=f"xpl-forge-{stage}",
        )
        state.job_thread = thread
    thread.start()
    return job


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class InspectRequest(BaseModel):
    path: str | None = None
    project_dir: str | None = None
    file_name: str | None = None
    content_base64: str | None = None


class PipelineRequest(BaseModel):
    plugin_path: str | None = None
    project_dir: str | None = None
    ghidra_dir: str | None = None
    sdk_dir: str | None = None
    auto_fix_retries: int = 3
    include_all: bool = False
    max_functions: int | None = None
    full_translate: bool = False
    single_file: bool = False
    filter_libraries: bool = True
    allow_fallback: bool = True
    timeout: float = 1800.0
    build_dir: str | None = None
    generator: str | None = None


class RetryFunctionRequest(BaseModel):
    project_dir: str
    function: str
    instructions: str = ""


class EstimateRequest(BaseModel):
    project_dir: str
    plugin_path: str | None = None
    full_translate: bool = True
    filter_libraries: bool = True
    max_functions: int | None = None


class ExplainFunctionRequest(BaseModel):
    project_dir: str
    function_name: str


class TestLoadRequest(BaseModel):
    path: str | None = None
    project_dir: str | None = None


class PatchReplacement(BaseModel):
    old: str
    new: str


class PatchApplyRequest(BaseModel):
    path: str
    replacements: list[PatchReplacement]
    out: str | None = None
    in_place: bool = False
    allow_longer: bool = False


class SettingsPatch(BaseModel):
    ghidra_dir: str | None = None
    sdk_dir: str | None = None
    llm_provider: str | None = None
    llm_model: str | None = None
    openai_api_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None
    openai_base_url: str | None = None
    anthropic_base_url: str | None = None
    ollama_url: str | None = None
    llm_timeout: float | None = None
    ollama_timeout: float | None = None


class ToolInstallRequest(BaseModel):
    url: str | None = None


def _dump(model: BaseModel) -> dict[str, Any]:
    if hasattr(model, "model_dump"):
        return model.model_dump(exclude_unset=True)
    return model.dict(exclude_unset=True)  # type: ignore[attr-defined]


def _safe_read(path: Path) -> str:
    try:
        return read_text(path) if path.is_file() else ""
    except (OSError, UnicodeError):
        return ""


def _safe_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = read_json(path)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

def create_app() -> FastAPI:
    """Create the FastAPI application used by the desktop window and tests."""

    with _settings_lock:
        _inject_api_keys(load_settings())
    app = FastAPI(title=f"{TOOL_NAME} desktop", version=__version__)
    state = AppState()
    app.state.forge = state

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        path = STATIC_DIR / "index.html"
        if not path.is_file():
            raise HTTPException(500, "UI assets are missing. Reinstall xpl-forge[app].")
        return FileResponse(path)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "tool": TOOL_NAME, "version": __version__}

    @app.post("/api/inspect")
    def api_inspect(payload: InspectRequest) -> dict[str, Any]:
        project_text = (payload.project_dir or "").strip()
        if payload.content_base64:
            if not payload.file_name:
                raise HTTPException(400, "file_name is required with content_base64.")
            name = Path(payload.file_name).name
            if not name.lower().endswith(".xpl"):
                raise HTTPException(400, "The uploaded file must end in .xpl.")
            try:
                raw = base64.b64decode("".join(payload.content_base64.split()), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(400, f"Invalid base64 upload: {exc}") from exc
            if len(raw) > MAX_UPLOAD_BYTES:
                raise HTTPException(413, "The upload is larger than 200 MB.")
            project = (
                Path(project_text).expanduser()
                if project_text
                else Path.cwd() / f"{Path(name).stem}-forge"
            )
            plugin_path = ensure_dir(project / "uploads") / name
            plugin_path.write_bytes(raw)
        elif payload.path:
            plugin_path = Path(payload.path).expanduser()
            if not plugin_path.is_file():
                raise HTTPException(404, f"Plugin not found: {plugin_path}")
            project = (
                Path(project_text).expanduser()
                if project_text
                else Path.cwd() / f"{plugin_path.stem}-forge"
            )
        else:
            raise HTTPException(400, "Provide path or file_name + content_base64.")

        try:
            result = inspect_plugin(plugin_path, project)
        except XplForgeError as exc:
            raise HTTPException(400, str(exc)) from exc
        state.last_plugin = str(plugin_path)
        state.last_project = str(project)
        _log(state, f"inspect: {plugin_path} -> {result.manifest_path}")
        return {
            "manifest": result.manifest,
            "manifest_path": str(result.manifest_path),
            "project_dir": str(project),
            "warnings": result.warnings,
        }

    # Registered before /api/pipeline/{stage} so "stop" is not read as a stage.
    @app.post("/api/pipeline/stop")
    def api_pipeline_stop() -> dict[str, Any]:
        """Stop the running stage: set the token, kill child processes, report state."""

        with state.lock:
            job = state.job
            thread = state.job_thread
            if job is None or job.status != "running":
                return {"stopped": False, "job": job.to_dict() if job else None}
            state.cancel_event.set()
            _log(state, "Stop requested. Cancelling the running stage...")
            state.broker.publish({"type": "job", "status": "stopping", "job": job.to_dict()})

        killed = state.processes.terminate_all()
        if killed:
            _log(state, f"Terminated {killed} child process tree(s).")
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)

        with state.lock:
            current = state.job
            payload = current.to_dict() if current else None
        return {
            "stopped": True,
            "pending": bool(payload and payload.get("status") == "running"),
            "killed_processes": killed,
            "job": payload,
        }

    @app.post("/api/pipeline/{stage}")
    def api_pipeline(stage: str, payload: PipelineRequest) -> dict[str, Any]:
        if stage not in STAGES:
            raise HTTPException(404, f"Unknown stage: {stage}")
        job = _start_job(state, stage, _dump(payload))
        return {"job": job.to_dict()}

    @app.get("/api/pipeline/status")
    def api_pipeline_status() -> dict[str, Any]:
        with state.lock:
            job = state.job
        return {"job": job.to_dict() if job else None}

    def start_tool_install(
        request: Request, payload: ToolInstallRequest | None, stage: str,
    ) -> dict[str, Any]:
        origin = request.headers.get("origin")
        if origin and origin != str(request.base_url).rstrip("/"):
            raise HTTPException(403, "Open xpl-forge to install a tool.")
        job = _start_job(state, stage, _dump(payload) if payload else {})
        return {"job": job.to_dict()}

    @app.post("/api/ghidra/install", status_code=202)
    def api_install_ghidra(request: Request, payload: ToolInstallRequest | None = None) -> dict[str, Any]:
        return start_tool_install(request, payload, GHIDRA_INSTALL_STAGE)

    @app.post("/api/sdk/install", status_code=202)
    def api_install_sdk(request: Request, payload: ToolInstallRequest | None = None) -> dict[str, Any]:
        return start_tool_install(request, payload, SDK_INSTALL_STAGE)

    @app.get("/api/logs/stream")
    async def api_logs(request: Request, cursor: int = 0) -> StreamingResponse:
        header = request.headers.get("last-event-id", "")
        if header:
            try:
                cursor = int(header)
            except ValueError:
                pass

        async def event_stream():
            last = cursor
            idle = 0
            while True:
                if await request.is_disconnected():
                    break
                events = state.broker.since(last)
                if events:
                    for event_id, event in events:
                        last = event_id
                        yield f"id: {event_id}\ndata: {json.dumps(event, ensure_ascii=False)}\n\n"
                    idle = 0
                else:
                    idle += 1
                    if idle >= 60:
                        yield ": keep-alive\n\n"
                        idle = 0
                    await asyncio.sleep(0.25)

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/project/files")
    def api_project_files(project_dir: str) -> dict[str, Any]:
        project = Path(project_dir).expanduser()
        if not project.is_dir():
            raise HTTPException(404, f"Project directory not found: {project}")
        pseudocode: list[dict[str, str]] = []
        pseudo_dir = project / "decompiled" / "pseudocode"
        if pseudo_dir.is_dir():
            for path in sorted(pseudo_dir.rglob("*")):
                if path.is_file() and path.suffix.lower() in {".c", ".asm", ".txt"}:
                    pseudocode.append(
                        {
                            "path": path.relative_to(project).as_posix(),
                            "name": path.name,
                            "content": _safe_read(path),
                        }
                    )
        return {
            "project_dir": str(project),
            "manifest": _safe_json(project / "manifest.json"),
            "callgraph": _safe_json(project / "decompiled" / "callgraph.json"),
            "reconstruction_report": _safe_json(project / "reconstruction_report.json"),
            "build_report": _safe_read(project / "build_report.md"),
            "plugin_cpp": _safe_read(project / "src" / "plugin.cpp"),
            "pseudocode": pseudocode,
        }

    @app.post("/api/reconstruct/retry-function")
    def api_retry_function(payload: RetryFunctionRequest) -> dict[str, Any]:
        project = Path(payload.project_dir).expanduser()
        if not project.is_dir():
            raise HTTPException(404, f"Project directory not found: {project}")
        settings = load_settings()
        llm = _make_llm(settings, require=True)
        try:
            reconstructor = Reconstructor.for_repair(
                project,
                llm=llm,
            )
            feedback = (
                payload.instructions.strip()
                or "User requested a repair from the desktop reviewer."
            )
            repaired = reconstructor.repair_function(payload.function, feedback)
        except XplForgeError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not repaired:
            raise HTTPException(
                400,
                f"Repair failed for {payload.function}. Check the LLM settings and the log.",
            )
        return {
            "repaired": True,
            "function": payload.function,
            "plugin_cpp": _safe_read(project / "src" / "plugin.cpp"),
            "reconstruction_report": _safe_json(project / "reconstruction_report.json"),
        }

    @app.post("/api/reconstruct/estimate")
    def api_estimate(payload: EstimateRequest) -> dict[str, Any]:
        project = Path(payload.project_dir).expanduser()
        if not project.is_dir():
            raise HTTPException(404, f"Project directory not found: {project}")
        provider, model = _selected_model(load_settings())
        if not (project / "decompiled" / "callgraph.json").is_file():
            plugin_text = (payload.plugin_path or state.last_plugin or "").strip()
            plugin = Path(plugin_text).expanduser() if plugin_text else None
            if plugin is not None and plugin.is_file():
                return _pre_decode_estimate(project, plugin, provider, model)
            raise HTTPException(
                400,
                "Not decoded yet. Pick the plugin and run Inspect + Decode first for an exact "
                "token and cost breakdown.",
            )
        try:
            return estimate_reconstruction(
                project,
                full_translate=payload.full_translate,
                filter_libraries=payload.filter_libraries,
                max_functions=payload.max_functions,
                provider=provider,
                model=model,
            )
        except XplForgeError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/reconstruct/explain-function")
    def api_explain_function(payload: ExplainFunctionRequest) -> dict[str, Any]:
        project = Path(payload.project_dir).expanduser()
        if not project.is_dir():
            raise HTTPException(404, f"Project directory not found: {project}")
        name = payload.function_name.strip()
        if not name:
            raise HTTPException(400, "function_name is required.")
        llm = _make_llm(load_settings(), require=False)
        try:
            return explain_function(project, name, llm=llm)
        except XplForgeError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/build/smoke-test")
    @app.post("/api/test/load")
    def api_test_load(payload: TestLoadRequest) -> dict[str, Any]:
        path_text = (payload.path or "").strip()
        project_text = (payload.project_dir or "").strip() or state.last_project
        if not path_text:
            if not project_text:
                raise HTTPException(400, "Provide path or project_dir.")
            artifact = _newest_artifact(Path(project_text).expanduser())
            if artifact is None:
                raise HTTPException(404, "No built .xpl was found. Run Build first.")
            path_text = str(artifact)
        plugin = Path(path_text).expanduser()
        if not plugin.is_file():
            raise HTTPException(404, f"Plugin not found: {plugin}")
        result = smoke_test_plugin(plugin)
        verdict = "loaded" if result.get("ok") else (result.get("error") or "failed")
        _log(state, f"test load {plugin.name}: {verdict}")
        return result

    @app.get("/api/patch/strings")
    def api_patch_strings(
        path: str,
        contains: str | None = None,
        limit: int = 500,
        min_length: int = 4,
    ) -> dict[str, Any]:
        source = Path(path).expanduser()
        if not source.is_file():
            raise HTTPException(404, f"Plugin not found: {source}")
        limit = max(1, min(int(limit), 5000))
        min_length = max(1, min(int(min_length), 64))
        try:
            items = list_strings(
                source,
                min_length=min_length,
                contains=contains,
                limit=limit,
            )
        except XplForgeError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {
            "path": str(source),
            "count": len(items),
            "strings": [
                {**item.to_dict(), "max_bytes": item.length}
                for item in items
            ],
        }

    @app.post("/api/patch/apply")
    def api_patch_apply(payload: PatchApplyRequest) -> dict[str, Any]:
        source = Path(payload.path).expanduser()
        if not source.is_file():
            raise HTTPException(404, f"Plugin not found: {source}")
        if not payload.replacements:
            raise HTTPException(400, "At least one replacement is required.")
        target = (
            source
            if payload.in_place
            else Path(payload.out).expanduser()
            if payload.out
            else source.with_name(f"{source.stem}.patched{source.suffix}")
        )
        current = source
        total = 0
        warnings: list[str] = []
        last = None
        try:
            for item in payload.replacements:
                result = replace_string(
                    current,
                    item.old,
                    item.new,
                    out=target,
                    in_place=payload.in_place,
                    allow_longer=payload.allow_longer,
                )
                total += result.changed
                warnings.extend(result.warnings)
                last = result
                current = target
        except XplForgeError as exc:
            raise HTTPException(400, str(exc)) from exc
        check = last.export_check if last and last.export_check else quick_export_check(target)
        return {
            "output": str(target),
            "changed": total,
            "warnings": warnings,
            "export_check": check,
            "sha256": last.sha256_after if last else "",
        }

    @app.get("/api/settings")
    def api_get_settings(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        return _settings_response(load_settings())

    @app.post("/api/settings")
    def api_save_settings(request: Request, response: Response, payload: SettingsPatch) -> dict[str, Any]:
        origin = request.headers.get("origin")
        if origin and origin != str(request.base_url).rstrip("/"):
            raise HTTPException(403, "Open xpl-forge to save settings.")
        response.headers["Cache-Control"] = "no-store"
        return _settings_response(save_settings(_dump(payload)))

    return app
