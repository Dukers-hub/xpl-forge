"""Binary metadata, export validation and string mining for X-Plane plugins.

An X-Plane ``.xpl`` file is a renamed native shared library. This module reads
its PE, Mach-O or ELF headers with LIEF, checks the five required ``XPlugin*``
exports, lists imported libraries and symbols, extracts printable strings and
classifies them into DataRefs, commands, file paths, log messages and plugin
metadata. The findings are written to ``manifest.json``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from . import TOOL_NAME, __version__
from .errors import InvalidBinaryError
from .sdk_reference import (
    ENTRY_POINTS,
    REQUIRED_ENTRY_POINTS,
    header_for,
    prototype_for,
)
from .util import (
    ensure_dir,
    human_size,
    printable_strings,
    read_json,
    sha256_file,
    utc_now_iso,
    write_json,
)

try:  # LIEF is a hard dependency, but give a clear error instead of ImportError.
    import lief
except ImportError:  # pragma: no cover - exercised only on broken installs
    lief = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Constants and patterns
# ---------------------------------------------------------------------------

SDK_LIBRARY_STEMS = {
    "xplm",
    "xplm_64",
    "xpwidgets",
    "xpwidgets_64",
    "xplm.framework",
    "xpwidgets.framework",
}

_DATAREF_PATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*(?:/[A-Za-z0-9_.\-\[\]]+)+$")
_SIGNATURE_RE = re.compile(r"^[a-z][a-z0-9_]{0,32}(?:\.[A-Za-z0-9_\-]{1,40}){2,}$")
_VERSION_RE = re.compile(r"^[vV]?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.\-]+)?$")
_FILE_EXTENSIONS = (
    ".txt", ".log", ".csv", ".json", ".ini", ".cfg", ".prf", ".png", ".dds",
    ".obj", ".acf", ".xml", ".dat", ".bmp", ".wav", ".fmod", ".lua", ".js",
    ".html", ".pdf", ".zip", ".dll", ".so", ".dylib", ".xpl", ".h", ".cpp",
)
_COMMAND_VERBS = {
    "toggle", "up", "down", "on", "off", "start", "stop", "fire", "deploy",
    "retract", "arm", "disarm", "select", "next", "prev", "previous", "flip",
    "trim", "left", "right", "pause", "reset", "set", "hold", "release",
    "open", "close", "extend", "inc", "dec", "increase", "decrease", "press",
    "click", "command", "activate", "deactivate", "enable", "disable", "test",
    "sync", "swap", "cycle", "raise", "lower", "a", "b", "c", "do",
}
_LOG_KEYWORDS = re.compile(
    r"\b(error|errors|failed|failure|fatal|warning|warn|cannot|can't|unable|"
    r"invalid|exception|missing|crash|debug|log|note)\b",
    re.IGNORECASE,
)
_NON_STRING_SECTIONS = re.compile(
    r"^(?:\.debug.*|\.rela?.*|\.symtab|\.strtab|\.eh_frame.*|\.pdata|\.xdata|"
    r"__debug.*|__symbol.*|__rela.*|__eh_frame|\.comment|\.note.*)$"
)

MAX_STRINGS = 40000


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class SymbolRef:
    """An exported or imported function symbol."""

    name: str
    address: int | None = None
    virtual_address: int | None = None
    kind: str = "function"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "address": self.address,
            "virtual_address": self.virtual_address,
            "kind": self.kind,
        }


@dataclass
class ImportedLibrary:
    """An imported library and the symbols used from it."""

    library: str
    symbols: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"library": self.library, "symbols": self.symbols}


@dataclass
class InspectResult:
    """Result of an inspection run."""

    manifest: dict[str, Any]
    manifest_path: Path
    warnings: list[str]


# ---------------------------------------------------------------------------
# Binary parsing helpers
# ---------------------------------------------------------------------------

def _require_lief() -> None:
    if lief is None:
        raise InvalidBinaryError(
            "The 'lief' package is not installed. Run: python -m pip install lief"
        )


def parse_binary(path: str | Path) -> Any:
    """Parse a PE, Mach-O or ELF file with LIEF and return the binary object."""

    _require_lief()
    binary_path = Path(path)
    if not binary_path.is_file():
        raise InvalidBinaryError(f"Plugin file not found: {binary_path}")
    try:
        binary = lief.parse(str(binary_path))
    except Exception as exc:  # LIEF raises several exception types
        raise InvalidBinaryError(f"LIEF could not parse {binary_path.name}: {exc}") from exc
    if binary is None:
        raise InvalidBinaryError(
            f"{binary_path.name} is not a valid PE, Mach-O or ELF binary. "
            "X-Plane plugins are native shared libraries renamed to .xpl."
        )
    return binary


def _binary_format(binary: Any) -> str:
    """Return ``PE``, ``ELF`` or ``Mach-O`` for a parsed binary."""

    module = str(getattr(type(binary), "__module__", ""))
    class_name = str(type(binary).__name__)
    text = f"{module} {class_name}".upper()
    if "MACHO" in text or "MACH-O" in text:
        return "Mach-O"
    if "PE." in text or "PEBINARY" in text or text.endswith(" PE"):
        return "PE"
    if "ELF" in text:
        return "ELF"
    format_attr = getattr(binary, "format", None)
    if format_attr is not None:
        value = str(format_attr).upper()
        if "MACHO" in value:
            return "Mach-O"
        if "PE" in value:
            return "PE"
        if "ELF" in value:
            return "ELF"
    return "unknown"


def _header_text(binary: Any) -> str:
    """Collect header text from several LIEF versions for arch detection."""

    header = getattr(binary, "header", None)
    parts: list[str] = []
    for attribute in ("machine", "machine_type", "cpu_type", "architecture", "mode"):
        value = getattr(header, attribute, None)
        if value is not None:
            parts.append(str(value))
    for attribute in ("is_64", "is64"):
        value = getattr(header, attribute, None)
        if value is not None:
            parts.append(f"{attribute}={value}")
    return " ".join(parts).upper()


def _normalize_arch(binary: Any, binary_format: str) -> str:
    """Map LIEF machine enums to ``x86_64``, ``arm64`` and similar names."""

    text = _header_text(binary) or str(getattr(binary, "header", "")).upper()
    if "ARM64" in text or "AARCH64" in text:
        return "arm64"
    if "AMD64" in text or "X86_64" in text or "X86-64" in text:
        return "x86_64"
    if "I386" in text or "I686" in text or "X86" in text:
        return "x86"
    if "PPC64" in text or "POWERPC64" in text:
        return "ppc64"
    if "POWERPC" in text or "PPC" in text:
        return "ppc"
    if "ARM" in text:
        return "arm"
    return "unknown"


def _bitness(binary: Any, arch: str) -> int:
    """Infer pointer width from the arch name or the LIEF header."""

    if arch in {"x86_64", "arm64", "ppc64"}:
        return 64
    if arch in {"x86", "arm", "ppc"}:
        return 32
    header = getattr(binary, "header", None)
    for attribute in ("is_64", "is64"):
        value = getattr(header, attribute, None)
        if isinstance(value, bool):
            return 64 if value else 32
    return 64


def _platform(binary_format: str) -> tuple[str, str]:
    """Return ``(platform, artifact_name)`` for a format."""

    return {
        "PE": ("windows", "win.xpl"),
        "Mach-O": ("macos", "mac.xpl"),
        "ELF": ("linux", "lin.xpl"),
    }.get(binary_format, ("unknown", "plugin.xpl"))


def _endianness(binary: Any) -> str:
    """Return ``little`` or ``big`` for a parsed binary."""

    text = _header_text(binary)
    if "BIG_ENDIAN" in text or "BIGENDIAN" in text or "PPC" in text:
        return "big" if "PPC" in text else "little"
    return "little"


def _section_name(section: Any) -> str:
    return str(getattr(section, "name", "") or "")


def _section_bytes(section: Any) -> bytes:
    """Return section content as bytes across LIEF versions."""

    content = getattr(section, "content", None)
    if content is None:
        return b""
    try:
        return bytes(content)
    except (TypeError, ValueError):
        try:
            return bytes(bytearray(content))
        except Exception:
            return b""


def _section_file_offset(section: Any) -> int | None:
    for attribute in ("offset", "file_offset", "fileoffset"):
        value = getattr(section, attribute, None)
        if isinstance(value, int):
            return value
    return None


def _symbol_name(symbol: Any) -> str:
    for attribute in ("name", "demangled_name"):
        value = getattr(symbol, attribute, None)
        if isinstance(value, str) and value:
            return value
    return ""


def _symbol_address(symbol: Any) -> int | None:
    for attribute in ("address", "value", "rva"):
        value = getattr(symbol, attribute, None)
        if isinstance(value, int):
            return value
    return None


# ---------------------------------------------------------------------------
# Exports and imports
# ---------------------------------------------------------------------------

def _collect_exports(binary: Any, binary_format: str) -> list[SymbolRef]:
    """Collect exported functions from PE, Mach-O or ELF."""

    imagebase = int(getattr(binary, "imagebase", 0) or 0)
    exports: dict[str, SymbolRef] = {}

    raw_functions = getattr(binary, "exported_functions", None)
    if raw_functions is None:
        raw_functions = getattr(binary, "exported_symbols", []) or []
    for symbol in raw_functions:
        name = _symbol_name(symbol)
        if not name:
            continue
        address = _symbol_address(symbol)
        virtual = address
        if address is not None and binary_format == "PE" and imagebase:
            virtual = imagebase + address
        exports.setdefault(
            name,
            SymbolRef(name=name, address=address, virtual_address=virtual, kind="function"),
        )

    # Some ELF files only expose dynamic symbols through .symbols.
    if not exports:
        for symbol in getattr(binary, "symbols", []) or []:
            if getattr(symbol, "is_exported", False) or getattr(symbol, "exported", False):
                name = _symbol_name(symbol)
                if name:
                    address = _symbol_address(symbol)
                    exports.setdefault(
                        name,
                        SymbolRef(name=name, address=address, virtual_address=address, kind="symbol"),
                    )
    return sorted(exports.values(), key=lambda item: item.name)


def _collect_imports(binary: Any, binary_format: str) -> list[ImportedLibrary]:
    """Collect imported libraries and their symbols."""

    libraries: list[ImportedLibrary] = []
    seen: set[str] = set()

    if binary_format == "PE":
        for imported in getattr(binary, "imports", []) or []:
            library = str(getattr(imported, "name", "") or "")
            if not library or library in seen:
                continue
            symbols = sorted(
                {
                    _symbol_name(entry)
                    for entry in getattr(imported, "entries", []) or []
                    if _symbol_name(entry)
                }
            )
            libraries.append(ImportedLibrary(library=library, symbols=symbols))
            seen.add(library)
        for imported in getattr(binary, "delay_imports", []) or []:
            library = str(getattr(imported, "name", "") or "")
            if library and library not in seen:
                symbols = sorted(
                    {
                        _symbol_name(entry)
                        for entry in getattr(imported, "entries", []) or []
                        if _symbol_name(entry)
                    }
                )
                libraries.append(ImportedLibrary(library=library, symbols=symbols))
                seen.add(library)

    raw_libraries = getattr(binary, "libraries", None) or []
    for item in raw_libraries:
        library = getattr(item, "name", None) or getattr(item, "library", None) or item
        library = str(library)
        if not library or library in seen:
            continue
        libraries.append(ImportedLibrary(library=library, symbols=[]))
        seen.add(library)

    imported_symbols = getattr(binary, "imported_symbols", None)
    if imported_symbols:
        names = sorted({_symbol_name(symbol) for symbol in imported_symbols if _symbol_name(symbol)})
        if names:
            if libraries:
                libraries[0].symbols = sorted(set(libraries[0].symbols) | set(names))
            else:
                libraries.append(ImportedLibrary(library="(dynamic imports)", symbols=names))

    if not libraries:
        imported_functions = getattr(binary, "imported_functions", None) or []
        names = sorted({_symbol_name(function) for function in imported_functions if _symbol_name(function)})
        if names:
            libraries.append(ImportedLibrary(library="(dynamic imports)", symbols=names))

    return libraries


def _normalize_library_name(name: str) -> str:
    """Reduce a library file name to a comparable stem."""

    stem = Path(name.replace("\\", "/")).name.lower()
    stem = re.sub(r"\.(dll|so|dylib|framework|lib|a)$", "", stem)
    stem = re.sub(r"^lib", "", stem)
    stem = re.sub(r"\.\d+(?:\.\d+)*$", "", stem)
    return stem


def _sdk_libraries(libraries: Iterable[ImportedLibrary]) -> list[str]:
    """Return imported libraries that look like XPLM or XPWidgets."""

    found: list[str] = []
    for library in libraries:
        stem = _normalize_library_name(library.library)
        if stem in SDK_LIBRARY_STEMS or stem.replace("_", "") in {"xplm", "xpwidgets", "xplm64", "xpwidgets64"}:
            found.append(library.library)
    return found


# ---------------------------------------------------------------------------
# String mining and classification
# ---------------------------------------------------------------------------

def _collect_strings(binary: Any) -> tuple[dict[str, list[dict[str, Any]]], list[tuple[str, str]]]:
    """Extract unique printable strings from each suitable section.

    Returns a per-section map and a flat ordered ``(section, text)`` list.
    """

    per_section: dict[str, list[dict[str, Any]]] = {}
    flat: list[tuple[str, str]] = []
    seen: set[str] = set()

    sections = list(getattr(binary, "sections", []) or [])
    for section in sections:
        name = _section_name(section) or "(unnamed)"
        if _NON_STRING_SECTIONS.match(name):
            continue
        data = _section_bytes(section)
        if not data:
            continue
        base_offset = _section_file_offset(section) or 0
        section_strings: list[dict[str, Any]] = []
        for offset, text in printable_strings(data, min_length=4):
            if text in seen:
                continue
            seen.add(text)
            entry = {"value": text, "offset": base_offset + offset}
            section_strings.append(entry)
            flat.append((name, text))
            if len(flat) >= MAX_STRINGS:
                break
        if section_strings:
            per_section[name] = section_strings
        if len(flat) >= MAX_STRINGS:
            break
    return per_section, flat


def _is_plausible_text(text: str) -> bool:
    """True for human-readable ASCII strings, not machine-code fragments."""

    if not text.isascii() or "\ufffd" in text:
        return False
    letters = sum(1 for char in text if char.isalpha())
    if letters < 3:
        return False
    readable = sum(
        1 for char in text if char.isalnum() or char in " _-./\\:;,%()[]{}<>+=*&!?\"'#@~`|^"
    )
    return readable / max(1, len(text)) >= 0.85


def _looks_like_file_path(text: str) -> bool:
    lowered = text.lower()
    if re.match(r"^[A-Za-z]:[\\/]", text) or text.startswith("\\\\"):
        return True
    if lowered.startswith(("/", "./", "../")):
        return True
    if any(lowered.endswith(extension) for extension in _FILE_EXTENSIONS):
        return True
    if "\\" in text and any(char in text for char in (" ", ":")):
        return True
    return any(
        marker in text
        for marker in ("Resources/plugins", "Resources\\plugins", "Aircraft/", "Aircraft\\")
    ) and ("/" in text or "\\" in text)


def _looks_like_path_string(text: str) -> bool:
    """True for slash-delimited identifier paths such as DataRefs and commands."""

    return bool(_DATAREF_PATH_RE.match(text)) and not _looks_like_file_path(text)


def _looks_like_command(text: str) -> bool:
    """Heuristic: command names end in a verb such as ``_toggle`` or ``_up``."""

    if not _looks_like_path_string(text):
        return False
    if "[" in text:
        return False
    tokens = re.split(r"[/_]", text.rsplit("/", 1)[-1].lower())
    return any(token in _COMMAND_VERBS for token in tokens if token)


def _categorize_strings(flat: list[tuple[str, str]]) -> dict[str, Any]:
    """Split strings into DataRefs, commands, paths, logs and metadata."""

    datarefs: list[str] = []
    custom_datarefs: list[str] = []
    commands: list[str] = []
    file_paths: list[str] = []
    log_messages: list[str] = []
    ambiguous: list[str] = []
    signatures: list[str] = []
    versions: list[str] = []
    copyrights: list[str] = []
    name_candidates: list[str] = []
    descriptions: list[str] = []
    notable: list[str] = []
    seen: set[str] = set()

    def add(target: list[str], value: str) -> None:
        if value not in target:
            target.append(value)

    for _section, text in flat:
        if text in seen:
            continue
        seen.add(text)
        stripped = text.strip()
        if not stripped or not _is_plausible_text(stripped):
            continue

        if _SIGNATURE_RE.match(stripped):
            add(signatures, stripped)
            continue
        if _VERSION_RE.match(stripped) and len(stripped) <= 24:
            add(versions, stripped)
            continue
        if re.search(r"copyright|\(c\)|©", stripped, re.IGNORECASE):
            add(copyrights, stripped)
            continue

        if _looks_like_file_path(stripped):
            add(file_paths, stripped)
            continue

        if _looks_like_path_string(stripped) and len(stripped) <= 256:
            if _looks_like_command(stripped):
                add(commands, stripped)
                if stripped.startswith(("sim/", "acf/")):
                    ambiguous.append(stripped)
            else:
                add(datarefs, stripped)
                if not stripped.startswith(("sim/", "acf/")):
                    add(custom_datarefs, stripped)
            continue

        if _LOG_KEYWORDS.search(stripped) and len(stripped) <= 400:
            add(log_messages, stripped)
            continue

        if 3 <= len(stripped) <= 80 and " " in stripped and "://" not in stripped:
            words = [word for word in re.split(r"\s+", stripped) if len(word) >= 2 and word[0].isalpha()]
            if len(words) >= 2 and not any(ch in stripped for ch in "{}[]();=<>|^~`"):
                add(name_candidates, stripped)
        if len(stripped) >= 40 and " " in stripped and not any(ch in stripped for ch in "{}[];=<>|^`"):
            add(descriptions, stripped)

        lowered = stripped.lower()
        if 8 <= len(stripped) <= 300 and any(
            keyword in lowered
            for keyword in ("x-plane", "xplane", "dataref", "command", "widget", "menu", "flight loop", "plugin")
        ):
            add(notable, stripped)

    return {
        "datarefs": datarefs[:2000],
        "custom_datarefs": custom_datarefs[:1000],
        "commands": commands[:1000],
        "file_paths": file_paths[:1000],
        "log_messages": log_messages[:1000],
        "ambiguous_paths": ambiguous[:200],
        "metadata": {
            "signatures": signatures[:10],
            "versions": versions[:10],
            "copyright": copyrights[:10],
            "name_candidates": name_candidates[:8],
            "description_candidates": descriptions[:8],
        },
        "notable": notable[:200],
        "total_unique": len(seen),
    }


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

def _build_manifest(
    plugin_path: Path,
    binary: Any,
    binary_format: str,
    platform: str,
    artifact: str,
    arch: str,
    bitness: int,
    exports: list[SymbolRef],
    imports: list[ImportedLibrary],
    string_data: dict[str, Any],
    sections: list[dict[str, Any]],
    warnings: list[str],
) -> dict[str, Any]:
    """Assemble the manifest dictionary."""

    export_names = {export.name for export in exports}
    found = [name for name in REQUIRED_ENTRY_POINTS if name in export_names]
    missing = [name for name in REQUIRED_ENTRY_POINTS if name not in export_names]
    sdk_libraries = _sdk_libraries(imports)

    xplm_symbols: set[str] = set()
    for library in imports:
        for symbol in library.symbols:
            if re.match(r"^(XPLM|XP[A-Z])", symbol):
                xplm_symbols.add(symbol)
    xplm_imports = [
        {
            "name": symbol,
            "prototype": prototype_for(symbol) or f"/* unknown */ void {symbol}(void)",
            "header": header_for(symbol) or "XPLMPlugin.h",
        }
        for symbol in sorted(xplm_symbols)
    ]

    return {
        "schema_version": 1,
        "tool": {"name": TOOL_NAME, "version": __version__},
        "generated_at": utc_now_iso(),
        "plugin": {
            "path": str(plugin_path),
            "file_name": plugin_path.name,
            "size": plugin_path.stat().st_size,
            "size_human": human_size(plugin_path.stat().st_size),
            "sha256": sha256_file(plugin_path),
            "platform": platform,
            "suggested_artifact": artifact,
        },
        "binary": {
            "format": binary_format,
            "arch": arch,
            "bitness": bitness,
            "endianness": _endianness(binary),
            "image_base": int(getattr(binary, "imagebase", 0) or 0),
            "entry_point": int(getattr(binary, "entrypoint", 0) or 0),
            "sections": sections,
        },
        "entry_points": {
            "required": list(REQUIRED_ENTRY_POINTS),
            "found": found,
            "missing": missing,
            "all_present": not missing,
            "signatures": {
                name: ENTRY_POINTS[name].prototype for name in REQUIRED_ENTRY_POINTS
            },
        },
        "exports": [export.to_dict() for export in exports],
        "imports": [library.to_dict() for library in imports],
        "sdk": {
            "xplm_linked": bool(sdk_libraries),
            "libraries": sdk_libraries,
            "imported_xplm_functions": xplm_imports,
        },
        "strings": string_data,
        "warnings": warnings,
    }


def inspect_plugin(
    plugin_path: str | Path,
    out_dir: str | Path | None = None,
) -> InspectResult:
    """Inspect a plugin and write ``manifest.json``.

    ``out_dir`` defaults to ``./<plugin-stem>-forge``. The directory becomes the
    project directory used by later pipeline stages.
    """

    source = Path(plugin_path)
    binary = parse_binary(source)
    binary_format = _binary_format(binary)
    arch = _normalize_arch(binary, binary_format)
    bitness = _bitness(binary, arch)
    platform, artifact = _platform(binary_format)

    warnings: list[str] = []
    if source.suffix.lower() != ".xpl":
        warnings.append(
            f"File name {source.name!r} does not end in .xpl. X-Plane expects win.xpl, mac.xpl or lin.xpl."
        )
    if binary_format == "unknown":
        warnings.append("The binary format could not be identified as PE, Mach-O or ELF.")
    if arch == "unknown":
        warnings.append("The target architecture could not be identified.")
    if bitness != 64:
        warnings.append(
            f"The binary targets {bitness}-bit {arch}. Modern X-Plane (11/12) plugins must be 64-bit."
        )

    exports = _collect_exports(binary, binary_format)
    imports = _collect_imports(binary, binary_format)
    export_names = {export.name for export in exports}
    missing_entries = [name for name in REQUIRED_ENTRY_POINTS if name not in export_names]
    if missing_entries:
        warnings.append(
            "Missing required XPlugin entry point(s): " + ", ".join(missing_entries)
        )
    sdk_libraries = _sdk_libraries(imports)
    if not sdk_libraries:
        warnings.append(
            "No XPLM_64/XPWidgets_64 import library was found. Check that the plugin links the X-Plane SDK."
        )

    _per_section, flat = _collect_strings(binary)
    string_data = _categorize_strings(flat)

    sections = []
    for section in list(getattr(binary, "sections", []) or []):
        sections.append(
            {
                "name": _section_name(section),
                "size": int(getattr(section, "size", 0) or 0),
                "virtual_address": int(getattr(section, "virtual_address", 0) or 0),
                "offset": _section_file_offset(section),
            }
        )

    # Keep the raw per-section table out of the manifest by default; it can be
    # large and the classified view is what the pipeline consumes.
    manifest = _build_manifest(
        plugin_path=source.resolve(),
        binary=binary,
        binary_format=binary_format,
        platform=platform,
        artifact=artifact,
        arch=arch,
        bitness=bitness,
        exports=exports,
        imports=imports,
        string_data=string_data,
        sections=sections,
        warnings=warnings,
    )

    if out_dir is None:
        out_dir = Path.cwd() / f"{source.stem}-forge"
    project_dir = ensure_dir(out_dir)
    manifest_path = write_json(project_dir / "manifest.json", manifest)
    return InspectResult(manifest=manifest, manifest_path=manifest_path, warnings=warnings)


def describe_binary(plugin_path: str | Path) -> dict[str, Any]:
    """Parse a binary and return its format, arch, bitness and exports.

    This is a small public wrapper used by the decoder and by build checks, so
    they do not have to repeat LIEF parsing logic.
    """

    binary = parse_binary(plugin_path)
    binary_format = _binary_format(binary)
    arch = _normalize_arch(binary, binary_format)
    return {
        "binary": binary,
        "format": binary_format,
        "arch": arch,
        "bitness": _bitness(binary, arch),
        "imagebase": int(getattr(binary, "imagebase", 0) or 0),
        "exports": _collect_exports(binary, binary_format),
    }


def quick_export_check(plugin_path: str | Path) -> dict[str, Any]:
    """Check only the required exports. Used to verify a freshly built artifact."""

    try:
        binary = parse_binary(plugin_path)
    except InvalidBinaryError as exc:
        return {"path": str(plugin_path), "error": str(exc), "found": [], "missing": list(REQUIRED_ENTRY_POINTS)}
    binary_format = _binary_format(binary)
    exports = _collect_exports(binary, binary_format)
    names = {export.name for export in exports}
    found = [name for name in REQUIRED_ENTRY_POINTS if name in names]
    missing = [name for name in REQUIRED_ENTRY_POINTS if name not in names]
    return {
        "path": str(plugin_path),
        "format": binary_format,
        "arch": _normalize_arch(binary, binary_format),
        "found": found,
        "missing": missing,
        "all_present": not missing,
    }


def load_manifest(project_dir: str | Path) -> dict[str, Any]:
    """Load ``manifest.json`` from a project directory."""

    path = Path(project_dir) / "manifest.json"
    if not path.is_file():
        raise InvalidBinaryError(
            f"manifest.json not found in {Path(project_dir)}. Run 'xpl-forge inspect <plugin.xpl> -o {project_dir}' first."
        )
    return read_json(path)
