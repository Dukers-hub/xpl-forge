"""Quick binary patching for DataRefs, commands and raw bytes.

This is the bonus mode that skips decompilation entirely. String replacements
never grow a string: the new value must be the same length or shorter and is
padded with NUL bytes. Growing a string would overwrite whatever follows it in
the binary, so it is refused unless the caller explicitly forces it.
Every patch is written to a new file by default and the result is re-parsed to
confirm that it is still a valid PE, Mach-O or ELF image.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .errors import PatchError
from .inspector import parse_binary, quick_export_check
from .util import printable_strings, sha256_file

_SKIP_SECTIONS = (".debug", ".rela", ".symtab", ".strtab", ".pdata", ".xdata", ".eh_frame", "__debug", "__rela")


@dataclass
class FoundString:
    """A printable string found in a section."""

    value: str
    section: str
    offset: int
    length: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "section": self.section,
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:x}",
            "length": self.length,
        }


@dataclass
class PatchResult:
    """Result of a binary patch."""

    source: Path
    target: Path
    changed: int
    warnings: list[str] = field(default_factory=list)
    export_check: dict[str, Any] | None = None
    sha256_before: str = ""
    sha256_after: str = ""


def _load(path: Path) -> Any:
    return parse_binary(path)


def _section_name(section: Any) -> str:
    return str(getattr(section, "name", "") or "")


def _section_bytes(section: Any) -> bytes:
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


def _section_offset(section: Any) -> int | None:
    for attribute in ("offset", "file_offset", "fileoffset"):
        value = getattr(section, attribute, None)
        if isinstance(value, int):
            return value
    return None


def _sections(binary: Any) -> Iterable[tuple[str, int, bytes]]:
    for section in getattr(binary, "sections", []) or []:
        name = _section_name(section)
        if not name or name.startswith(_SKIP_SECTIONS):
            continue
        data = _section_bytes(section)
        offset = _section_offset(section)
        if data and offset is not None:
            yield name, offset, data


def list_strings(
    plugin_path: str | Path,
    min_length: int = 4,
    contains: str | None = None,
    limit: int | None = None,
) -> list[FoundString]:
    """List ASCII strings with their file offsets."""

    source = Path(plugin_path)
    binary = _load(source)
    results: list[FoundString] = []
    seen: set[tuple[int, str]] = set()
    for section_name, section_offset, data in _sections(binary):
        for offset, text in printable_strings(data, min_length=min_length):
            if not text.isascii():
                continue
            if contains and contains.lower() not in text.lower():
                continue
            key = (section_offset + offset, text)
            if key in seen:
                continue
            seen.add(key)
            results.append(
                FoundString(
                    value=text,
                    section=section_name,
                    offset=section_offset + offset,
                    length=len(text),
                )
            )
    results.sort(key=lambda item: item.offset)
    if limit is not None:
        return results[:limit]
    return results


def _find_occurrences(plugin_path: Path, needle: bytes) -> list[tuple[int, str, bytes]]:
    """Return ``(file_offset, section, section_data)`` for every match."""

    binary = _load(plugin_path)
    matches: list[tuple[int, str, bytes]] = []
    for section_name, section_offset, data in _sections(binary):
        start = 0
        while True:
            index = data.find(needle, start)
            if index == -1:
                break
            matches.append((section_offset + index, section_name, data))
            start = index + 1
    return matches


def _prepare_output(source: Path, out: str | Path | None, in_place: bool) -> Path:
    if in_place:
        return source
    if out is not None:
        return Path(out)
    return source.with_name(f"{source.stem}.patched{source.suffix}")


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        prefix=".xplforge_patch_", dir=str(path.parent), delete=False
    )
    temp_path = Path(handle.name)
    try:
        with handle:
            handle.write(data)
        os.replace(temp_path, path)
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise


def _verify_patched(target: Path) -> dict[str, Any]:
    try:
        check = quick_export_check(target)
    except Exception as exc:
        raise PatchError(
            f"The patched file could not be re-parsed: {exc}. The original file was not changed."
        ) from exc
    if check.get("error"):
        raise PatchError(
            f"The patched file is not a valid binary: {check['error']}. The original was not changed."
        )
    return check


def replace_string(
    plugin_path: str | Path,
    old: str,
    new: str,
    out: str | Path | None = None,
    in_place: bool = False,
    allow_longer: bool = False,
) -> PatchResult:
    """Replace a string inside an existing plugin binary.

    ``old`` must be found in a data section. The new value is padded with NUL
    bytes to the original byte length. If it is longer, the call fails unless
    ``allow_longer`` is set; that mode overwrites the following bytes and is
    dangerous, so it adds a warning.
    """

    if not old:
        raise PatchError("The string to replace must not be empty.")
    if old == new:
        raise PatchError("The new string is identical to the old string.")

    source = Path(plugin_path)
    if not source.is_file():
        raise PatchError(f"Plugin file not found: {source}")
    old_bytes = old.encode("utf-8")
    new_bytes = new.encode("utf-8")
    if len(new_bytes) > len(old_bytes) and not allow_longer:
        raise PatchError(
            f"The new string is {len(new_bytes)} bytes but the old one is {len(old_bytes)} bytes. "
            "Keep the same length or shorter (it is NUL-padded); growing would overwrite the next field."
        )

    matches = _find_occurrences(source, old_bytes)
    if not matches:
        hint = _similar_strings(source, old)
        suffix = f" Similar strings: {', '.join(hint)}" if hint else ""
        raise PatchError(
            f"String {old!r} was not found in any data section of {source.name}.{suffix}"
        )

    target = _prepare_output(source, out, in_place)
    original_bytes = source.read_bytes()
    data = bytearray(original_bytes)
    warnings: list[str] = []
    if len(new_bytes) > len(old_bytes):
        warnings.append(
            "The replacement is longer than the original; adjacent bytes were overwritten. "
            "Verify the plugin carefully."
        )
    for file_offset, section_name, _section_data in matches:
        if len(new_bytes) <= len(old_bytes):
            payload = new_bytes + b"\x00" * (len(old_bytes) - len(new_bytes))
        else:
            payload = new_bytes
        end = file_offset + len(payload)
        if end > len(data):
            raise PatchError(
                f"Patch at 0x{file_offset:x} ({section_name}) would run past the end of the file."
            )
        data[file_offset:end] = payload

    before = sha256_file(source)
    _atomic_write(target, bytes(data))
    try:
        check = _verify_patched(target)
    except PatchError:
        if target == source:
            _atomic_write(source, original_bytes)
        else:
            target.unlink(missing_ok=True)
        raise
    if not check.get("all_present", False):
        missing = check.get("missing", [])
        warnings.append(
            "The patched binary no longer exports all five entry points: " + ", ".join(missing)
        )
    return PatchResult(
        source=source,
        target=target,
        changed=len(matches),
        warnings=warnings,
        export_check=check,
        sha256_before=before,
        sha256_after=sha256_file(target),
    )


def _similar_strings(source: Path, needle: str, limit: int = 5) -> list[str]:
    needle_lower = needle.lower()
    try:
        strings = list_strings(source, min_length=4, limit=5000)
    except Exception:
        return []
    scored: list[tuple[int, str]] = []
    for item in strings:
        value = item.value.lower()
        if needle_lower[:6] and needle_lower[:6] in value:
            scored.append((abs(len(item.value) - len(needle)), item.value))
    scored.sort(key=lambda pair: pair[0])
    return [value for _distance, value in scored[:limit]]


def patch_bytes(
    plugin_path: str | Path,
    offset: int,
    payload: bytes,
    out: str | Path | None = None,
    in_place: bool = False,
    expect: bytes | None = None,
) -> PatchResult:
    """Overwrite raw bytes at a file offset, optionally verifying old bytes."""

    if offset < 0:
        raise PatchError("The offset must be zero or positive.")
    if not payload:
        raise PatchError("The patch payload must not be empty.")
    source = Path(plugin_path)
    if not source.is_file():
        raise PatchError(f"Plugin file not found: {source}")

    original_bytes = source.read_bytes()
    data = bytearray(original_bytes)
    if offset + len(payload) > len(data):
        raise PatchError(
            f"Patch range 0x{offset:x}..0x{offset + len(payload):x} is outside {source.name} "
            f"({len(data)} bytes)."
        )
    if expect is not None:
        actual = bytes(data[offset : offset + len(expect)])
        if actual != expect:
            raise PatchError(
                f"Expected bytes {expect.hex()} at 0x{offset:x}, found {actual.hex()}. "
                "Check the binary version before patching."
            )

    target = _prepare_output(source, out, in_place)
    data[offset : offset + len(payload)] = payload
    before = sha256_file(source)
    _atomic_write(target, bytes(data))
    try:
        check = _verify_patched(target)
    except PatchError:
        if target == source:
            _atomic_write(source, original_bytes)
        else:
            target.unlink(missing_ok=True)
        raise
    warnings: list[str] = []
    if not check.get("all_present", True):
        warnings.append(
            "The patched binary no longer exports all five entry points: "
            + ", ".join(check.get("missing", []))
        )
    return PatchResult(
        source=source,
        target=target,
        changed=1,
        warnings=warnings,
        export_check=check,
        sha256_before=before,
        sha256_after=sha256_file(target),
    )


def parse_hex_bytes(text: str) -> bytes:
    """Parse ``deadbeef`` or ``de ad be ef`` into bytes."""

    cleaned = text.replace(" ", "").replace(":", "").replace("0x", "").replace("0X", "")
    if len(cleaned) % 2:
        raise PatchError(f"Hex payload must have an even number of digits: {text!r}")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise PatchError(f"Invalid hex payload {text!r}: {exc}") from exc


def parse_offset(text: str) -> int:
    """Parse a decimal or ``0x``-prefixed offset."""

    try:
        return int(text, 0)
    except ValueError as exc:
        raise PatchError(f"Invalid offset {text!r}: use 1234 or 0x4d2.") from exc
