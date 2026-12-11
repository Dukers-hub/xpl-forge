"""Dependency layers and address metadata for full reconstruction."""

from __future__ import annotations

import re
from graphlib import TopologicalSorter
from typing import Any, Iterator

ADDRESS_SYMBOL = re.compile(r"(?:(?:PTR_)*(?:DAT|LAB|FUN)_)?(?:0x)?([0-9a-f]+)", re.IGNORECASE)


def address_number(value: Any) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, str) and (match := ADDRESS_SYMBOL.fullmatch(value)):
        return int(match[1], 16)
    return None


def addressed_strings(
    manifest: dict[str, Any], symbols: dict[str, Any], image_base: Any,
) -> dict[int, str]:
    """Read Ghidra strings, using file-offset metadata as a fallback."""
    result: dict[int, str] = {}
    binary = manifest.get("binary", {})
    original_base = address_number(binary.get("image_base")) or 0
    loaded_base = address_number(image_base)
    if loaded_base is None:
        loaded_base = original_base
    by_section = manifest.get("strings", {}).get("by_section", {})
    for section in binary.get("sections", []):
        offset = address_number(section.get("offset"))
        address = address_number(section.get("virtual_address"))
        if offset is None or address is None:
            continue
        load_address = address + loaded_base
        if binary.get("format") != "PE":
            load_address -= original_base
        for entry in by_section.get(section.get("name"), []):
            file_offset = address_number(entry.get("offset"))
            value = entry.get("value")
            if file_offset is not None and file_offset >= offset and isinstance(value, str):
                result[load_address + file_offset - offset] = value
    for table in (manifest.get("strings", {}).get("by_address", {}), symbols.get("strings", {})):
        if not isinstance(table, dict):
            continue
        for key, value in table.items():
            address = address_number(key)
            if isinstance(value, dict):
                value = value.get("value")
            if address is not None and isinstance(value, str):
                result[address] = value
    return result


def dependency_layers(dependencies: dict[str, set[str]]) -> Iterator[list[str]]:
    """Yield callee-first layers, keeping mutually recursive functions together."""
    finish: list[str] = []
    visited: set[str] = set()
    reverse: dict[str, set[str]] = {name: set() for name in dependencies}
    for name, callees in dependencies.items():
        for callee in callees:
            reverse[callee].add(name)
    for root in dependencies:
        if root in visited:
            continue
        visited.add(root)
        stack = [(root, iter(dependencies[root]))]
        while stack:
            name, remaining = stack[-1]
            callee = next(remaining, None)
            if callee is None:
                finish.append(name)
                stack.pop()
            elif callee not in visited:
                visited.add(callee)
                stack.append((callee, iter(dependencies[callee])))

    components: dict[str, int] = {}
    for root in reversed(finish):
        if root in components:
            continue
        group = len(components)
        pending = [root]
        components[root] = group
        while pending:
            for caller in reverse[pending.pop()]:
                if caller not in components:
                    components[caller] = group
                    pending.append(caller)

    members: dict[int, list[str]] = {}
    for name in dependencies:
        members.setdefault(components[name], []).append(name)
    sorter: TopologicalSorter[int] = TopologicalSorter()
    for name, callees in dependencies.items():
        group = components[name]
        sorter.add(group, *(components[callee] for callee in callees if components[callee] != group))
    sorter.prepare()
    index = {name: position for position, name in enumerate(dependencies)}
    while sorter.is_active():
        ready = sorter.get_ready()
        yield sorted((name for group in ready for name in members[group]), key=index.__getitem__)
        sorter.done(*ready)
