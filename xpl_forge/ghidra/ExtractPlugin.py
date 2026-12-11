# ExtractPlugin.py
# @category XPlane
# @runtime Jython
#
# xpl-forge Ghidra post-script.
#
# Exports, for the current program:
#   <out>/pseudocode/NNN_<name>.c   decompiled C for every function
#   <out>/callgraph.json            functions, call edges, entry-point order
#   <out>/symbols.json              address -> name map and external functions
#
# Usage (the decoder adds these arguments):
#   analyzeHeadless <proj> <name> -import <file> -scriptPath <dir> \
#       -postScript ExtractPlugin.py <out_dir>
#
# Compatibility notes:
# - Python 2.7 / Jython syntax only. No f-strings, type hints or pathlib.
# - File I/O uses codecs.open with UTF-8 so Windows code pages cannot corrupt
#   pseudocode or JSON.
# - Ghidra injects `currentProgram` and `getScriptArgs()`. PyGhidra provides the
#   same script globals.

from __future__ import print_function

import codecs
import json
import os
import re

from java.text import SimpleDateFormat
from java.util import Date, TimeZone

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

ENTRY_POINTS = [
    "XPluginStart",
    "XPluginStop",
    "XPluginEnable",
    "XPluginDisable",
    "XPluginReceiveMessage",
]

SAFE_NAME_RE = re.compile(r"[^0-9A-Za-z_.\-]")
DECOMPILE_TIMEOUT_SECONDS = 90


def log(message):
    print("[xpl-forge] %s" % message)


def current_script_program():
    """Return the program Ghidra passed to this script.

    Jython and PyGhidra expose the script object differently, so look in the
    script globals first and fall back to the script object itself.
    """

    program = globals().get("currentProgram")
    if program is not None:
        return program
    getter = globals().get("getCurrentProgram")
    if getter is not None:
        return getter()
    script = globals().get("self")
    if script is not None and hasattr(script, "getCurrentProgram"):
        return script.getCurrentProgram()
    raise RuntimeError("Ghidra did not provide currentProgram to ExtractPlugin.py")


def script_arguments():
    """Return the post-script arguments, or an empty list."""

    getter = globals().get("getScriptArgs")
    if getter is not None:
        return getter()
    script = globals().get("self")
    if script is not None and hasattr(script, "getScriptArgs"):
        return script.getScriptArgs()
    return []


def safe_name(name):
    cleaned = SAFE_NAME_RE.sub("_", name or "unnamed")
    return cleaned or "unnamed"


def address_of(function):
    try:
        return function.getEntryPoint().getOffset()
    except Exception:
        return 0


def address_text(function):
    try:
        return str(function.getEntryPoint())
    except Exception:
        return "0x0"


def prototype_of(function):
    try:
        return function.getPrototypeString(True, True)
    except Exception:
        try:
            return function.getPrototypeString(False, False)
        except Exception:
            return "%s(void)" % function.getName()


def is_external(function):
    try:
        return function.isExternal()
    except Exception:
        return False


def is_thunk(function):
    try:
        return function.isThunk()
    except Exception:
        return False


def callees_of(function, monitor):
    names = []
    try:
        called = function.getCalledFunctions(monitor)
    except Exception:
        called = []
    for target in called:
        name = target.getName()
        if name and name not in names:
            names.append(name)
    return names


def find_entry_functions(program):
    """Map required entry point names to Ghidra functions."""

    found = {}
    symbol_table = program.getSymbolTable()
    function_manager = program.getFunctionManager()
    for name in ENTRY_POINTS:
        try:
            symbols = symbol_table.getGlobalSymbols(name)
        except Exception:
            symbols = []
        for symbol in symbols:
            if is_external(symbol):
                continue
            function = function_manager.getFunctionAt(symbol.getAddress())
            if function is not None:
                found[name] = function
                break
    return found


def ordered_functions(program, entries, monitor):
    """Breadth-first order from the entry points, then address order."""

    ordered = []
    seen = set()
    queue = []
    for name in ENTRY_POINTS:
        function = entries.get(name)
        if function is not None:
            queue.append(function)
            seen.add(address_of(function))

    index = 0
    while index < len(queue):
        function = queue[index]
        index += 1
        ordered.append(function)
        try:
            called = function.getCalledFunctions(monitor)
        except Exception:
            called = []
        for target in called:
            key = address_of(target)
            if is_external(target) or key in seen:
                continue
            seen.add(key)
            queue.append(target)

    rest = []
    function_manager = program.getFunctionManager()
    try:
        iterator = function_manager.getFunctions(True)
        for function in iterator:
            if is_external(function):
                continue
            key = address_of(function)
            if key in seen:
                continue
            seen.add(key)
            rest.append(function)
    except Exception as exc:
        log("could not iterate all functions: %s" % exc)

    rest.sort(key=address_of)
    return ordered + rest


def decompile(interface, function, monitor):
    try:
        result = interface.decompileFunction(function, DECOMPILE_TIMEOUT_SECONDS, monitor)
    except Exception as exc:
        return None, "decompiler exception: %s" % exc
    if result is None:
        return None, "decompiler returned no result"
    try:
        if not result.decompileCompleted():
            return None, result.getErrorMessage()
    except Exception:
        pass
    try:
        decompiled = result.getDecompiledFunction()
    except Exception:
        decompiled = None
    if decompiled is None:
        return None, "no decompiled function"
    try:
        return decompiled.getC(), ""
    except Exception as exc:
        return None, "could not read C text: %s" % exc


def write_utf8(path, text):
    with codecs.open(path, "w", "utf-8") as handle:
        handle.write(text)


def write_json(path, data):
    payload = json.dumps(data, indent=2, ensure_ascii=True)
    with codecs.open(path, "w", "utf-8") as handle:
        handle.write(payload)
        handle.write("\n")


def generate_timestamp():
    try:
        date_format = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'")
        date_format.setTimeZone(TimeZone.getTimeZone("UTC"))
        return date_format.format(Date())
    except Exception:
        return ""


def main():
    program = current_script_program()
    args = script_arguments()
    if not args:
        log("error: missing output directory argument")
        return
    out_dir = args[0]
    pseudo_dir = os.path.join(out_dir, "pseudocode")
    if not os.path.isdir(pseudo_dir):
        os.makedirs(pseudo_dir)

    monitor = ConsoleTaskMonitor()
    entries = find_entry_functions(program)
    log("entry points found: %s" % ", ".join(sorted(entries.keys())))

    interface = DecompInterface()
    interface.toggleCCode(True)
    interface.toggleSyntaxTree(False)
    try:
        interface.openProgram(program)
    except Exception as exc:
        log("error: could not open program in decompiler: %s" % exc)
        return

    functions = ordered_functions(program, entries, monitor)
    log("exporting %d functions" % len(functions))

    records = []
    edges = []
    addresses = {}
    externals = set()
    used_names = {}

    for index, function in enumerate(functions):
        name = function.getName()
        base = safe_name(name)
        if base in used_names:
            used_names[base] += 1
            base = "%s_%d" % (base, used_names[base])
        else:
            used_names[base] = 1

        entry_name = None
        for candidate in ENTRY_POINTS:
            entry_function = entries.get(candidate)
            if entry_function is not None and address_of(entry_function) == address_of(function):
                entry_name = candidate
                break

        c_text, error = decompile(interface, function, monitor)
        pseudo_path = ""
        if c_text:
            filename = "%03d_%s.c" % (index, base)
            pseudo_path = "pseudocode/" + filename
            header = (
                "/*\n"
                " * xpl-forge decompilation\n"
                " * function: %s\n"
                " * address:  %s\n"
                " * prototype: %s\n"
                " * entry point: %s\n"
                " */\n\n"
                % (name, address_text(function), prototype_of(function), entry_name or "no")
            )
            write_utf8(os.path.join(pseudo_dir, filename), header + c_text + "\n")
        else:
            log("no pseudocode for %s: %s" % (name, error))

        record = {
            "name": name,
            "address": address_text(function),
            "address_value": address_of(function),
            "signature": prototype_of(function),
            "order": index,
            "size": int(function.getBody().getNumAddresses()) if function.getBody() is not None else 0,
            "is_entry_point": entry_name is not None,
            "entry_point_name": entry_name,
            "is_external": is_external(function),
            "is_thunk": is_thunk(function),
            "decompiled": bool(c_text),
            "decompile_error": error if not c_text else "",
            "pseudocode": pseudo_path,
            "callees": callees_of(function, monitor),
        }
        records.append(record)
        addresses["0x%x" % address_of(function)] = name

        for callee in record["callees"]:
            edges.append({"from": name, "to": callee})

        try:
            for callee_function in function.getCalledFunctions(monitor):
                if is_external(callee_function):
                    externals.add(callee_function.getName())
        except Exception:
            pass

    try:
        compiler_id = str(program.getCompilerSpec().getCompilerSpecID())
    except Exception:
        compiler_id = ""

    callgraph = {
        "mode": "ghidra",
        "generated_at": generate_timestamp(),
        "binary": str(program.getExecutablePath()),
        "program": program.getName(),
        "language": str(program.getLanguageID()),
        "compiler": compiler_id,
        "image_base": "0x%x" % program.getImageBase().getOffset(),
        "entry_points": sorted(entries.keys()),
        "functions": records,
        "edges": edges,
    }
    write_json(os.path.join(out_dir, "callgraph.json"), callgraph)

    entry_points = {}
    for name, function in entries.items():
        entry_points[name] = address_text(function)
    symbols = {
        "addresses": addresses,
        "external_functions": sorted(externals),
        "entry_points": entry_points,
    }
    write_json(os.path.join(out_dir, "symbols.json"), symbols)

    log("done: %d functions, %d edges" % (len(records), len(edges)))


main()
