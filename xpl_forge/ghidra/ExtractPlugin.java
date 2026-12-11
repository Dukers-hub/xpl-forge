// Export C pseudocode, a call graph, and symbols for the current program.
//@category XPlane

import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class ExtractPlugin extends GhidraScript {
    private static final List<String> ENTRY_POINTS = List.of(
        "XPluginStart", "XPluginStop", "XPluginEnable", "XPluginDisable", "XPluginReceiveMessage"
    );
    private static final int DECOMPILE_TIMEOUT_SECONDS = 90;

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            throw new IllegalStateException("Ghidra did not provide currentProgram to ExtractPlugin.java");
        }
        String[] args = getScriptArgs();
        if (args.length == 0) {
            printerr("[xpl-forge] error: missing output directory argument");
            return;
        }
        Path output = Paths.get(args[0]);
        Files.createDirectories(output.resolve("pseudocode"));

        FunctionManager functionManager = currentProgram.getFunctionManager();
        ReferenceManager references = currentProgram.getReferenceManager();
        Map<String, Function> entries = findEntries(currentProgram.getSymbolTable(), functionManager);
        log("entry points found: " + String.join(", ", new TreeSet<>(entries.keySet())));

        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.toggleCCode(true);
            decompiler.toggleSyntaxTree(false);
            decompiler.openProgram(currentProgram);
            List<Function> functions = orderedFunctions(functionManager, references, entries);
            log("exporting " + functions.size() + " functions");
            export(output, decompiler, references, functions, entries);
        }
        finally {
            decompiler.dispose();
        }
    }

    private Map<String, Function> findEntries(SymbolTable symbols, FunctionManager functions) {
        Map<String, Function> entries = new LinkedHashMap<>();
        for (String name : ENTRY_POINTS) {
            for (Symbol symbol : symbols.getGlobalSymbols(name)) {
                if (symbol.isExternal()) {
                    continue;
                }
                Function function = functions.getFunctionAt(symbol.getAddress());
                if (function != null) {
                    entries.put(name, function);
                    break;
                }
            }
        }
        return entries;
    }

    private Set<Function> calledFunctions(Function function, ReferenceManager references) {
        // Skip bodies without references. Otherwise let Ghidra resolve the
        // targets using the same rules as Function.getCalledFunctions in Python.
        if (!references.getReferenceSourceIterator(function.getBody(), true).hasNext()) {
            return Collections.emptySet();
        }
        return function.getCalledFunctions(monitor);
    }

    private List<Function> orderedFunctions(
            FunctionManager functions, ReferenceManager references, Map<String, Function> entries) {
        List<Function> ordered = new ArrayList<>(entries.values());
        Set<Long> seen = new HashSet<>();
        for (Function entry : ordered) {
            seen.add(offset(entry));
        }
        // The list doubles as the breadth-first queue seeded by the entry points.
        for (int index = 0; index < ordered.size(); index++) {
            for (Function target : calledFunctions(ordered.get(index), references)) {
                if (!target.isExternal() && seen.add(offset(target))) {
                    ordered.add(target);
                }
            }
        }
        List<Function> rest = new ArrayList<>();
        for (Function function : functions.getFunctions(true)) {
            if (!function.isExternal() && seen.add(offset(function))) {
                rest.add(function);
            }
        }
        rest.sort(Comparator.comparingLong(ExtractPlugin::offset));
        ordered.addAll(rest);
        return ordered;
    }

    private void export(
            Path output, DecompInterface decompiler, ReferenceManager references,
            List<Function> functions, Map<String, Function> entries) throws Exception {
        List<Map<String, Object>> records = new ArrayList<>();
        List<Map<String, String>> edges = new ArrayList<>();
        Map<String, String> addresses = new LinkedHashMap<>();
        Set<String> externals = new TreeSet<>();
        Map<String, Integer> usedNames = new HashMap<>();
        Map<Long, String> entryNames = new HashMap<>();
        Map<String, String> entryAddresses = new LinkedHashMap<>();
        for (Map.Entry<String, Function> entry : entries.entrySet()) {
            entryNames.putIfAbsent(offset(entry.getValue()), entry.getKey());
            entryAddresses.put(entry.getKey(), entry.getValue().getEntryPoint().toString());
        }

        for (int index = 0; index < functions.size(); index++) {
            monitor.checkCancelled();
            Function function = functions.get(index);
            String name = function.getName();
            String address = function.getEntryPoint().toString();
            long offset = offset(function);
            String signature = prototype(function);
            String entryName = entryNames.get(offset);
            String base = name.isEmpty() ? "unnamed" : name.replaceAll("[^0-9A-Za-z_.-]", "_");
            int count = usedNames.merge(base, 1, Integer::sum);
            String uniqueName = count == 1 ? base : base + "_" + count;

            Decompilation result = decompile(decompiler, function);
            boolean decompiled = result.code != null && !result.code.isEmpty();
            String pseudocode = "";
            if (decompiled) {
                pseudocode = String.format(Locale.ROOT, "pseudocode/%03d_%s.c", index, uniqueName);
                String header = "/*\n"
                    + " * xpl-forge decompilation\n"
                    + " * function: " + name + "\n"
                    + " * address:  " + address + "\n"
                    + " * prototype: " + signature + "\n"
                    + " * entry point: " + (entryName == null ? "no" : entryName) + "\n"
                    + " */\n\n";
                Files.writeString(output.resolve(pseudocode), header + result.code + "\n", StandardCharsets.UTF_8);
            }
            else {
                log("no pseudocode for " + name + ": " + result.error);
            }

            Set<String> callees = new LinkedHashSet<>();
            for (Function target : calledFunctions(function, references)) {
                String targetName = target.getName();
                if (!targetName.isEmpty()) {
                    callees.add(targetName);
                }
                if (target.isExternal()) {
                    externals.add(targetName);
                }
            }
            for (String callee : callees) {
                edges.add(Map.of("from", name, "to", callee));
            }

            Map<String, Object> record = new LinkedHashMap<>();
            record.put("name", name);
            record.put("address", address);
            record.put("address_value", offset);
            record.put("signature", signature);
            record.put("order", index);
            record.put("size", function.getBody() == null ? 0L : function.getBody().getNumAddresses());
            record.put("is_entry_point", entryName != null);
            record.put("entry_point_name", entryName);
            record.put("is_external", function.isExternal());
            record.put("is_thunk", function.isThunk());
            record.put("decompiled", decompiled);
            record.put("decompile_error", decompiled ? "" : result.error);
            record.put("pseudocode", pseudocode);
            record.put("callees", callees);
            records.add(record);
            addresses.put(hex(offset), name);
        }

        Map<String, Object> callgraph = new LinkedHashMap<>();
        callgraph.put("mode", "ghidra");
        callgraph.put("generated_at", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString());
        String executable = currentProgram.getExecutablePath();
        callgraph.put("binary", executable == null ? "None" : executable);
        callgraph.put("program", currentProgram.getName());
        callgraph.put("language", currentProgram.getLanguageID().toString());
        callgraph.put("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        callgraph.put("image_base", hex(currentProgram.getImageBase().getOffset()));
        callgraph.put("entry_points", new TreeSet<>(entries.keySet()));
        callgraph.put("functions", records);
        callgraph.put("edges", edges);
        writeJson(output.resolve("callgraph.json"), callgraph);

        Map<String, String> strings = new LinkedHashMap<>();
        for (Data item : currentProgram.getListing().getDefinedData(true)) {
            monitor.checkCancelled();
            if (item.getValue() instanceof String) {
                strings.put(hex(item.getAddress().getOffset()), (String) item.getValue());
            }
        }
        Map<String, String> pointers = new LinkedHashMap<>();
        for (Function function : functions) {
            ReferenceIterator incoming = references.getReferencesTo(function.getEntryPoint());
            while (incoming.hasNext()) {
                monitor.checkCancelled();
                var reference = incoming.next();
                if (reference.getReferenceType().isData()
                        && currentProgram.getListing().getDataContaining(reference.getFromAddress()) != null) {
                    pointers.put(hex(reference.getFromAddress().getOffset()), function.getName());
                }
            }
        }
        writeJson(output.resolve("symbols.json"), Map.of(
            "addresses", addresses, "external_functions", externals, "entry_points", entryAddresses,
            "strings", strings, "function_pointers", pointers
        ));
        log("done: " + records.size() + " functions, " + edges.size() + " edges");
    }

    private static long offset(Function function) {
        return function.getEntryPoint().getOffset();
    }

    private static String hex(long value) {
        return "0x" + Long.toString(value, 16);
    }

    private static String prototype(Function function) {
        try {
            return function.getPrototypeString(true, true);
        }
        catch (RuntimeException qualifiedPrototypeUnavailable) {
            try {
                return function.getPrototypeString(false, false);
            }
            catch (RuntimeException prototypeUnavailable) {
                return function.getName() + "(void)";
            }
        }
    }

    private static final class Decompilation {
        private final String code;
        private final String error;

        private Decompilation(String code, String error) {
            this.code = code;
            this.error = error;
        }
    }

    private Decompilation decompile(DecompInterface decompiler, Function function) {
        DecompileResults result;
        try {
            result = decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_SECONDS, monitor);
        }
        catch (RuntimeException exception) {
            return new Decompilation(null, "decompiler exception: " + exception.getMessage());
        }
        if (result == null) {
            return new Decompilation(null, "decompiler returned no result");
        }
        if (!result.decompileCompleted()) {
            return new Decompilation(null, result.getErrorMessage());
        }
        DecompiledFunction decompiled = result.getDecompiledFunction();
        if (decompiled == null) {
            return new Decompilation(null, "no decompiled function");
        }
        try {
            return new Decompilation(decompiled.getC(), "");
        }
        catch (RuntimeException exception) {
            return new Decompilation(null, "could not read C text: " + exception.getMessage());
        }
    }

    private void log(String message) {
        println("[xpl-forge] " + message);
    }

    private static void writeJson(Path path, Object value) throws IOException {
        try (Writer output = Files.newBufferedWriter(path, StandardCharsets.UTF_8)) {
            writeJsonValue(output, value);
            output.write('\n');
        }
    }

    private static void writeJsonValue(Writer output, Object value) throws IOException {
        if (value instanceof Map<?, ?>) {
            output.write('{');
            String separator = "";
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                output.write(separator);
                writeJsonString(output, (String) entry.getKey());
                output.write(':');
                writeJsonValue(output, entry.getValue());
                separator = ",";
            }
            output.write('}');
        }
        else if (value instanceof Collection<?>) {
            output.write('[');
            String separator = "";
            for (Object item : (Collection<?>) value) {
                output.write(separator);
                writeJsonValue(output, item);
                separator = ",";
            }
            output.write(']');
        }
        else if (value instanceof String) {
            writeJsonString(output, (String) value);
        }
        else {
            // The remaining schema values are booleans, integers, and null.
            output.write(String.valueOf(value));
        }
    }

    private static void writeJsonString(Writer output, String value) throws IOException {
        output.write('"');
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character == '"' || character == '\\') {
                output.write('\\');
                output.write(character);
            }
            else if (character < 0x20 || character > 0x7e) {
                output.write(String.format(Locale.ROOT, "\\u%04x", (int) character));
            }
            else {
                output.write(character);
            }
        }
        output.write('"');
    }
}
