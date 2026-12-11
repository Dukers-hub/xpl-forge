# xpl-forge

xpl-forge inspects, decompiles, reconstructs and rebuilds X-Plane `.xpl` plugins.

A `.xpl` file is a renamed native library: a PE DLL on Windows (`win.xpl`), a
Mach-O dylib on macOS (`mac.xpl`), or an ELF shared object on Linux (`lin.xpl`).
xpl-forge reads the binary, runs Ghidra, sends Ghidra pseudocode to an LLM, fixes
compiler errors in a loop, and builds a new plugin with CMake.

## Directory tree

```
xpl-forge/
├── pyproject.toml              packaging and `xpl-forge` / `xpl-forge-app`
├── requirements.txt            runtime dependencies: lief, capstone
├── build_app.py                PyInstaller helper for standalone bundles
├── README.md
├── tests/
│   └── test_server.py          FastAPI TestClient tests
└── xpl_forge/
    ├── __init__.py
    ├── __main__.py             `python -m xpl_forge`
    ├── cli.py                  argparse commands (lightweight by default)
    ├── app.py                  desktop launcher (uvicorn + pywebview)
    ├── server.py               FastAPI API and SSE log stream
    ├── inspector.py            LIEF metadata, exports, strings, manifest.json
    ├── decoder.py              Ghidra analyzeHeadless wrapper + Capstone fallback
    ├── reconstructor.py        call-graph-ordered C++17 translation and validation
    ├── compiler.py             CMake scaffold, build, repair loop, build_report.md
    ├── patcher.py              same-length string and byte patching
    ├── llm_client.py           OpenAI, Anthropic and Ollama chat clients
    ├── sdk_reference.py        XPLM entry points, signatures, header parser
    ├── util.py                 files, JSON, strings, subprocess helpers
    ├── errors.py               typed errors with actionable messages
    ├── ghidra/
    │   └── ExtractPlugin.java  Ghidra post-script
    ├── static/
    │   ├── index.html          offline desktop UI
    │   ├── app.js              vanilla JavaScript
    │   └── styles.css          dark developer theme
    └── templates/
        └── CMakeLists.txt.in   cross-platform plugin build
```

## Requirements

Python packages (`requirements.txt`):

```
lief>=0.14
capstone>=5.0
```

The tool also needs:

- **CMake 3.20 or newer** to build the reconstructed plugin.
- **A C++17 compiler.** Visual Studio Build Tools on Windows, Xcode CLT on macOS,
  GCC or Clang on Linux.
- **The X-Plane SDK 3.0 or newer.** Download it from
  <https://developer.x-plane.com/sdk/plugin-sdk-downloads/> and keep the
  `CHeaders` and `Libraries` folders.
- **Ghidra 10.x, 11.x, or 12.x** with the JDK required by your Ghidra version.
  The Java post-script exports C pseudocode using Ghidra's built-in script
  runner. Without Ghidra, the decoder uses Capstone and writes assembly only.
- Optional: an LLM provider (OpenAI, Anthropic or a local Ollama server). Without
  one, xpl-forge uses offline heuristics and marks every function for review.

## Install

```bash
python -m pip install -r requirements.txt
python -m pip install -e .
xpl-forge --version
```

The base install stays small: it does not install FastAPI, uvicorn or pywebview.
Install the desktop UI only when you need it:

```bash
python -m pip install -e ".[app]"
```

## Quick start

```bash
# 1. Inspect: write manifest.json with exports, imports and strings.
xpl-forge inspect "C:/X-Plane 12/Resources/plugins/MyPlugin/win.xpl" -o work/myplugin

# 2. Decode with Ghidra.
xpl-forge decode "C:/X-Plane 12/Resources/plugins/MyPlugin/win.xpl" \
  -o work/myplugin --ghidra-dir "C:/tools/ghidra_11.2"

# 3. Translate the decompiled functions into C++17.
xpl-forge reconstruct work/myplugin --sdk-dir "C:/X-Plane SDK"

# 4. Build and verify.
xpl-forge build work/myplugin --sdk-dir "C:/X-Plane SDK" --auto-fix-retries 3

# Or run every stage:
xpl-forge run-all "C:/X-Plane 12/Resources/plugins/MyPlugin/win.xpl" \
  --project-dir work/myplugin --ghidra-dir "C:/tools/ghidra_11.2" \
  --sdk-dir "C:/X-Plane SDK"
```

## Commands

```
xpl-forge inspect <plugin.xpl> [-o DIR]
xpl-forge decode <plugin.xpl> [-o DIR] [--ghidra-dir DIR] [--no-fallback]
xpl-forge reconstruct <project_dir> [--sdk-dir DIR] [--include-all] [--full-translate] [--single-file] [--max-functions N]
xpl-forge build <project_dir> [--sdk-dir DIR] [--auto-fix-retries N] [--generator NAME]
xpl-forge run-all <plugin.xpl> [--ghidra-dir DIR] [--sdk-dir DIR] [--project-dir DIR] [--full-translate] [--single-file]
xpl-forge patch strings <plugin.xpl> [--list] [--replace OLD=NEW] [-o OUT]
xpl-forge patch bytes <plugin.xpl> --offset 0x1234 --hex deadbeef [-o OUT]
xpl-forge gui [--browser] [--port PORT]
```

The default project directory is `<plugin-stem>-forge` in the current directory.

## Desktop app

The desktop app is an optional front end over the same modules. It adds no work
to the normal CLI path.

```bash
python -m pip install -e ".[app]"
xpl-forge gui
# or
xpl-forge-app
```

The launcher starts uvicorn on a free `127.0.0.1` port and opens a 1360 x 860
native window with pywebview. Pass `--browser` from a console to use the default
browser, or `--port 8765` to choose a port. A console launch also opens the
browser if pywebview cannot start. Closing the native window stops the local
server.

The UI has four views:

- **Inspector** shows architecture, OS, the five `XPlugin*` exports, imports,
  DataRefs and commands.
- **Pipeline & Settings** saves Ghidra, SDK and LLM settings, starts `decode`,
  `reconstruct`, `build` or `run-all`, and streams stdout, stderr and progress
  through Server-Sent Events. `build_report.md` is shown below the log.
- **Code & TODO Reviewer** puts Ghidra pseudocode beside `src/plugin.cpp`, filters
  `// TODO: MANUAL_REVIEW` functions and can repair one function with optional
  instructions.
- **Binary Patcher** searches strings and DataRefs, shows offsets and maximum byte
  lengths, counts bytes as you type, and exports a validated `*.patched.xpl`.

Desktop settings, including API keys entered in the app, are stored in
`~/.xpl-forge/config.json`. The app loads saved keys into its process
environment and masks them in Settings. Keys set through `OPENAI_API_KEY` or
`ANTHROPIC_API_KEY` also work. Keep the config file private. On Linux, it is
written with mode `0600`.

### Full translation

Choose **Translate entire codebase (no stubs, include callbacks)** in
**Pipeline & Settings**, or pass `--full-translate` to `reconstruct` or
`run-all`. This mode needs Ghidra pseudocode and a configured LLM provider.
It includes callbacks and other decoded functions outside the direct call
graph. An explicit `--max-functions` sets a limit.

Translation runs up to six requests in parallel within each dependency layer.
The output is `src/plugin.cpp`. If a function lacks a complete translation, the
run reports the function and keeps the previous source. **Single-file output**
or `--single-file` additionally writes `decompiled/pseudocode_all.c`.

### Ghidra setup

Open **Pipeline & Settings** and select **Auto-Install Ghidra**. The app
downloads the latest public GitHub release by default. To choose a different
release, paste its GitHub release page or a direct HTTPS ZIP URL in the
optional field. **Live output** shows download and extraction progress. The app
installs under `~/.xpl-forge/ghidra/` and saves the path for future runs.

Existing installs are discovered through `GHIDRA_HOME`, `PATH`, and
`C:/ghidra*` on Windows. Configure **Ghidra directory** to use a specific
local installation. The latest Ghidra releases require JDK 21 or newer. If the
Java warning appears, use its Temurin link to get JDK 21, then restart
xpl-forge so it can pick up the updated `JAVA_HOME` or `PATH`.

### X-Plane SDK setup

In **Pipeline & Settings**, select **Auto-Install SDK** to download the latest
official X-Plane SDK, or paste a direct HTTPS ZIP link in **SDK ZIP URL**.
**Live output** shows progress. The app installs the SDK under
`~/.xpl-forge/sdk/` and fills in **X-Plane SDK directory** when it finishes.

With no path entered, xpl-forge checks saved settings, the managed SDK folder,
and common local SDK directories. The CLI uses the same discovery and also
accepts `--sdk-dir` and `XPLANE_SDK_DIR`.

### Standalone executable

Run these commands from the repository root on the target operating system:

```bash
python -m pip install -e ".[app,build]"
python build_app.py
```

| Platform | Launch the build |
| --- | --- |
| Windows | Double-click `dist/xpl-forge.exe`. It opens without a console window. |
| macOS | Open `dist/xpl-forge.app` in Finder. |
| Linux | Run `./dist/xpl-forge` from a graphical session. |

The build includes Python, the UI, the CMake template, the Ghidra post-script,
and the Python runtime dependencies. The native window uses the system
webview. On Windows, install Microsoft Edge WebView2 Runtime if it is missing.
The Ghidra distribution is installed separately through **Auto-Install Ghidra**.
CMake, a C++ toolchain, and the X-Plane SDK are needed to build plugins.

Pass `--onedir` to build an executable alongside a support directory. Keep
that directory together when moving or sharing it. Pass `--console` for
startup diagnostics or to use `--browser` from a terminal.

### Tests

```bash
python -m pip install -e ".[app,dev]"
python -m pytest -q
```

The tests use FastAPI `TestClient` and a small compiled plugin fixture. They skip
the binary tests when no C compiler is available.

## SDK versions and platform builds

The generated `CMakeLists.txt` defines the cumulative X-Plane 12 API macros
`XPLM200`, `XPLM210`, `XPLM300`, `XPLM301`, `XPLM303`, `XPLM400`, `XPLM411`,
`XPLM420` and `XPLM430`. It also defines the platform macro `IBM=1` on Windows,
`APL=1` on macOS and `LIN=1` on Linux. These definitions tell the SDK headers
which API level and calling convention to use.

Platform details:

- **Windows:** links `XPLM_64.lib` and `XPWidgets_64.lib` when the SDK provides
them, and writes `win.xpl`.
- **macOS:** builds Universal2 by default with
`CMAKE_OSX_ARCHITECTURES=x86_64;arm64`, so one `mac.xpl` runs on Intel and Apple
Silicon. Pass `-DCMAKE_OSX_ARCHITECTURES=arm64` (or `x86_64`) to build one
architecture. The plugin links `XPLM.framework` when it is found. If the SDK has
no framework library, or with `-DXPL_FORGE_MACOS_DYNAMIC_LOOKUP=ON`, the link
uses `-undefined dynamic_lookup` and X-Plane resolves XPLM symbols at load time.
- **Linux:** passes `-Wl,--allow-shlib-undefined`, so the link succeeds while
XPLM symbols stay unresolved until X-Plane loads the plugin. The output is
`lin.xpl`, with no `lib` prefix and no `.so` suffix.

## Output layout

```
<project_dir>/
├── manifest.json               inspector findings
├── decompiled/
│   ├── callgraph.json          functions, call edges, entry-point order
│   ├── symbols.json            address map and external functions
│   ├── decode_index.json       backend and warnings
│   ├── ghidra.log              Ghidra command and output (when used)
│   └── pseudocode/             .c pseudocode or .asm fallback
├── src/plugin.cpp              reconstructed C++17
├── reconstruction_report.json  per-function status and TODO counts
├── CMakeLists.txt              generated build file
├── build_report.md             status, artifact, diagnostics, remaining TODOs
└── build/                      CMake build tree and win.xpl / mac.xpl / lin.xpl
```

## LLM configuration

Set the provider explicitly, or let xpl-forge choose from the available key:

| Variable | Values |
| --- | --- |
| `XPL_FORGE_LLM_PROVIDER` | `openai`, `anthropic`, `ollama`, `none` |
| `XPL_FORGE_MODEL` | Provider model name |
| `OPENAI_API_KEY` | OpenAI key |
| `OPENAI_BASE_URL` | Optional OpenAI-compatible endpoint |
| `ANTHROPIC_API_KEY` | Anthropic key |
| `ANTHROPIC_BASE_URL` | Optional Anthropic endpoint |
| `XPL_FORGE_OLLAMA_URL` | Default `http://127.0.0.1:11434` |
| `OLLAMA_HOST` | Standard Ollama host, used when `XPL_FORGE_OLLAMA_URL` is not set |
| `XPL_FORGE_LLM_TIMEOUT` | Request timeout in seconds |
| `XPL_FORGE_OLLAMA_TIMEOUT` | Ollama-only timeout in seconds (default 600) |

Examples:

```bash
XPL_FORGE_LLM_PROVIDER=openai OPENAI_API_KEY=... XPL_FORGE_MODEL=gpt-4o-mini xpl-forge reconstruct work/myplugin
XPL_FORGE_LLM_PROVIDER=ollama XPL_FORGE_MODEL=qwen2.5-coder:7b xpl-forge reconstruct work/myplugin
```

If no provider is configured, reconstruction still runs with offline heuristics.
It replaces Ghidra types, infers some local types from XPLM return types, and
marks every function with `// TODO: MANUAL_REVIEW`.

## Reconstruction rules

- Functions are translated in dependency order (callees before callers).
- The five entry points keep their exact `extern "C" PLUGIN_API` signatures.
- Internal functions are `static` and hidden.
- Ghidra artifacts (`undefined8`, `CONCAT44`, `DAT_...`, `param_N`) are replaced
  with C++17 types or helper calls, or the function becomes a stub.
- Anything uncertain gets a `// TODO: MANUAL_REVIEW` comment with the reason.
- A compiler error is mapped to the generated function by its marker block. With
  an LLM configured, the failing function is sent back for repair (up to
  `--auto-fix-retries`).

Read `build_report.md` before you load a reconstructed plugin in X-Plane.

## Binary patching (bonus)

`patcher.py` changes strings or bytes without decompilation. Replacements are
NUL-padded and must not grow the string. The output is a new file by default and
is re-parsed before it is accepted.

```bash
# List DataRefs and commands with their file offsets.
xpl-forge patch strings win.xpl --contains sim/ --limit 50

# Replace a DataRef name (same length or shorter).
xpl-forge patch strings win.xpl --replace sim/old/name=sim/new/name -o win.patched.xpl

# Overwrite bytes (for example a version check branch).
xpl-forge patch bytes win.xpl --offset 0x1a40 --hex 90909090 --expect-hex 0f85 -o win.patched.xpl
```

`--force` allows a longer string, but it overwrites adjacent bytes. Use it only
when you know the layout.

## Limits

- Ghidra pseudocode is not source code. The result is an approximation.
- Ghidra itself must support the binary format and processor.
- The LLM sees decompiled code and strings. Do not use a remote provider when
  the plugin contains confidential code.
- C++ reconstruction of optimized code can produce wrong types or lost
  structure. The TODO markers point to the risky places.
- Use xpl-forge only on plugins that you have the right to inspect and rebuild.

## Troubleshooting

- `CMake was not found`: install CMake and reopen the terminal, or set `CMAKE_EXE`.
- `No XPLM headers found`: pass the SDK root that contains `CHeaders/XPLM/XPLMPlugin.h`.
- `Ghidra analyzeHeadless was not found`: use **Auto-Install Ghidra** in the
  desktop app, pass `--ghidra-dir`, or set `GHIDRA_HOME`.
- Ghidra script errors: check the last 40 lines shown in the error or open
  `decompiled/ghidra.log` for the full output.
- `No LLM provider is configured`: set a provider, or accept offline heuristics.
- Link errors with `XPLM_64.lib` / `XPLM.framework` / `libXPLM_64.so`: check that
  the SDK is the 64-bit X-Plane 12 SDK, that `--sdk-dir` points at the SDK root
  (the folder that contains `CHeaders` and `Libraries`), and that the CMake
  generator matches the compiler. On Windows, use a Visual Studio generator with
  the MSVC SDK libraries. On Linux, unresolved XPLM symbols are allowed at link
  time. On macOS, missing frameworks fall back to `-undefined dynamic_lookup`.
  Use `--generator Ninja` when the default generator cannot find the compiler.
