(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const state = {
    pluginPath: "",
    projectDir: "",
    upload: null,
    manifest: null,
    files: null,
    settings: null,
    patchItems: [],
    job: null,
    logSource: null,
    selectedFunction: null,
  };

  let toastTimer = null;
  let estimateTimer = null;

  function scheduleEstimate() {
    clearTimeout(estimateTimer);
    estimateTimer = setTimeout(() => {
      refreshEstimate().catch(() => {});
    }, 400);
  }

  document.addEventListener("DOMContentLoaded", init);

  function init() {
    loadWorkspace();
    bindTabs();
    bindWorkspace();
    bindInspector();
    bindPipeline();
    bindCode();
    bindPatcher();
    connectLogs();
    loadSettings().catch(() => {});
    if (state.projectDir) refreshEstimate().catch(() => {});
  }

  // -----------------------------------------------------------------------
  // Helpers
  // -----------------------------------------------------------------------

  async function api(path, options = {}) {
    const opts = { ...options };
    if (opts.body && typeof opts.body !== "string") {
      opts.body = JSON.stringify(opts.body);
    }
    if (opts.body) {
      opts.headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    }
    const response = await fetch(path, opts);
    const text = await response.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { detail: text };
      }
    }
    if (!response.ok) {
      const detail = (data && (data.detail || data.error)) || `${response.status} ${response.statusText}`;
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }
    return data;
  }

  function toast(message, kind = "info") {
    const el = $("#toast");
    el.textContent = message;
    el.className = `toast ${kind}`;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      el.hidden = true;
    }, 5200);
  }

  function formatBytes(value) {
    const number = Number(value) || 0;
    if (number < 1024) return `${number} B`;
    if (number < 1024 * 1024) return `${(number / 1024).toFixed(1)} KB`;
    return `${(number / (1024 * 1024)).toFixed(2)} MB`;
  }

  function baseName(path) {
    return String(path || "").split(/[\\/]/).pop() || "";
  }

  function updateWorkspaceNote() {
    const note = $("#workspace-note");
    if (state.upload) {
      note.textContent = `Upload ready: ${state.upload.name} (run Inspect to save it)`;
    } else if (state.projectDir) {
      note.textContent = state.projectDir;
    } else {
      note.textContent = "No project loaded";
    }
  }

  function loadWorkspace() {
    state.pluginPath = localStorage.getItem("xpl-forge.plugin") || "";
    state.projectDir = localStorage.getItem("xpl-forge.project") || "";
    $("#plugin-path").value = state.pluginPath;
    $("#project-dir").value = state.projectDir;
    updateWorkspaceNote();
  }

  function setPluginPath(path) {
    state.upload = null;
    state.pluginPath = String(path || "").trim();
    $("#plugin-path").value = state.pluginPath;
    localStorage.setItem("xpl-forge.plugin", state.pluginPath);
    updateWorkspaceNote();
  }

  function setProjectDir(path) {
    state.projectDir = String(path || "").trim();
    $("#project-dir").value = state.projectDir;
    localStorage.setItem("xpl-forge.project", state.projectDir);
    updateWorkspaceNote();
  }

  function pluginPathForApi() {
    if (state.upload) {
      throw new Error("Run Inspect first to save the uploaded file.");
    }
    const path = state.pluginPath.trim();
    if (!path) {
      throw new Error("Pick a plugin first.");
    }
    return path;
  }

  function projectDirForApi() {
    const path = state.projectDir.trim();
    if (!path) {
      throw new Error("Pick a project directory first.");
    }
    return path;
  }

  function readBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || "");
        resolve(result.includes(",") ? result.split(",", 2)[1] : result);
      };
      reader.onerror = () => reject(reader.error || new Error("Could not read the file."));
      reader.readAsDataURL(file);
    });
  }

  // -----------------------------------------------------------------------
  // Tabs and workspace
  // -----------------------------------------------------------------------

  function bindTabs() {
    $$(".tab").forEach((button) => {
      button.addEventListener("click", () => {
        $$(".tab").forEach((item) => item.classList.remove("active"));
        button.classList.add("active");
        $$(".view").forEach((view) => view.classList.remove("active"));
        const view = $(`#view-${button.dataset.view}`);
        if (view) view.classList.add("active");
      });
    });
  }

  function bindWorkspace() {
    $("#plugin-path").addEventListener("input", (event) => {
      state.upload = null;
      state.pluginPath = event.target.value;
      localStorage.setItem("xpl-forge.plugin", state.pluginPath);
      updateWorkspaceNote();
    });
    $("#project-dir").addEventListener("input", (event) => {
      state.projectDir = event.target.value;
      localStorage.setItem("xpl-forge.project", state.projectDir);
      updateWorkspaceNote();
      scheduleEstimate();
    });
    $("#pick-plugin").addEventListener("click", pickPlugin);
    $("#pick-project").addEventListener("click", pickProject);
    $("#file-input").addEventListener("change", async (event) => {
      const file = event.target.files && event.target.files[0];
      event.target.value = "";
      if (!file) return;
      if (!file.name.toLowerCase().endsWith(".xpl")) {
        toast("Choose a file that ends in .xpl.", "warn");
        return;
      }
      try {
        const base64 = await readBase64(file);
        state.upload = { name: file.name, base64 };
        state.pluginPath = file.name;
        $("#plugin-path").value = file.name;
        updateWorkspaceNote();
      } catch (error) {
        toast(error.message, "error");
      }
    });
  }

  async function pickPlugin() {
    try {
      const bridge = window.pywebview && window.pywebview.api;
      if (bridge && typeof bridge.pick_file === "function") {
        const path = await bridge.pick_file();
        if (path) setPluginPath(path);
        return;
      }
    } catch (error) {
      toast(error.message || String(error), "error");
      return;
    }
    $("#file-input").click();
  }

  async function pickProject() {
    try {
      const bridge = window.pywebview && window.pywebview.api;
      if (bridge && typeof bridge.pick_directory === "function") {
        const path = await bridge.pick_directory();
        if (path) setProjectDir(path);
        return;
      }
    } catch (error) {
      toast(error.message || String(error), "error");
      return;
    }
    const path = window.prompt("Project directory", state.projectDir || "");
    if (path !== null) setProjectDir(path);
  }

  // -----------------------------------------------------------------------
  // Inspector
  // -----------------------------------------------------------------------

  function bindInspector() {
    $("#inspect-button").addEventListener("click", runInspect);
  }

  async function runInspect() {
    const button = $("#inspect-button");
    button.disabled = true;
    try {
      const body = { project_dir: state.projectDir.trim() || undefined };
      if (state.upload) {
        body.file_name = state.upload.name;
        body.content_base64 = state.upload.base64;
      } else {
        body.path = pluginPathForApi();
      }
      const data = await api("/api/inspect", { method: "POST", body });
      state.manifest = data.manifest;
      state.upload = null;
      setPluginPath(data.manifest.plugin.path);
      setProjectDir(data.project_dir);
      renderInspector(data.manifest);
      refreshEstimate().catch(() => {});
      toast("Inspection complete.");
    } catch (error) {
      toast(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  function renderInspector(manifest) {
    const binary = manifest.binary || {};
    const plugin = manifest.plugin || {};
    const entries = manifest.entry_points || {};
    const summary = [
      ["Format", `${binary.format || "?"} ${binary.bitness || "?"}-bit`],
      ["Architecture", binary.arch || "?"],
      ["Endianness", binary.endianness || "?"],
      ["Platform", plugin.platform || "?"],
      ["Artifact", plugin.suggested_artifact || "?"],
      ["Size", plugin.size_human || formatBytes(plugin.size)],
      ["SHA-256", String(plugin.sha256 || "").slice(0, 16) || "?"],
    ];
    const grid = $("#inspect-summary");
    grid.replaceChildren();
    for (const [label, value] of summary) {
      const card = document.createElement("div");
      card.className = "summary-card";
      const labelEl = document.createElement("div");
      labelEl.className = "label";
      labelEl.textContent = label;
      const valueEl = document.createElement("div");
      valueEl.className = "value";
      valueEl.textContent = value;
      card.append(labelEl, valueEl);
      grid.append(card);
    }

    const badgeRow = $("#entry-badges");
    badgeRow.replaceChildren();
    const required = entries.required || [];
    const found = new Set(entries.found || []);
    for (const name of required) {
      const badge = document.createElement("span");
      badge.className = `badge ${found.has(name) ? "ok" : "missing"}`;
      badge.textContent = name;
      badgeRow.append(badge);
    }

    const importsBody = $("#imports-body");
    importsBody.replaceChildren();
    const imports = Array.isArray(manifest.imports) ? manifest.imports : [];
    if (!imports.length) {
      importsBody.append(emptyRow(3, "No imported libraries."));
    }
    for (const library of imports) {
      const row = document.createElement("tr");
      const name = document.createElement("td");
      name.className = "mono";
      name.textContent = library.library || "?";
      const count = document.createElement("td");
      count.textContent = String((library.symbols || []).length);
      const examples = document.createElement("td");
      examples.className = "mono muted";
      examples.textContent = (library.symbols || []).slice(0, 6).join(", ") || "—";
      row.append(name, count, examples);
      importsBody.append(row);
    }

    renderStringList($("#datarefs-list"), (manifest.strings || {}).datarefs);
    renderStringList($("#commands-list"), (manifest.strings || {}).commands);

    const warningList = $("#inspect-warnings");
    warningList.replaceChildren();
    const warnings = Array.isArray(manifest.warnings) ? manifest.warnings : [];
    if (!warnings.length) {
      const item = document.createElement("li");
      item.className = "muted";
      item.textContent = "No warnings.";
      warningList.append(item);
    } else {
      for (const warning of warnings) {
        const item = document.createElement("li");
        item.textContent = warning;
        warningList.append(item);
      }
    }
  }

  function emptyRow(columns, text) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = columns;
    cell.className = "muted";
    cell.textContent = text;
    row.append(cell);
    return row;
  }

  function renderStringList(list, values) {
    list.replaceChildren();
    const items = Array.isArray(values) ? values : [];
    if (!items.length) {
      const item = document.createElement("li");
      item.className = "muted";
      item.textContent = "None found.";
      list.append(item);
      return;
    }
    for (const value of items.slice(0, 500)) {
      const item = document.createElement("li");
      item.textContent = String(value);
      list.append(item);
    }
    if (items.length > 500) {
      const item = document.createElement("li");
      item.className = "muted";
      item.textContent = `… ${items.length - 500} more`;
      list.append(item);
    }
  }

  // -----------------------------------------------------------------------
  // Settings and pipeline
  // -----------------------------------------------------------------------

  function bindPipeline() {
    $$("[data-stage]").forEach((button) => {
      button.addEventListener("click", () => startStage(button.dataset.stage));
    });
    $("#save-settings").addEventListener("click", () => {
      persistSettings(false).catch((error) => toast(error.message, "error"));
    });
    $("#clear-log").addEventListener("click", () => {
      $("#log-output").replaceChildren();
    });
    $("#stop-pipeline").addEventListener("click", () => stopPipeline());
    $("#test-load").addEventListener("click", () => testLoadPlugin());
    $("#estimate-refresh").addEventListener("click", () => {
      refreshEstimate().catch((error) => toast(error.message, "error"));
    });
    $("#prepare-estimate").addEventListener("click", () => {
      prepareAndEstimate().catch((error) => toast(error.message, "error"));
    });
    $("#filter-libraries").addEventListener("change", () => {
      refreshEstimate().catch(() => {});
    });
    $("#full-translate").addEventListener("change", () => {
      refreshEstimate().catch(() => {});
    });
    $("#refresh-report").addEventListener("click", () => loadBuildReport().catch((error) => toast(error.message, "error")));
    $$("[data-install-tool]").forEach((button) => {
      button.addEventListener("click", () => startToolInstall(button.dataset.installTool));
    });
  }

  async function loadSettings() {
    const data = await api("/api/settings");
    state.settings = data.settings || {};
    const settings = state.settings;
    renderToolSettings("ghidra", settings);
    renderToolSettings("sdk", settings);
    $("#set-provider").value = settings.llm_provider || "none";
    $("#set-model").value = settings.llm_model || "";
    $("#set-openai-url").value = settings.openai_base_url || "";
    $("#set-anthropic-url").value = settings.anthropic_base_url || "";
    $("#set-ollama-url").value = settings.ollama_url || "";
    $("#set-llm-timeout").value = settings.llm_timeout || 180;
    $("#set-ollama-timeout").value = settings.ollama_timeout || 600;
    $("#settings-note").textContent = data.config_path ? `Saved in ${data.config_path}` : "Settings loaded.";
    renderKeys(data.api_keys_present || {});
  }

  function toolFieldValue(tool, settings) {
    return settings?.[`detected_${tool}_dir`] || settings?.[`${tool}_dir`] || "";
  }

  function renderToolSettings(tool, settings) {
    $(`#set-${tool}`).value = toolFieldValue(tool, settings);
    const labels = {
      "installed": "Installed by xpl-forge",
      "auto-detected": "Auto-detected",
      "configured": "Configured",
      "missing": "Missing",
    };
    const source = settings[`${tool}_source`];
    const badge = $(`#${tool}-status`);
    badge.textContent = labels[source] || "";
    badge.hidden = !badge.textContent;
    badge.classList.toggle("ok", source !== "missing");
    if (tool === "ghidra") {
      $("#java-warning").hidden = settings.java_21_available !== false;
    }
  }

  async function startToolInstall(tool) {
    const url = $(`#${tool}-install-url`).value.trim();
    // Tool installs cannot be cancelled from the UI.
    setStageBusy(true, false);
    updateJobState("running", "");
    try {
      await api(`/api/${tool}/install`, { method: "POST", body: url ? { url } : {} });
    } catch (error) {
      setStageBusy(false);
      updateJobState("failed", error.message);
      toast(error.message, "error");
    }
  }

  function renderKeys(keys) {
    const parts = [];
    parts.push(`OpenAI key: ${keys.openai ? "present" : "missing"}`);
    parts.push(`Anthropic key: ${keys.anthropic ? "present" : "missing"}`);
    $("#keys-status").textContent = parts.join(" · ");
    $("#set-openai-key").placeholder = keys.openai ? "sk-..." : "";
    $("#set-anthropic-key").placeholder = keys.anthropic ? "sk-..." : "";
  }

  function changedToolDir(tool) {
    const value = $(`#set-${tool}`).value.trim();
    return value === toolFieldValue(tool, state.settings) ? undefined : value;
  }

  function collectSettings() {
    return {
      ghidra_dir: changedToolDir("ghidra"),
      sdk_dir: changedToolDir("sdk"),
      llm_provider: $("#set-provider").value,
      llm_model: $("#set-model").value.trim(),
      openai_api_key: $("#set-openai-key").value.trim() || undefined,
      anthropic_api_key: $("#set-anthropic-key").value.trim() || undefined,
      openai_base_url: $("#set-openai-url").value.trim(),
      anthropic_base_url: $("#set-anthropic-url").value.trim(),
      ollama_url: $("#set-ollama-url").value.trim(),
      llm_timeout: Number($("#set-llm-timeout").value) || 180,
      ollama_timeout: Number($("#set-ollama-timeout").value) || 600,
    };
  }

  async function persistSettings(silent) {
    const patch = collectSettings();
    const data = await api("/api/settings", { method: "POST", body: patch });
    for (const provider of ["openai", "anthropic"]) {
      const field = $(`#set-${provider}-key`);
      if (field.value.trim() === patch[`${provider}_api_key`]) field.value = "";
    }
    state.settings = data.settings || state.settings;
    renderToolSettings("ghidra", state.settings);
    renderToolSettings("sdk", state.settings);
    $("#settings-note").textContent = data.config_path ? `Saved in ${data.config_path}` : "Settings saved.";
    renderKeys(data.api_keys_present || {});
    if (!silent) toast("Settings saved.");
    return data.settings;
  }

  async function startStage(stage) {
    try {
      const body = {
        plugin_path: stage === "decode" || stage === "run-all" ? pluginPathForApi() : undefined,
        project_dir: state.projectDir.trim() || undefined,
        ghidra_dir: $("#set-ghidra").value.trim() || undefined,
        sdk_dir: changedToolDir("sdk") || undefined,
        auto_fix_retries: 3,
        full_translate: $("#full-translate").checked,
        single_file: $("#single-file").checked,
        filter_libraries: $("#filter-libraries").checked,
      };
      if (stage === "reconstruct" || stage === "build") {
        body.project_dir = projectDirForApi();
      }
      await persistSettings(true);
      $("#log-output").replaceChildren();
      const data = await api(`/api/pipeline/${stage}`, { method: "POST", body });
      state.job = data.job;
      setStageBusy(true);
      updateJobState("running", "");
      if (stage === "build" || stage === "run-all") {
        $("#test-load").dataset.ready = "true";
      }
      toast(`${stage} started.`);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function setStageBusy(busy, stoppable = true) {
    $$("[data-stage], [data-install-tool]").forEach((button) => {
      button.disabled = busy;
    });
    const test = $("#test-load");
    if (test) test.disabled = busy || test.dataset.ready !== "true";
    const stop = $("#stop-pipeline");
    if (stop) {
      stop.disabled = !busy || !stoppable;
      if (!busy) stop.textContent = "Stop";
    }
  }

  async function refreshEstimate() {
    const badge = $("#estimate-badge");
    const detail = $("#estimate-detail");
    const project = state.projectDir.trim();
    if (!project) {
      badge.hidden = true;
      detail.textContent = "Pick a decoded project to see function counts, tokens and cost.";
      return;
    }
    const body = {
      project_dir: project,
      plugin_path: state.pluginPath.trim() || undefined,
      full_translate: $("#full-translate").checked,
      filter_libraries: $("#filter-libraries").checked,
    };
    try {
      const data = await api("/api/reconstruct/estimate", { method: "POST", body });
      renderEstimate(data);
    } catch (error) {
      badge.hidden = true;
      detail.textContent = error.message;
    }
  }

  function formatNumber(value) {
    return Number(value || 0).toLocaleString();
  }

  function formatUsd(value, known) {
    if (known === false) return "cost unknown";
    const amount = Number(value || 0);
    if (!amount) return "$0.00 (local)";
    return amount < 0.01 ? `$${amount.toFixed(4)}` : `$${amount.toFixed(2)}`;
  }

  function renderEstimate(data) {
    const badge = $("#estimate-badge");
    const prepare = $("#prepare-estimate");
    if (data.ready === false) {
      badge.hidden = true;
      prepare.hidden = false;
      $("#estimate-detail").textContent = data.message || "Decode the plugin first.";
      return;
    }
    prepare.hidden = true;
    badge.textContent =
      `${formatNumber(data.core_functions)} functions · ` +
      `~${formatNumber(data.estimated_input_tokens)} in / ${formatNumber(data.estimated_output_tokens)} out tokens · ` +
      formatUsd(data.estimated_cost_usd, data.pricing_known);
    badge.hidden = false;
    const pricing = data.pricing_known ? "" : " Price for this model is unknown; the cost shows 0.";
    $("#estimate-detail").textContent =
      `${formatNumber(data.total_functions)} total, ${formatNumber(data.pruned_functions)} library/CRT pruned, ` +
      `${formatNumber(data.cached_functions)} already translated, ${formatNumber(data.pending_functions)} to translate. ` +
      `Model: ${data.model || "none"}.${pricing}`;
  }

  async function prepareAndEstimate() {
    const button = $("#prepare-estimate");
    const label = button.textContent;
    button.disabled = true;
    try {
      const plugin = pluginPathForApi();
      button.textContent = "Inspecting...";
      const inspected = await api("/api/inspect", {
        method: "POST",
        body: { path: plugin, project_dir: state.projectDir.trim() || undefined },
      });
      state.manifest = inspected.manifest;
      setPluginPath(inspected.manifest.plugin.path);
      setProjectDir(inspected.project_dir);
      renderInspector(inspected.manifest);
      button.textContent = "Decoding...";
      await persistSettings(true).catch(() => {});
      const data = await api("/api/pipeline/decode", {
        method: "POST",
        body: {
          plugin_path: plugin,
          project_dir: state.projectDir.trim(),
          auto_fix_retries: 3,
        },
      });
      state.job = data.job;
      setStageBusy(true);
      updateJobState("running", "");
      toast("Decode started. The estimate updates when it finishes.");
    } catch (error) {
      toast(error.message, "error");
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  }

  async function testLoadPlugin() {
    const button = $("#test-load");
    const panel = $("#test-load-panel");
    const stateBadge = $("#test-load-state");
    button.disabled = true;
    panel.hidden = false;
    stateBadge.className = "badge";
    stateBadge.textContent = "loading";
    $("#test-load-result").textContent = "Loading the built plugin in a child process...";
    try {
      const data = await api("/api/build/smoke-test", {
        method: "POST",
        body: { project_dir: projectDirForApi() },
      });
      stateBadge.className = `badge ${data.ok ? "ok" : "missing"}`;
      stateBadge.textContent = data.ok ? "load ok" : "load failed";
      $("#test-load-result").textContent = formatTestLoad(data);
      toast(data.ok ? "Plugin loaded and started." : "Plugin test load failed.", data.ok ? "info" : "error");
    } catch (error) {
      stateBadge.className = "badge missing";
      stateBadge.textContent = "load failed";
      $("#test-load-result").textContent = error.message;
      toast(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  function formatTestLoad(data) {
    const lines = [
      `Path: ${data.path || "?"}`,
      `Loaded: ${data.loaded ? "yes" : "no"}`,
      `Exports found: ${(data.found_exports || []).join(", ") || "none"}`,
      `Exports missing: ${(data.missing_exports || []).join(", ") || "none"}`,
      `Name: ${data.name || "(empty)"}`,
      `Signature: ${data.signature || "(empty)"}`,
      `Description: ${data.description || "(empty)"}`,
      `XPluginStart: ${data.start_result === null || data.start_result === undefined ? "not called" : data.start_result}`,
      `XPluginEnable: ${data.enable_result === null || data.enable_result === undefined ? "not called" : data.enable_result}`,
    ];
    if (data.crash) lines.push("The loader crashed. The plugin needs manual review.");
    if (data.error) lines.push(`Error: ${data.error}`);
    return lines.join("\n");
  }

  async function stopPipeline() {
    const button = $("#stop-pipeline");
    if (!button || button.disabled) return;
    button.disabled = true;
    button.textContent = "Stopping...";
    appendLog("Stopping the pipeline...", "stderr");
    try {
      const data = await api("/api/pipeline/stop", { method: "POST", body: {} });
      if (!data.stopped) {
        button.textContent = "Stop";
        setStageBusy(false);
        toast("No pipeline stage is running.");
        return;
      }
      const status = (data.job && data.job.status) || "";
      if (status === "cancelled" || status === "failed") {
        setStageBusy(false);
        updateJobState(status, "");
        toast("Pipeline stopped.");
        return;
      }
      toast("Stop requested. The stage is shutting down.");
    } catch (error) {
      button.disabled = false;
      button.textContent = "Stop";
      toast(error.message, "error");
    }
  }

  function updateJobState(status, error) {
    const el = $("#job-state");
    el.className = `job-state ${status || ""}`;
    el.textContent = error ? `${status}: ${error}` : status || "idle";
  }

  function appendLog(line, stream = "stdout", kind = "") {
    const output = $("#log-output");
    const row = document.createElement("div");
    row.className = `log-line ${kind || stream || "stdout"}`;
    row.textContent = String(line);
    output.append(row);
    output.scrollTop = output.scrollHeight;
  }

  function connectLogs() {
    if (!window.EventSource) return;
    const source = new EventSource("/api/logs/stream");
    source.onmessage = (event) => {
      try {
        handleLogEvent(JSON.parse(event.data));
      } catch {
        // Ignore malformed keep-alive data.
      }
    };
    state.logSource = source;
  }

  function handleLogEvent(event) {
    if (event.type === "log") {
      appendLog(event.line, event.stream || "stdout");
    } else if (event.type === "translation-progress") {
      const progress = $("#translation-progress");
      progress.textContent = `Translated ${event.completed} / ${event.total} functions`;
      progress.hidden = false;
    } else if (event.type === "error") {
      appendLog(event.message, "stderr", "error");
    } else if (event.type === "job") {
      const job = event.job || state.job;
      state.job = job;
      const status = (job && job.status) || event.status || "running";
      if (status === "stopping") {
        setStageBusy(true);
        updateJobState("stopping", "");
        return;
      }
      if (status === "running" || status === "started") {
        if (event.status === "started") $("#translation-progress").hidden = true;
        setStageBusy(true);
        updateJobState("running", "");
        return;
      }
      setStageBusy(false);
      updateJobState(status, (job && job.error) || "");
      if (status === "cancelled") {
        toast("Pipeline stopped.");
        return;
      }
      if (status === "success") {
        if (job?.stage === "ghidra-install" || job?.stage === "sdk-install") {
          const tool = job.stage === "ghidra-install" ? "ghidra" : "sdk";
          api("/api/settings").then((data) => {
            state.settings = data.settings;
            renderToolSettings(tool, state.settings);
            toast(tool === "ghidra" ? "Ghidra installed." : "X-Plane SDK installed.");
          }).catch((error) => toast(error.message, "error"));
          return;
        }
        if (job?.stage === "build" || job?.stage === "run-all") {
          $("#test-load").dataset.ready = "true";
          setStageBusy(false);
        }
        toast("Stage finished.");
        loadBuildReport().catch(() => {});
        refreshEstimate().catch(() => {});
      } else {
        toast((job && job.error) || "Stage failed.", "error");
      }
    }
  }

  async function loadBuildReport() {
    if (!state.projectDir) return;
    const data = await api(`/api/project/files?project_dir=${encodeURIComponent(state.projectDir)}`);
    state.files = data;
    $("#build-report").textContent = data.build_report || "Run a build to create build_report.md.";
    if (!state.files || !state.files.plugin_cpp) return;
    populateCode(data);
  }

  // -----------------------------------------------------------------------
  // Code and TODO reviewer
  // -----------------------------------------------------------------------

  function bindCode() {
    $("#load-code").addEventListener("click", () => loadProjectFiles().catch((error) => toast(error.message, "error")));
    $("#show-all-functions").addEventListener("change", populateFunctions);
    $("#function-select").addEventListener("change", () => {
      const name = $("#function-select").value;
      const functions = collectFunctions();
      state.selectedFunction = functions.find((item) => item.name === name) || null;
      selectFunction(state.selectedFunction);
    });
    $("#pseudo-select").addEventListener("change", showPseudocode);
    $("#repair-button").addEventListener("click", repairSelectedFunction);
    $("#explain-button").addEventListener("click", explainSelectedFunction);
  }

  async function loadProjectFiles() {
    const project = projectDirForApi();
    const data = await api(`/api/project/files?project_dir=${encodeURIComponent(project)}`);
    state.files = data;
    populateCode(data);
    $("#build-report").textContent = data.build_report || "Run a build to create build_report.md.";
    toast("Project files loaded.");
  }

  function populateCode(data) {
    const pseudo = Array.isArray(data.pseudocode) ? data.pseudocode : [];
    const select = $("#pseudo-select");
    select.replaceChildren();
    if (!pseudo.length) {
      const option = document.createElement("option");
      option.value = "";
      option.textContent = "No pseudocode files";
      select.append(option);
      $("#pseudo-view").textContent = "No pseudocode found. Run decode first.";
    } else {
      pseudo.forEach((item, index) => {
        const option = document.createElement("option");
        option.value = String(index);
        option.textContent = item.path || item.name;
        select.append(option);
      });
      select.value = "0";
      showPseudocode();
    }
    $("#plugin-cpp").textContent = data.plugin_cpp || "src/plugin.cpp not found. Run reconstruct first.";
    populateFunctions();
  }

  function showPseudocode() {
    const index = Number($("#pseudo-select").value);
    const pseudo = (state.files && state.files.pseudocode) || [];
    const item = pseudo[index];
    $("#pseudo-view").textContent = item ? item.content || "(empty)" : "No file selected.";
  }

  function collectFunctions() {
    const cpp = (state.files && state.files.plugin_cpp) || "";
    const lines = cpp.split("\n");
    const functions = [];
    let current = null;
    for (const line of lines) {
      const start = line.match(/^\/\/ >>> xpl-forge function: (\S+) @/);
      if (start) {
        current = { name: start[1], hasTodo: false, summary: "", lines: [] };
        functions.push(current);
      }
      if (current) {
        current.lines.push(line);
        if (line.includes("TODO: MANUAL_REVIEW")) current.hasTodo = true;
        const purpose = line.match(/^\/\/ Purpose:\s*(.+)$/);
        if (purpose && !current.summary) current.summary = purpose[1].trim();
        if (/^\/\/ <<< xpl-forge function:/.test(line)) current = null;
      }
    }
    const report = (state.files && state.files.reconstruction_report) || {};
    const summaries = {};
    for (const record of report.functions || []) {
      if (record && record.name && record.summary) summaries[record.name] = record.summary;
    }
    for (const item of functions) {
      if (!item.summary && summaries[item.name]) item.summary = summaries[item.name];
    }
    return functions;
  }

  function populateFunctions() {
    const functions = collectFunctions();
    const onlyTodos = !$("#show-all-functions").checked;
    const visible = onlyTodos ? functions.filter((item) => item.hasTodo) : functions;
    const select = $("#function-select");
    select.replaceChildren();
    if (!visible.length) {
      const option = document.createElement("option");
      option.value = "";
      option.textContent = onlyTodos ? "No functions with TODO: MANUAL_REVIEW" : "No functions found";
      select.append(option);
      state.selectedFunction = null;
      $("#repair-button").disabled = true;
      $("#explain-button").disabled = true;
      $("#function-summary").hidden = true;
      $("#code-status").textContent = `${functions.length} function block(s)`;
      return;
    }
    visible.forEach((item) => {
      const option = document.createElement("option");
      option.value = item.name;
      const label = item.summary ? `${item.name} — ${item.summary}` : item.name;
      option.textContent = item.hasTodo ? `${label}  [TODO]` : label;
      select.append(option);
    });
    state.selectedFunction = visible[0];
    select.value = visible[0].name;
    $("#repair-button").disabled = false;
    $("#explain-button").disabled = false;
    $("#code-status").textContent = `${functions.length} function block(s), ${functions.filter((item) => item.hasTodo).length} with TODO`;
    selectFunction(state.selectedFunction);
  }

  function selectFunction(fn) {
    if (!fn) return;
    const summary = $("#function-summary");
    summary.textContent = fn.summary || "No summary yet. Run Reconstruct to generate one.";
    summary.hidden = false;
    $("#explain-panel").hidden = true;
    const callgraph = (state.files && state.files.callgraph) || {};
    const record = (callgraph.functions || []).find((item) => item.name === fn.name) || null;
    const pseudo = (state.files && state.files.pseudocode) || [];
    let index = -1;
    if (record && record.pseudocode) {
      index = pseudo.findIndex((item) => item.path && item.path.endsWith(record.pseudocode));
    }
    if (index < 0) {
      index = pseudo.findIndex((item) => (item.content || "").includes(fn.name));
    }
    if (index >= 0) {
      $("#pseudo-select").value = String(index);
      showPseudocode();
    } else {
      $("#pseudo-view").textContent = `No pseudocode file matched ${fn.name}.`;
    }
  }

  async function repairSelectedFunction() {
    const fn = state.selectedFunction;
    if (!fn) return;
    const button = $("#repair-button");
    button.disabled = true;
    try {
      const data = await api("/api/reconstruct/retry-function", {
        method: "POST",
        body: {
          project_dir: projectDirForApi(),
          function: fn.name,
          instructions: $("#repair-instructions").value.trim(),
        },
      });
      if (state.files) state.files.plugin_cpp = data.plugin_cpp;
      $("#plugin-cpp").textContent = data.plugin_cpp || "";
      populateFunctions();
      toast(`Repaired ${fn.name}.`);
    } catch (error) {
      toast(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  async function explainSelectedFunction() {
    const fn = state.selectedFunction;
    if (!fn) return;
    const button = $("#explain-button");
    button.disabled = true;
    $("#explain-panel").hidden = false;
    $("#explain-source").textContent = "loading";
    $("#explain-what").textContent = "Reading the function and building the explanation...";
    $("#explain-io").replaceChildren();
    $("#explain-steps").replaceChildren();
    $("#explain-note").textContent = "";
    try {
      const data = await api("/api/reconstruct/explain-function", {
        method: "POST",
        body: { project_dir: projectDirForApi(), function_name: fn.name },
      });
      renderExplanation(data);
    } catch (error) {
      $("#explain-source").textContent = "failed";
      $("#explain-what").textContent = error.message;
      toast(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  function renderExplanation(data) {
    const source = data.cached
      ? "cached"
      : data.source === "llm"
        ? `${data.provider}:${data.model}`
        : "offline analysis";
    $("#explain-source").textContent = source;
    $("#explain-what").textContent = data.what_it_does || "No overview was produced.";
    const io = $("#explain-io");
    io.replaceChildren();
    for (const line of data.inputs_outputs || []) {
      const item = document.createElement("li");
      item.textContent = line;
      io.append(item);
    }
    if (!io.children.length) {
      const item = document.createElement("li");
      item.className = "muted";
      item.textContent = "No inputs or outputs were found.";
      io.append(item);
    }
    const steps = $("#explain-steps");
    steps.replaceChildren();
    for (const line of data.steps || []) {
      const item = document.createElement("li");
      item.textContent = line;
      steps.append(item);
    }
    $("#explain-note").textContent = data.note || "";
  }

  // -----------------------------------------------------------------------
  // Binary patcher
  // -----------------------------------------------------------------------

  function bindPatcher() {
    $("#patch-load").addEventListener("click", () => loadStrings().catch((error) => toast(error.message, "error")));
    $("#patch-search").addEventListener("input", renderPatchTable);
    $("#patch-apply").addEventListener("click", applyPatches);
  }

  async function loadStrings() {
    const path = pluginPathForApi();
    const data = await api(`/api/patch/strings?path=${encodeURIComponent(path)}&limit=2000`);
    state.patchItems = Array.isArray(data.strings) ? data.strings : [];
    renderPatchTable();
    $("#patch-status").textContent = `${data.count || state.patchItems.length} string(s) loaded.`;
  }

  function renderPatchTable() {
    const body = $("#patch-body");
    body.replaceChildren();
    const query = $("#patch-search").value.trim().toLowerCase();
    const items = state.patchItems.filter((item) => !query || String(item.value).toLowerCase().includes(query));
    if (!items.length) {
      body.append(emptyRow(6, "No strings match."));
      return;
    }
    for (const item of items) {
      const row = document.createElement("tr");
      row.dataset.index = String(state.patchItems.indexOf(item));
      row.dataset.old = item.value;
      row.dataset.max = String(item.max_bytes || item.length || 0);

      const offset = document.createElement("td");
      offset.className = "mono";
      offset.textContent = item.offset_hex || `0x${Number(item.offset).toString(16)}`;

      const section = document.createElement("td");
      section.className = "mono muted";
      section.textContent = item.section || "";

      const value = document.createElement("td");
      value.className = "value";
      value.textContent = item.value;

      const max = document.createElement("td");
      max.className = "mono";
      max.textContent = String(item.max_bytes || item.length || 0);

      const edit = document.createElement("td");
      const input = document.createElement("input");
      input.type = "text";
      input.placeholder = "New value";
      input.addEventListener("input", () => updateCounter(input));
      edit.append(input);

      const counter = document.createElement("td");
      counter.className = "counter";
      counter.textContent = `0/${item.max_bytes || item.length || 0}`;

      row.append(offset, section, value, max, edit, counter);
      body.append(row);
    }
  }

  function updateCounter(input) {
    const row = input.closest("tr");
    const max = Number(row.dataset.max) || 0;
    const length = new TextEncoder().encode(input.value).length;
    const counter = row.querySelector(".counter");
    counter.textContent = `${length}/${max}`;
    counter.classList.toggle("over", length > max);
  }

  async function applyPatches() {
    const replacements = [];
    $$("#patch-body tr").forEach((row) => {
      const input = row.querySelector("input");
      if (!input || !input.value) return;
      const oldValue = row.dataset.old;
      if (input.value === oldValue) return;
      replacements.push({ old: oldValue, new: input.value });
    });
    if (!replacements.length) {
      toast("Edit at least one string first.", "warn");
      return;
    }
    try {
      const path = pluginPathForApi();
      const data = await api("/api/patch/apply", {
        method: "POST",
        body: {
          path,
          replacements,
          allow_longer: $("#patch-force").checked,
        },
      });
      const check = data.export_check || {};
      $("#patch-status").textContent = `${data.changed} byte region(s) updated; exports ${check.all_present ? "OK" : "INCOMPLETE"}.`;
      $("#patch-output").textContent = data.output || "";
      if (data.warnings && data.warnings.length) {
        toast(data.warnings.join(" "), "warn");
      } else {
        toast("Patched file written.");
      }
    } catch (error) {
      toast(error.message, "error");
    }
  }
})();
