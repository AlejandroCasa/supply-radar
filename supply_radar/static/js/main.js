// Cockpit bootstrap: loads scenarios, wires controls, and coordinates the graph,
// inspector, ledger, and exporters around a single analysis state.

import { analyzeInput, getMeta, getScenario, getScenarios } from "./api.js";
import { exportPng, exportSvg } from "./exporter.js";
import { buildRiskIndex, createGraphView, shortestPath } from "./graph.js";
import {
  h,
  initInspector,
  initTabs,
  markLedgerSelection,
  renderInspector,
  renderKpis,
  renderLedger,
} from "./inspector.js";

const DEFAULT_SCENARIO = "ai-slopsquatting-python";
const PREVIEW_LIMIT = 20000;

const byId = (id) => document.getElementById(id);

const state = {
  analysis: null,
  risk: new Map(),
  nodesById: new Map(),
  label: "",
  slug: "graph",
  layout: "radial",
  selected: null,
  uploadName: null,
};

const graph = createGraphView(byId("graph-svg"), {
  onSelect: (nodeId) => selectNode(nodeId),
});

function setStatus(message, tone = "ok") {
  byId("status-line").textContent = message;
  document.querySelector(".statusbar").setAttribute("data-tone", tone);
}

function slugify(text) {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "graph";
}

// ---------------------------------------------------------------- Selection

function defaultTrail(nodeId) {
  const info = state.risk.get(nodeId);
  const serverPath = info && info.vulns.length > 0 ? (info.vulns[0].reachability_paths || [])[0] : null;
  return serverPath && serverPath.length > 0
    ? serverPath
    : shortestPath(state.analysis.roots, nodeId, graph.adjacency);
}

function selectNode(nodeId, trail = null) {
  if (!state.analysis || !nodeId || !state.nodesById.has(nodeId)) {
    state.selected = null;
    graph.clearHighlight();
    renderInspector(null);
    markLedgerSelection(null);
    return;
  }
  const path = trail && trail.length > 0 ? trail : defaultTrail(nodeId);
  state.selected = nodeId;
  graph.highlight(nodeId, path);
  renderInspector(
    { node: state.nodesById.get(nodeId), info: state.risk.get(nodeId), path, nodesById: state.nodesById },
    { onSelectNode: (id) => selectNode(id) },
  );
  markLedgerSelection(nodeId);
}

// ---------------------------------------------------------------- Analysis

function applyAnalysis(analysis, { label, preview }) {
  state.analysis = analysis;
  state.risk = buildRiskIndex(analysis);
  state.nodesById = new Map(analysis.nodes.map((node) => [node.id, node]));
  state.label = label;
  state.slug = slugify(label);
  state.selected = null;
  graph.clearHighlight();
  graph.resetView();
  graph.render(analysis, state.risk, state.layout);
  renderKpis(analysis);
  renderLedger(analysis, preview, { onSelectNode: (id, trail) => selectNode(id, trail) });
  renderInspector(null);
  const { summary } = analysis;
  byId("graph-caption").textContent =
    `${label} | ${analysis.input_format} | ${summary.total_nodes} nodes | ${summary.total_edges} edges`;
  byId("export-svg").disabled = false;
  byId("export-png").disabled = false;
  const warnings = analysis.warnings || [];
  setStatus(
    warnings.length > 0
      ? `Analyzed ${label} with ${warnings.length} parser warning(s): ${warnings[0]}`
      : `Analyzed ${label} offline. Blast radius score ${summary.blast_radius_score}/100.`,
  );
}

function markScenario(scenarioId) {
  for (const button of document.querySelectorAll("[data-scenario]")) {
    button.setAttribute("aria-pressed", button.getAttribute("data-scenario") === scenarioId ? "true" : "false");
  }
}

async function loadScenario(scenarioId) {
  setStatus(`Loading scenario ${scenarioId}...`, "busy");
  try {
    const detail = await getScenario(scenarioId);
    const truncated = detail.input_truncated ? " | preview truncated" : "";
    applyAnalysis(detail.analysis, {
      label: detail.scenario.title,
      preview: {
        text: detail.input_preview,
        caption: `${detail.scenario.filename} | ${detail.scenario.input_format}${truncated}`,
      },
    });
    markScenario(scenarioId);
  } catch (error) {
    setStatus(`Could not load scenario: ${error.message}`, "error");
  }
}

async function loadScenarioList() {
  const scenarios = await getScenarios();
  const buttons = scenarios.map((scenario) => {
    const button = h("button", {
      className: "seg",
      text: scenario.title,
      attrs: { type: "button", "data-scenario": scenario.id, "aria-pressed": "false", title: scenario.description },
    });
    button.addEventListener("click", () => loadScenario(scenario.id));
    return button;
  });
  byId("scenario-buttons").replaceChildren(...buttons);
  return scenarios;
}

// ---------------------------------------------------------------- Analyze input

function toggleAnalyzePanel(open) {
  const toggle = byId("analyze-toggle");
  const next = open ?? toggle.getAttribute("aria-expanded") !== "true";
  toggle.setAttribute("aria-expanded", next ? "true" : "false");
  byId("analyze-panel").hidden = !next;
  if (next) byId("analyze-content").focus();
}

async function onFileChosen(event) {
  const [file] = event.target.files || [];
  if (!file) return;
  try {
    byId("analyze-content").value = await file.text();
    state.uploadName = file.name;
    byId("analyze-error").textContent = "";
  } catch {
    byId("analyze-error").textContent = `Could not read ${file.name}.`;
  }
}

async function onAnalyzeSubmit(event) {
  event.preventDefault();
  const content = byId("analyze-content").value;
  const errorEl = byId("analyze-error");
  if (!content.trim()) {
    errorEl.textContent = "Paste or upload a lockfile, SBOM, or Dockerfile first.";
    return;
  }
  const submit = byId("analyze-submit");
  submit.disabled = true;
  errorEl.textContent = "";
  setStatus("Running offline analysis...", "busy");
  try {
    const analysis = await analyzeInput({
      content,
      inputFormat: byId("analyze-format").value,
      filename: state.uploadName,
    });
    const label = analysis.filename || state.uploadName || "Custom input";
    const clipped = content.length > PREVIEW_LIMIT;
    applyAnalysis(analysis, {
      label,
      preview: {
        text: clipped ? content.slice(0, PREVIEW_LIMIT) : content,
        caption: `${label} | ${analysis.input_format}${clipped ? " | preview truncated" : ""}`,
      },
    });
    markScenario(null);
    toggleAnalyzePanel(false);
  } catch (error) {
    errorEl.textContent = error.message;
    setStatus(`Analysis failed: ${error.message}`, "error");
  } finally {
    submit.disabled = false;
  }
}

function wireAnalyze() {
  byId("analyze-toggle").addEventListener("click", () => toggleAnalyzePanel());
  byId("analyze-file").addEventListener("change", onFileChosen);
  byId("analyze-content").addEventListener("input", () => {
    byId("analyze-error").textContent = "";
  });
  byId("analyze-form").addEventListener("submit", onAnalyzeSubmit);
}

// ---------------------------------------------------------------- Graph controls

function setLayout(layout) {
  state.layout = layout;
  for (const button of document.querySelectorAll("[data-layout]")) {
    button.setAttribute("aria-pressed", button.getAttribute("data-layout") === layout ? "true" : "false");
  }
  if (state.analysis) {
    graph.render(state.analysis, state.risk, layout);
  }
}

function wireGraphControls() {
  for (const button of document.querySelectorAll("[data-layout]")) {
    button.addEventListener("click", () => setLayout(button.getAttribute("data-layout")));
  }
  byId("reset-view").addEventListener("click", () => {
    graph.resetView();
    selectNode(null);
  });
}

function exportCaption() {
  const score = state.analysis ? state.analysis.summary.blast_radius_score : 0;
  return `SUPPLYRADAR | ${state.label.toUpperCase()} | BLAST RADIUS ${score}/100`;
}

function wireExport() {
  const svg = byId("graph-svg");
  byId("export-svg").addEventListener("click", () => {
    exportSvg(svg, { filename: `supplyradar-${state.slug}-${state.layout}.svg`, caption: exportCaption() });
    setStatus("Exported standalone SVG.");
  });
  byId("export-png").addEventListener("click", async () => {
    try {
      await exportPng(svg, { filename: `supplyradar-${state.slug}-${state.layout}@2x.png`, caption: exportCaption(), scale: 2 });
      setStatus("Exported 2x PNG.");
    } catch (error) {
      setStatus(`PNG export failed: ${error.message}`, "error");
    }
  });
}

// ---------------------------------------------------------------- Boot

async function announceMeta() {
  try {
    const meta = await getMeta();
    byId("service-version").textContent = `v${meta.version}`;
    return meta;
  } catch {
    return null;
  }
}

export async function bootstrapCockpit() {
  initTabs();
  initInspector();
  wireAnalyze();
  wireGraphControls();
  wireExport();
  const meta = await announceMeta();
  try {
    const scenarios = await loadScenarioList();
    const first = scenarios.some((s) => s.id === DEFAULT_SCENARIO) ? DEFAULT_SCENARIO : scenarios[0]?.id;
    if (first) {
      await loadScenario(first);
    } else if (meta) {
      setStatus(`Engine ${meta.mode} ready for: ${meta.supported_inputs.join(", ")}`);
    }
  } catch (error) {
    setStatus(`Scenario catalog unavailable: ${error.message}`, "error");
  }
}

bootstrapCockpit();
