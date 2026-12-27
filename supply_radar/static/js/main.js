// Cockpit bootstrap: loads scenarios, wires controls, and coordinates the graph,
// inspector, ledger, PR diff view, What-If simulator, and exporters around a
// single analysis state.

import { analyzeInput, diffInputs, getMeta, getScenario, getScenarios, simulateWhatIf } from "./api.js";
import { clearDiff, diffMarks, renderDiff, scoreLine } from "./diff.js";
import { exportPng, exportSvg } from "./exporter.js";
import { buildAdjacency, buildRiskIndex, createGraphView, shortestPath } from "./graph.js";
import {
  h,
  initInspector,
  initTabs,
  markLedgerSelection,
  renderInspector,
  renderKpis,
  renderLedger,
} from "./inspector.js";
import { DEFAULT_NODE_CAP, SCOPE_FULL, SCOPE_RISK, projectView, viewSummary } from "./subgraph.js";
import { createWhatIfPanel } from "./whatif.js";

const DEFAULT_SCENARIO = "ai-slopsquatting-python";
const PREVIEW_LIMIT = 20000;

const byId = (id) => document.getElementById(id);

const state = {
  // Analysis currently drawn (baseline, or the What-If projection of it).
  analysis: null,
  // Analysis as loaded, before any What-If remediation.
  baseline: null,
  // What-If source: { scenarioId } or { input: {content, inputFormat, filename} }.
  source: null,
  preview: { text: "", caption: "" },
  previewComplete: false,
  // Active PR diff: { base: AnalyzeResponse, marks: Map } or null.
  diff: null,
  remediated: [],
  whatifSeq: 0,
  risk: new Map(),
  nodesById: new Map(),
  label: "",
  slug: "graph",
  layout: "radial",
  // Graph scope: Risk-First subgraph by default, or the (still node-capped) full graph.
  scope: SCOPE_RISK,
  capLifted: false,
  // Nodes explicitly revealed by selection (kept visible across scope changes).
  revealed: new Set(),
  adjacency: buildAdjacency([]),
  selected: null,
  uploadName: null,
};

const graph = createGraphView(byId("graph-svg"), {
  onSelect: (nodeId) => selectNode(nodeId),
});

const whatif = createWhatIfPanel({
  onChange: () => refreshWhatIf(),
  onLocate: (nodeId) => selectNode(nodeId),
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
    : shortestPath(state.analysis.roots, nodeId, state.adjacency);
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
  if (!graph.has(nodeId)) {
    // Selecting a collapsed node (ledger, breadcrumb) expands it and its chain.
    for (const id of [...path, nodeId]) state.revealed.add(id);
    drawGraph();
  }
  graph.highlight(nodeId, path);
  renderInspector(
    { node: state.nodesById.get(nodeId), info: state.risk.get(nodeId), path, nodesById: state.nodesById },
    { onSelectNode: (id) => selectNode(id) },
  );
  markLedgerSelection(nodeId);
}

// ---------------------------------------------------------------- Rendering

function graphMarks() {
  const marks = new Map(state.diff ? state.diff.marks : []);
  for (const id of state.remediated) marks.set(id, "remediated");
  return marks;
}

function kpiBaseline() {
  if (state.remediated.length > 0) {
    return { baseline: state.baseline, baselineLabel: "pre-remediation baseline" };
  }
  if (state.diff) {
    return { baseline: state.diff.base, baselineLabel: "PR base" };
  }
  return {};
}

function renderScopeBar(view, summary) {
  byId("graph-stage").setAttribute("data-scope", view.scope);
  byId("scope-pill").textContent = summary.pill;
  const banner = byId("scope-banner");
  banner.textContent = summary.banner || "";
  banner.hidden = !summary.banner;
  const lift = byId("scope-lift");
  lift.hidden = !(view.capped || (state.capLifted && view.candidates > DEFAULT_NODE_CAP));
  lift.textContent = state.capLifted ? "Re-enable hairball guard" : `Render all ${view.candidates}`;
}

/** Project the active analysis onto the current scope and draw it. */
function drawGraph() {
  const marks = graphMarks();
  const view = projectView(state.analysis, {
    scope: state.scope,
    cap: state.capLifted ? Infinity : DEFAULT_NODE_CAP,
    pinned: [...marks.keys(), ...state.revealed],
  });
  const summary = viewSummary(view);
  graph.render(view.analysis, state.risk, state.layout, marks, summary.note);
  renderScopeBar(view, summary);
}

/** Draw ``analysis`` everywhere while keeping zoom, layout, and selection. */
function display(analysis) {
  state.analysis = analysis;
  state.risk = buildRiskIndex(analysis);
  state.nodesById = new Map(analysis.nodes.map((node) => [node.id, node]));
  state.adjacency = buildAdjacency(analysis.edges);
  drawGraph();
  renderKpis(analysis, kpiBaseline());
  renderLedger(analysis, state.preview, { onSelectNode: (id, trail) => selectNode(id, trail) });
  selectNode(state.selected);
  byId("export-svg").disabled = false;
  byId("export-png").disabled = false;
}

/** Load a fresh baseline analysis (scenario, custom input, or PR head). */
function applyAnalysis(analysis, { label, preview, source, previewComplete = false, diff = null }) {
  state.baseline = analysis;
  state.source = source;
  state.preview = preview;
  state.previewComplete = previewComplete;
  state.diff = diff;
  state.remediated = [];
  state.whatifSeq += 1;
  state.label = label;
  state.slug = slugify(label);
  state.selected = null;
  state.revealed = new Set();
  state.capLifted = false;
  whatif.clear();
  if (!diff) {
    clearDiff();
    byId("diff-clear").disabled = true;
  }
  graph.clearHighlight();
  graph.resetView();
  display(analysis);
  const { summary } = analysis;
  byId("graph-caption").textContent =
    `${label} | ${analysis.input_format} | ${summary.total_nodes} nodes | ${summary.total_edges} edges`;
  const warnings = analysis.warnings || [];
  setStatus(
    warnings.length > 0
      ? `Analyzed ${label} with ${warnings.length} parser warning(s): ${warnings[0]}`
      : `Analyzed ${label} offline. Blast radius score ${summary.blast_radius_score}/100.`,
  );
  refreshWhatIf();
}

// ---------------------------------------------------------------- What-If

function whatifStatus(result) {
  const { baseline, simulated } = result;
  return (
    `What-if: ${result.applied.length} remediation(s) simulated. ` +
    `Blast radius ${baseline.blast_radius_score} -> ${simulated.blast_radius_score}, ` +
    `reachable CVEs ${baseline.reachable_cves} -> ${simulated.reachable_cves}, ` +
    `unpinned ${baseline.unpinned_count} -> ${simulated.unpinned_count}, ` +
    `copyleft ${baseline.copyleft_count} -> ${simulated.copyleft_count}.`
  );
}

async function refreshWhatIf() {
  if (!state.source) return;
  const seq = (state.whatifSeq += 1);
  const wasActive = state.remediated.length > 0;
  whatif.setBusy(true);
  try {
    const result = await simulateWhatIf({ source: state.source, remediations: whatif.remediations() });
    if (seq !== state.whatifSeq) return;
    whatif.setResult(result);
    state.remediated = [...result.remediated_node_ids];
    if (result.applied.length > 0 || wasActive) {
      display(result.analysis);
      setStatus(result.applied.length > 0 ? whatifStatus(result) : "What-if cleared; showing the analyzed baseline.");
    }
  } catch (error) {
    if (seq === state.whatifSeq) setStatus(`What-if simulation failed: ${error.message}`, "error");
  } finally {
    if (seq === state.whatifSeq) whatif.setBusy(false);
  }
}

// ---------------------------------------------------------------- Scenarios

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
      previewComplete: !detail.input_truncated,
      source: { scenarioId },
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

// ---------------------------------------------------------------- Panels

const PANELS = Object.freeze({ analyze: ["analyze-toggle", "analyze-panel"], diff: ["diff-toggle", "diff-panel"] });

function togglePanel(name, open = null) {
  const [toggleId, panelId] = PANELS[name];
  const toggle = byId(toggleId);
  const next = open ?? toggle.getAttribute("aria-expanded") !== "true";
  toggle.setAttribute("aria-expanded", next ? "true" : "false");
  byId(panelId).hidden = !next;
  if (!next) return;
  for (const other of Object.keys(PANELS)) {
    if (other !== name) togglePanel(other, false);
  }
  byId(name === "analyze" ? "analyze-content" : "diff-base").focus();
}

function previewText(content) {
  const clipped = content.length > PREVIEW_LIMIT;
  return { text: clipped ? content.slice(0, PREVIEW_LIMIT) : content, clipped };
}

// ---------------------------------------------------------------- Analyze input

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
    const input = { content, inputFormat: byId("analyze-format").value, filename: state.uploadName };
    const analysis = await analyzeInput(input);
    const label = analysis.filename || state.uploadName || "Custom input";
    const { text, clipped } = previewText(content);
    applyAnalysis(analysis, {
      label,
      preview: { text, caption: `${label} | ${analysis.input_format}${clipped ? " | preview truncated" : ""}` },
      previewComplete: !clipped,
      source: { input },
    });
    markScenario(null);
    togglePanel("analyze", false);
  } catch (error) {
    errorEl.textContent = error.message;
    setStatus(`Analysis failed: ${error.message}`, "error");
  } finally {
    submit.disabled = false;
  }
}

function wireAnalyze() {
  byId("analyze-toggle").addEventListener("click", () => togglePanel("analyze"));
  byId("analyze-file").addEventListener("change", onFileChosen);
  byId("analyze-content").addEventListener("input", () => {
    byId("analyze-error").textContent = "";
  });
  byId("analyze-form").addEventListener("submit", onAnalyzeSubmit);
}

// ---------------------------------------------------------------- PR diff

function diffSides() {
  const inputFormat = byId("diff-format").value;
  return {
    base: { content: byId("diff-base").value, inputFormat, filename: null },
    head: { content: byId("diff-head").value, inputFormat, filename: null },
  };
}

async function onDiffSubmit(event) {
  event.preventDefault();
  const errorEl = byId("diff-error");
  const { base, head } = diffSides();
  if (!base.content.trim() || !head.content.trim()) {
    errorEl.textContent = "Provide both a Base and a Head input to compare.";
    return;
  }
  const submit = byId("diff-submit");
  submit.disabled = true;
  errorEl.textContent = "";
  setStatus("Computing offline PR supply-chain diff...", "busy");
  try {
    const [diff, baseAnalysis, headAnalysis] = await Promise.all([
      diffInputs({ base, head }),
      analyzeInput(base),
      analyzeInput(head),
    ]);
    renderDiff(diff);
    byId("diff-clear").disabled = false;
    const { text, clipped } = previewText(head.content);
    applyAnalysis(headAnalysis, {
      label: "PR head",
      preview: { text, caption: `PR head | ${headAnalysis.input_format}${clipped ? " | preview truncated" : ""}` },
      previewComplete: !clipped,
      source: { input: head },
      diff: { base: baseAnalysis, marks: diffMarks(headAnalysis, diff) },
    });
    markScenario(null);
    const delta = diff.blast_radius_delta;
    setStatus(
      `PR diff: ${delta.verdict.replace("_", " ")}. Blast radius ${scoreLine(delta)}, ` +
        `${diff.added_packages.length} added, ${diff.removed_packages.length} removed, ` +
        `${diff.introduced_vulnerabilities.length} new CVE(s).`,
      delta.verdict === "increased_risk" ? "error" : "ok",
    );
  } catch (error) {
    errorEl.textContent = error.message;
    setStatus(`PR diff failed: ${error.message}`, "error");
  } finally {
    submit.disabled = false;
  }
}

function exitDiff() {
  state.diff = null;
  clearDiff();
  byId("diff-clear").disabled = true;
  if (state.analysis) display(state.analysis);
  setStatus("Exited PR diff view.");
}

function useActiveAsBase() {
  const errorEl = byId("diff-error");
  if (!state.previewComplete || !state.preview.text) {
    errorEl.textContent = "The active input preview is truncated or empty; paste the Base input manually.";
    return;
  }
  byId("diff-base").value = state.preview.text;
  errorEl.textContent = "";
}

function wireDiff() {
  byId("diff-toggle").addEventListener("click", () => togglePanel("diff"));
  byId("diff-form").addEventListener("submit", onDiffSubmit);
  byId("diff-clear").addEventListener("click", exitDiff);
  byId("diff-use-current").addEventListener("click", useActiveAsBase);
  byId("diff-copy-base").addEventListener("click", () => {
    byId("diff-head").value = byId("diff-base").value;
    byId("diff-head").focus();
  });
  for (const id of ["diff-base", "diff-head"]) {
    byId(id).addEventListener("input", () => {
      byId("diff-error").textContent = "";
    });
  }
}

// ---------------------------------------------------------------- Graph controls

function setLayout(layout) {
  state.layout = layout;
  for (const button of document.querySelectorAll("[data-layout]")) {
    button.setAttribute("aria-pressed", button.getAttribute("data-layout") === layout ? "true" : "false");
  }
  if (state.analysis) drawGraph();
}

function setScope(scope) {
  state.scope = scope === SCOPE_FULL ? SCOPE_FULL : SCOPE_RISK;
  for (const button of document.querySelectorAll("[data-scope]")) {
    button.setAttribute("aria-pressed", button.getAttribute("data-scope") === state.scope ? "true" : "false");
  }
  if (!state.analysis) return;
  drawGraph();
  selectNode(state.selected);
  setStatus(state.scope === SCOPE_FULL ? "Full graph view (hairball guard caps rendered nodes)." : "Risk-First subgraph view.");
}

function wireGraphControls() {
  for (const button of document.querySelectorAll("[data-layout]")) {
    button.addEventListener("click", () => setLayout(button.getAttribute("data-layout")));
  }
  // Event delegation: one listener for the Risk-First / Full Graph segmented toggle.
  byId("scope-toggle").addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest("[data-scope]") : null;
    if (button) setScope(button.getAttribute("data-scope"));
  });
  byId("scope-lift").addEventListener("click", () => {
    state.capLifted = !state.capLifted;
    if (state.analysis) drawGraph();
  });
  byId("reset-view").addEventListener("click", () => {
    graph.resetView();
    selectNode(null);
  });
}

function exportCaption() {
  const score = state.analysis ? state.analysis.summary.blast_radius_score : 0;
  const mode = state.remediated.length > 0 ? " | WHAT-IF" : state.diff ? " | PR DIFF" : "";
  const scope = state.scope === SCOPE_FULL ? "FULL GRAPH" : "RISK-FIRST";
  return `SUPPLYRADAR | ${state.label.toUpperCase()}${mode} | ${scope} | BLAST RADIUS ${score}/100`;
}

function wireExport() {
  const svg = byId("graph-svg");
  byId("export-svg").addEventListener("click", () => {
    exportSvg(svg, { filename: `supplyradar-${state.slug}-${state.scope}-${state.layout}.svg`, caption: exportCaption() });
    setStatus("Exported standalone SVG.");
  });
  byId("export-png").addEventListener("click", async () => {
    try {
      await exportPng(svg, { filename: `supplyradar-${state.slug}-${state.scope}-${state.layout}@2x.png`, caption: exportCaption(), scale: 2 });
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
  wireDiff();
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
