// Live "What-If" remediation toggles. The server (POST /api/v1/whatif) owns the
// exact recalculation; this module renders options and before/after telemetry
// with createElement + textContent only.

import { formatDelta, h } from "./inspector.js";

const SVG_NS = "http://www.w3.org/2000/svg";

export const ACTION_LABELS = Object.freeze({
  pin_fixed_version: "Pin fix",
  relicense_permissive: "Swap to MIT",
  pin_digest: "Pin digest",
});

/** [metric key, label] rows shown in the before/after summary. */
export const SUMMARY_ROWS = Object.freeze([
  ["blast_radius_score", "Blast radius"],
  ["reachable_cves", "Reachable CVEs"],
  ["unpinned_count", "Unpinned"],
  ["copyleft_count", "Copyleft"],
  ["mutable_refs", "Mutable refs"],
  ["license_risks", "License risks"],
]);

const byId = (id) => document.getElementById(id);

/** Deterministic toggle payload for the selected option ids (sorted by id). */
export function selectedRemediations(options, selectedIds) {
  return options
    .filter((option) => selectedIds.has(option.id))
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((option) => ({ action: option.action, node_id: option.node_id }));
}

/** Locally computed signed delta between two WhatIfMetrics objects. */
export function metricsDelta(baseline, simulated) {
  const delta = {};
  for (const key of Object.keys(baseline)) {
    delta[key] = (simulated[key] ?? 0) - (baseline[key] ?? 0);
  }
  return delta;
}

function locateIcon() {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  for (const [tag, attrs] of [
    ["circle", { cx: "8", cy: "8", r: "4.5" }],
    ["path", { d: "M8 1.5v3M8 11.5v3M1.5 8h3M11.5 8h3" }],
  ]) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
    el.setAttribute("fill", "none");
    el.setAttribute("stroke", "currentColor");
    el.setAttribute("stroke-width", "1.2");
    svg.append(el);
  }
  return svg;
}

/**
 * Bind the What-If panel. onChange(remediations) fires whenever the toggle set
 * changes; onLocate(nodeId) traces a remediated node in the graph.
 */
export function createWhatIfPanel({ onChange = () => {}, onLocate = () => {} } = {}) {
  let options = [];
  const selected = new Set();

  function emit() {
    byId("whatif-reset").disabled = selected.size === 0;
    onChange(selectedRemediations(options, selected));
  }

  function optionItem(option) {
    const input = h("input", {
      attrs: { type: "checkbox", role: "switch", "data-option-id": option.id, "aria-label": option.title },
    });
    input.checked = selected.has(option.id);
    input.addEventListener("change", () => {
      if (input.checked) selected.add(option.id);
      else selected.delete(option.id);
      emit();
    });
    const locate = h("button", {
      className: "btn btn-ghost whatif-locate",
      attrs: { type: "button", title: `Trace ${option.package} in the graph`, "aria-label": `Trace ${option.package}` },
    }, [locateIcon()]);
    locate.addEventListener("click", () => onLocate(option.node_id));
    return h("li", { className: "whatif-item", attrs: { "data-action": option.action } }, [
      h("label", { className: "whatif-toggle" }, [
        input,
        h("span", { className: "switch", attrs: { "aria-hidden": "true" } }),
        h("span", { className: "whatif-text" }, [
          h("span", { className: "chip", text: ACTION_LABELS[option.action] || option.action, attrs: { "data-tone": "safe" } }),
          h("span", { className: "whatif-pkg", text: option.package }),
          h("span", { className: "whatif-change", text: `${option.before} -> ${option.after}` }),
        ]),
      ]),
      locate,
    ]);
  }

  function setOptions(next) {
    const signature = (list) => list.map((option) => option.id).join("\n");
    const unchanged = options.length > 0 && signature(options) === signature(next);
    options = [...next];
    const known = new Set(options.map((option) => option.id));
    for (const id of [...selected]) {
      if (!known.has(id)) selected.delete(id);
    }
    byId("whatif-reset").disabled = selected.size === 0;
    // Keep the existing switches (and keyboard focus) when the option set is stable.
    if (unchanged) return;
    byId("whatif-count").textContent = String(options.length);
    byId("whatif-list").replaceChildren(
      ...(options.length > 0
        ? options.map(optionItem)
        : [h("li", { className: "whatif-empty", text: "No deterministic remediations available for this graph." })]),
    );
  }

  function summaryRow(key, label, result) {
    const before = result.baseline[key];
    const after = result.simulated[key];
    const delta = result.delta[key];
    return h("div", { attrs: { "data-metric": key } }, [
      h("dt", { text: label }),
      h("dd", { text: `${before} -> ${after}` }, [
        h("span", {
          className: "kpi-delta",
          text: formatDelta(delta),
          attrs: { "data-delta-tone": delta < 0 ? "better" : delta > 0 ? "worse" : "flat" },
        }),
      ]),
    ]);
  }

  function setResult(result) {
    setOptions(result.options);
    const active = result.applied.length > 0;
    byId("whatif-summary").replaceChildren(...SUMMARY_ROWS.map(([key, label]) => summaryRow(key, label, result)));
    byId("whatif-summary").hidden = !active;
    byId("whatif-caption").textContent = active
      ? `${result.applied.length} remediation(s) simulated offline; graph and KPIs show the projected state.`
      : "Toggle a remediation to recalculate blast radius, CVEs, and drift.";
  }

  function setBusy(busy) {
    byId("whatif-list").setAttribute("aria-busy", busy ? "true" : "false");
  }

  function reset() {
    selected.clear();
    for (const input of byId("whatif-list").querySelectorAll("input[data-option-id]")) input.checked = false;
  }

  byId("whatif-reset").addEventListener("click", () => {
    reset();
    emit();
  });

  return {
    setOptions,
    setResult,
    setBusy,
    /** Clear every toggle without emitting (used when a new analysis loads). */
    clear() {
      reset();
      options = [];
      byId("whatif-summary").hidden = true;
      byId("whatif-reset").disabled = true;
    },
    remediations: () => selectedRemediations(options, selected),
    get activeCount() {
      return selected.size;
    },
  };
}
