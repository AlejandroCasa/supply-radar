// KPI telemetry, node/path inspector, tabbed risk ledger, and clipboard helper.
// Every element is built with createElement + textContent; no HTML parsing.

import { severityRank } from "./graph.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const SLOP_CATEGORIES = new Set(["typosquatting", "ai_slopsquatting"]);
const TAG_CATEGORIES = new Set(["typosquatting", "ai_slopsquatting", "mutable_reference"]);
const CATEGORY_LABELS = Object.freeze({
  typosquatting: "Typosquat",
  ai_slopsquatting: "AI slopsquat",
  mutable_reference: "Mutable tag",
  license_risk: "License",
  lockfile_signal: "Lockfile signal",
  registry_verification: "Registry check",
  expired_suppression: "Expired suppression",
});
// Detector signals that deserve a more specific label than their category.
const SIGNAL_LABELS = Object.freeze({
  missing_integrity_hash: "Missing integrity hash",
  direct_url_dependency: "Direct URL dependency",
  sdist_only_package: "Sdist-only package",
  npm_lifecycle_script: "Install lifecycle script",
  expired_suppression: "Expired suppression",
  ttl_expired: "Expired suppression",
  unregistered_package: "Unregistered package",
  registry_name_mismatch: "Registry name mismatch",
  yanked_release: "Yanked release",
  deprecated_release: "Deprecated release",
});

/** Human-readable label for a finding: specific signal first, then category. */
export function findingLabel(finding) {
  return SIGNAL_LABELS[finding.signal] || CATEGORY_LABELS[finding.category] || finding.category;
}
const LICENSE_CATEGORIES = Object.freeze([
  ["permissive", "Permissive"],
  ["weak_copyleft", "Weak copyleft"],
  ["copyleft", "Copyleft"],
  ["source_available", "Source-available"],
  ["unknown", "Unknown"],
]);
const TONE_LABELS = Object.freeze({
  root: "Root",
  critical: "Critical",
  high: "High",
  moderate: "Moderate",
  drift: "Drift",
  safe: "Pinned / Safe",
});

const byId = (id) => document.getElementById(id);
let currentPin = "";

/** Minimal safe element factory: text is always assigned via textContent. */
export function h(tag, { className = null, text = null, attrs = {} } = {}, children = []) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== null && text !== undefined) element.textContent = String(text);
  for (const [key, value] of Object.entries(attrs)) {
    if (value !== null && value !== undefined && value !== false) {
      element.setAttribute(key, String(value));
    }
  }
  element.append(...children);
  return element;
}

function chip(label, tone) {
  return h("span", { className: "chip", text: label, attrs: { "data-tone": tone } });
}

function versioned(name, version) {
  return version ? `${name}@${version}` : name;
}

function sortedVulns(vulns) {
  return [...vulns].sort(
    (a, b) =>
      severityRank(b.severity) - severityRank(a.severity) ||
      (b.cvss_score ?? 0) - (a.cvss_score ?? 0) ||
      a.advisory_id.localeCompare(b.advisory_id),
  );
}

function sortedFindings(findings) {
  return [...findings].sort(
    (a, b) => severityRank(b.severity) - severityRank(a.severity) || a.id.localeCompare(b.id),
  );
}

// ---------------------------------------------------------------- KPIs

/** Headline KPI numbers; every metric is "higher is riskier" except nodes (neutral). */
export function kpiMetrics(analysis) {
  const summary = analysis.summary;
  const findings = analysis.findings || [];
  const licenses = analysis.license_breakdown || {};
  return {
    blast: summary.blast_radius_score,
    nodes: summary.total_nodes,
    cves: (analysis.vulnerabilities || []).filter((v) => (v.reachability_paths || []).length > 0).length,
    slop: findings.filter((f) => SLOP_CATEGORIES.has(f.category)).length,
    drift: (licenses.copyleft || 0) + (licenses.weak_copyleft || 0) + summary.unpinned_count,
  };
}

/** Signed delta label: +3, -12, or 0 (ASCII only). */
export function formatDelta(value) {
  if (value > 0) return `+${value}`;
  if (value < 0) return `-${Math.abs(value)}`;
  return "0";
}

/** Tone for a signed delta where an increase means more risk. */
export function deltaTone(key, value) {
  if (key === "nodes" || value === 0) return "flat";
  return value > 0 ? "worse" : "better";
}

function setKpiDelta(card, key, delta, label) {
  const badge = card.querySelector("[data-kpi-delta]");
  if (!badge) return;
  if (delta === null) {
    badge.hidden = true;
    badge.textContent = "";
    return;
  }
  badge.hidden = false;
  badge.textContent = formatDelta(delta);
  badge.setAttribute("data-delta-tone", deltaTone(key, delta));
  badge.setAttribute("title", `Change vs ${label}`);
}

function setKpi(key, { value, sub, tone = null, meter = null, delta = null, deltaLabel = "baseline" }) {
  const card = document.querySelector(`[data-kpi="${key}"]`);
  if (!card) return;
  card.querySelector("[data-kpi-value]").textContent = value;
  card.querySelector("[data-kpi-sub]").textContent = sub;
  setKpiDelta(card, key, delta, deltaLabel);
  if (tone) {
    card.setAttribute("data-tone", tone);
  } else {
    card.removeAttribute("data-tone");
  }
  const fill = card.querySelector("[data-kpi-meter]");
  if (fill && meter !== null) {
    fill.style.width = `${Math.max(0, Math.min(100, meter))}%`;
  }
}

function countBy(items, predicate) {
  return items.reduce((total, item) => total + (predicate(item) ? 1 : 0), 0);
}

function worstTone(items) {
  if (items.some((item) => item.severity === "critical")) return "critical";
  return items.length > 0 ? "high" : null;
}

/**
 * Render KPI telemetry. When baseline (another analysis) is given, each card
 * also shows a signed "+N / -N" delta badge versus that baseline.
 */
export function renderKpis(analysis, { baseline = null, baselineLabel = "baseline" } = {}) {
  const summary = analysis.summary;
  const vulns = analysis.vulnerabilities || [];
  const findings = analysis.findings || [];
  const licenses = analysis.license_breakdown || {};
  const score = summary.blast_radius_score;
  const now = kpiMetrics(analysis);
  const before = baseline ? kpiMetrics(baseline) : null;
  const delta = (key) => (before ? now[key] - before[key] : null);
  const extra = (key) => ({ delta: delta(key), deltaLabel: baselineLabel });
  setKpi("blast", {
    value: String(score),
    sub: `max depth ${summary.max_depth} | ${summary.total_edges} edges`,
    tone: score >= 70 ? "critical" : score >= 40 ? "high" : null,
    meter: score,
    ...extra("blast"),
  });
  setKpi("nodes", {
    value: `${summary.direct_count} / ${summary.transitive_count}`,
    sub: `${summary.total_nodes} total | ${summary.root_count} root`,
    ...extra("nodes"),
  });
  const reachable = vulns.filter((v) => (v.reachability_paths || []).length > 0);
  setKpi("cves", {
    value: String(reachable.length),
    sub: `${countBy(reachable, (v) => v.severity === "critical")} critical | ${countBy(reachable, (v) => v.severity === "high")} high | ${vulns.length} matched`,
    tone: worstTone(reachable),
    ...extra("cves"),
  });
  const slop = findings.filter((f) => SLOP_CATEGORIES.has(f.category));
  setKpi("slop", {
    value: String(slop.length),
    sub: `${countBy(slop, (f) => f.category === "typosquatting")} typosquat | ${countBy(slop, (f) => f.category === "ai_slopsquatting")} AI-hallucinated`,
    tone: worstTone(slop),
    ...extra("slop"),
  });
  const copyleft = (licenses.copyleft || 0) + (licenses.weak_copyleft || 0);
  const unpinned = summary.unpinned_count;
  setKpi("drift", {
    value: `${copyleft} / ${unpinned}`,
    sub: `${countBy(findings, (f) => f.category === "mutable_reference")} mutable refs | ${licenses.unknown || 0} unknown licenses`,
    tone: copyleft + unpinned > 0 ? "license" : null,
    ...extra("drift"),
  });
}

// ---------------------------------------------------------------- Inspector

function metaRow(label, value) {
  return h("div", {}, [h("dt", { text: label }), h("dd", { text: value })]);
}

function chevron() {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "crumb-sep");
  svg.setAttribute("viewBox", "0 0 10 10");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", "M3.5 2 6.5 5 3.5 8");
  path.setAttribute("fill", "none");
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", "1.2");
  svg.append(path);
  return svg;
}

function renderPath(path, selectedId, nodesById, onSelectNode) {
  const items = path.map((id, index) => {
    const node = nodesById.get(id);
    const crumb = h("button", {
      className: "crumb",
      text: node ? node.name : id,
      attrs: { type: "button", title: node ? versioned(node.name, node.version) : id, "aria-current": id === selectedId ? "true" : null },
    });
    crumb.addEventListener("click", () => onSelectNode(id));
    return h("li", {}, index > 0 ? [chevron(), crumb] : [crumb]);
  });
  byId("inspector-path").replaceChildren(...items);
}

function vulnItem(vuln) {
  const aliases = (vuln.aliases || []).join(", ");
  const fix = vuln.fixed_version ? `fixed in ${vuln.fixed_version}` : "no fixed release";
  return h("li", {}, [
    h("div", { className: "finding-title" }, [
      chip(vuln.severity, vuln.severity),
      h("span", { text: `${vuln.advisory_id}${aliases ? ` (${aliases})` : ""}` }),
    ]),
    h("p", { className: "finding-detail", text: `${vuln.summary}. Installed ${vuln.installed_version ?? "unknown"}, ${fix}.` }),
  ]);
}

function findingItem(finding) {
  return h("li", {}, [
    h("div", { className: "finding-title" }, [
      chip(findingLabel(finding), finding.category === "license_risk" ? "license" : finding.severity),
      h("span", { text: finding.title }),
    ]),
    h("p", { className: "finding-detail", text: [...(finding.evidence || []), finding.remediation].join(" ") }),
  ]);
}

function renderFindings(info) {
  const items = [...sortedVulns(info.vulns).map(vulnItem), ...sortedFindings(info.findings).map(findingItem)];
  if (items.length === 0) {
    items.push(h("li", { className: "muted", text: "No advisories or heuristics matched in the offline catalogs." }));
  }
  byId("inspector-findings").replaceChildren(...items);
}

function renderPin(info) {
  const pins = [...new Set(info.vulns.map((v) => v.recommended_pin).filter(Boolean))];
  currentPin = pins.join("\n");
  byId("inspector-pin").textContent = currentPin || "No pin required";
  byId("copy-pin").disabled = !currentPin;
  byId("copy-pin-label").textContent = "Copy";
}

/** Render the inspector for { node, info, path, nodesById } or the empty state for null. */
export function renderInspector(selection, { onSelectNode = () => {} } = {}) {
  const empty = byId("inspector-empty");
  const body = byId("inspector-body");
  if (!selection) {
    empty.hidden = false;
    body.hidden = true;
    currentPin = "";
    return;
  }
  const { node, info, path, nodesById } = selection;
  empty.hidden = true;
  body.hidden = false;
  byId("inspector-name").textContent = versioned(node.name, node.version);
  const tone = byId("inspector-tone");
  tone.textContent = info.slop ? `${TONE_LABELS[info.tone]} | Slopsquat` : TONE_LABELS[info.tone];
  tone.setAttribute("data-tone", info.tone);
  byId("inspector-meta").replaceChildren(
    metaRow("name", node.name),
    metaRow("version", node.version ?? "--"),
    metaRow("ecosystem", node.ecosystem),
    metaRow("depth", String(node.depth)),
    metaRow("fan_in", String(node.fan_in)),
    metaRow("fan_out", String(node.fan_out)),
    metaRow("transitive_reach", String(node.transitive_reach)),
    metaRow("license", node.license ?? "unknown"),
    metaRow("pinned", node.pinned ? "yes" : "no"),
    metaRow("tag", node.tag ?? "--"),
  );
  renderPath(path, node.id, nodesById, onSelectNode);
  renderFindings(info);
  renderPin(info);
}

/** Copy text to the clipboard; falls back to selecting the text for manual copy. */
export async function copyToClipboard(text, fallbackElement = null) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    if (fallbackElement) {
      const range = document.createRange();
      range.selectNodeContents(fallbackElement);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
    return false;
  }
}

export function initInspector() {
  const button = byId("copy-pin");
  button.addEventListener("click", async () => {
    if (!currentPin) return;
    const copied = await copyToClipboard(currentPin, byId("inspector-pin"));
    byId("copy-pin-label").textContent = copied ? "Copied" : "Press Ctrl+C";
  });
}

// ---------------------------------------------------------------- Ledger

function ledgerRow(nodeId, cells, onActivate) {
  const row = h("button", { className: "ledger-row", attrs: { type: "button", "data-node-id": nodeId } }, cells);
  row.addEventListener("click", onActivate);
  return h("li", {}, [row]);
}

function emptyRow(text) {
  return h("li", { className: "ledger-empty", text });
}

function vulnRow(vuln, onSelectNode) {
  const paths = vuln.reachability_paths || [];
  const alias = (vuln.aliases || [])[0];
  const reach = paths.length > 0 ? `depth ${vuln.shortest_depth} | ${paths.length} path${paths.length === 1 ? "" : "s"}` : "unreachable";
  return ledgerRow(
    vuln.node_id,
    [
      chip(vuln.severity, vuln.severity),
      h("span", { className: "ledger-id", text: alias ? `${alias} / ${vuln.advisory_id}` : vuln.advisory_id }),
      h("span", { className: "ledger-pkg", text: versioned(vuln.package_name, vuln.installed_version) }),
      h("span", { className: "ledger-text", text: `${vuln.summary} | ${reach}` }),
      h("span", { className: "ledger-fix", text: vuln.recommended_pin || "no fix available" }),
    ],
    () => onSelectNode(vuln.node_id, paths[0] || null),
  );
}

function findingRow(finding, onSelectNode) {
  const fix = finding.matched_package ? `use ${finding.matched_package}` : finding.signal;
  return ledgerRow(
    finding.node_id || "",
    [
      chip(finding.severity, finding.severity),
      h("span", { className: "ledger-id", text: findingLabel(finding) }),
      h("span", { className: "ledger-pkg", text: finding.package }),
      h("span", { className: "ledger-text", text: finding.title }),
      h("span", { className: "ledger-fix", text: fix }),
    ],
    () => onSelectNode(finding.node_id || null),
  );
}

function renderLicense(analysis, onSelectNode) {
  const breakdown = analysis.license_breakdown || {};
  const total = breakdown.total || 0;
  const segments = [];
  const counts = [];
  for (const [key, label] of LICENSE_CATEGORIES) {
    const count = breakdown[key] || 0;
    const pct = total > 0 ? Math.round((count / total) * 100) : 0;
    if (count > 0) {
      const segment = h("span", { className: "license-seg", attrs: { "data-license": key, title: `${label}: ${count} (${pct}%)` } });
      segment.style.flexGrow = String(count);
      segments.push(segment);
    }
    counts.push(
      h("div", { attrs: { "data-license": key } }, [
        h("dt", { text: label }),
        h("dd", { text: String(count) }, [h("span", { className: "pct", text: `${pct}%` })]),
      ]),
    );
  }
  byId("license-bar").replaceChildren(...segments);
  byId("license-counts").replaceChildren(...counts);
  const risky = sortedFindings((analysis.findings || []).filter((f) => f.category === "license_risk"));
  byId("ledger-license").replaceChildren(
    ...(risky.length > 0 ? risky.map((f) => findingRow(f, onSelectNode)) : [emptyRow("No copyleft or unknown-license risks flagged.")]),
  );
}

function setCount(key, value) {
  const badge = document.querySelector(`[data-count="${key}"]`);
  if (badge) badge.textContent = String(value);
}

/** Render all ledger tabs. preview = { text, caption }. */
export function renderLedger(analysis, preview, { onSelectNode = () => {} } = {}) {
  const vulns = sortedVulns(analysis.vulnerabilities || []);
  byId("ledger-vulns").replaceChildren(
    ...(vulns.length > 0 ? vulns.map((v) => vulnRow(v, onSelectNode)) : [emptyRow("No OSV advisories matched the offline catalog.")]),
  );
  setCount("vulns", vulns.length);
  const tagged = sortedFindings((analysis.findings || []).filter((f) => TAG_CATEGORIES.has(f.category)));
  byId("ledger-slop").replaceChildren(
    ...(tagged.length > 0 ? tagged.map((f) => findingRow(f, onSelectNode)) : [emptyRow("No slopsquatting, typosquatting, or mutable tags detected.")]),
  );
  setCount("slop", tagged.length);
  renderLicense(analysis, onSelectNode);
  byId("input-caption").textContent = preview.caption;
  byId("input-preview").textContent = preview.text;
}

export function markLedgerSelection(nodeId) {
  for (const row of document.querySelectorAll(".ledger-row")) {
    const active = nodeId !== null && row.getAttribute("data-node-id") === nodeId;
    if (active) {
      row.setAttribute("aria-current", "true");
    } else {
      row.removeAttribute("aria-current");
    }
  }
}

// ---------------------------------------------------------------- Tabs

function activateTab(tabs, next, focus) {
  for (const tab of tabs) {
    const selected = tab === next;
    tab.setAttribute("aria-selected", selected ? "true" : "false");
    tab.tabIndex = selected ? 0 : -1;
    byId(tab.getAttribute("aria-controls")).hidden = !selected;
  }
  if (focus) next.focus();
}

export function initTabs() {
  const tabs = [...document.querySelectorAll('#risk-ledger [role="tab"]')];
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => activateTab(tabs, tab, false));
    tab.addEventListener("keydown", (event) => {
      const moves = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 };
      if (!(event.key in moves)) return;
      event.preventDefault();
      activateTab(tabs, tabs[(moves[event.key] + tabs.length) % tabs.length], true);
    });
  });
}
