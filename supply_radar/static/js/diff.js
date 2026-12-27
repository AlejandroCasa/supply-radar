// Visual before/after PR diff: pure graph-mark helpers plus a DOM-safe renderer
// for SupplyDiffResponse payloads from POST /api/v1/diff. No HTML parsing.

import { formatDelta, h } from "./inspector.js";

const ALERT_CATEGORIES = new Set(["typosquatting", "ai_slopsquatting", "mutable_reference"]);
const CATEGORY_LABELS = Object.freeze({
  typosquatting: "Typosquat",
  ai_slopsquatting: "AI slopsquat",
  mutable_reference: "Mutable tag",
});
const VERDICTS = Object.freeze({
  increased_risk: { label: "Risk increased", tone: "critical" },
  reduced_risk: { label: "Risk reduced", tone: "better" },
  unchanged: { label: "Risk unchanged", tone: "safe" },
});

const byId = (id) => document.getElementById(id);

/** Version-independent package identity, mirroring engine/diff.py package_key. */
export function packageKey(ecosystem, name) {
  return `${String(ecosystem).toLowerCase()}\n${String(name).toLowerCase()}`;
}

/** Map head node id -> "added" | "changed" for every non-root node touched by the PR. */
export function diffMarks(headAnalysis, diff) {
  const added = new Set((diff.added_packages || []).map((p) => packageKey(p.ecosystem, p.name)));
  const changed = new Set((diff.version_changes || []).map((p) => packageKey(p.ecosystem, p.name)));
  const roots = new Set(headAnalysis.roots || []);
  const marks = new Map();
  for (const node of headAnalysis.nodes || []) {
    if (roots.has(node.id)) continue;
    const key = packageKey(node.ecosystem, node.name);
    if (added.has(key)) {
      marks.set(node.id, "added");
    } else if (changed.has(key)) {
      marks.set(node.id, "changed");
    }
  }
  return marks;
}

/** Signed blast-radius summary line, e.g. "42 -> 47 (+5)". */
export function scoreLine(delta) {
  return `${delta.base_score} -> ${delta.head_score} (${formatDelta(delta.score_delta)})`;
}

// ---------------------------------------------------------------- Rendering

function chip(label, tone) {
  return h("span", { className: "chip", text: label, attrs: { "data-tone": tone } });
}

function versions(list) {
  return list && list.length > 0 ? list.join(", ") : "unversioned";
}

function row(cells, mark = null) {
  return h("li", { className: "diff-item", attrs: { "data-diff-mark": mark } }, cells);
}

function text(value, className = "diff-text") {
  return h("span", { className, text: value });
}

function packageRow(pkg, mark) {
  return row(
    [
      chip(pkg.direct ? "direct" : "transitive", mark === "added" ? "added" : "removed"),
      text(`${pkg.name}@${versions(pkg.versions)}`, "diff-pkg"),
      text(`${pkg.ecosystem} | ${pkg.license || "no license"} (${pkg.license_category})`),
    ],
    mark,
  );
}

/** Ecosystem-aware move label (PEP 440 / SemVer / Go), empty when unordered. */
function directionLabel(direction) {
  return direction && direction !== "unknown" ? ` (${direction})` : "";
}

function versionRow(change) {
  const move = `${versions(change.base_versions)} -> ${versions(change.head_versions)}`;
  return row(
    [
      chip(change.direct ? "direct" : "transitive", "changed"),
      text(change.name, "diff-pkg"),
      text(`${move}${directionLabel(change.direction)}`),
    ],
    "changed",
  );
}

function vulnRow(vuln, mark) {
  const alias = (vuln.aliases || [])[0];
  return row(
    [
      chip(mark === "resolved" ? "resolved" : vuln.severity, mark === "resolved" ? "better" : vuln.severity),
      text(alias ? `${alias} / ${vuln.advisory_id}` : vuln.advisory_id, "diff-pkg"),
      text(`${vuln.package_name}@${vuln.installed_version ?? "unknown"} | ${vuln.summary}`),
    ],
    mark,
  );
}

function findingRow(finding, mark) {
  return row(
    [
      chip(mark === "resolved" ? "resolved" : finding.severity, mark === "resolved" ? "better" : finding.severity),
      text(CATEGORY_LABELS[finding.category] || finding.category, "diff-pkg"),
      text(finding.title),
    ],
    mark,
  );
}

function licenseRow(change) {
  const before = change.base_category ? `${change.base_license || "none"} (${change.base_category})` : "new package";
  return row(
    [
      chip(change.change === "changed" ? "drift" : "new", "license"),
      text(change.name, "diff-pkg"),
      text(`${before} -> ${change.head_license || "none"} (${change.head_category})`),
    ],
    "license",
  );
}

function fillList(key, items, emptyText) {
  const list = byId(`diff-${key}`);
  if (list) {
    list.replaceChildren(...(items.length > 0 ? items : [h("li", { className: "diff-empty", text: emptyText })]));
  }
  const badge = document.querySelector(`[data-diff-count="${key}"]`);
  if (badge) badge.textContent = String(items.length);
}

function stat(label, value, delta = null) {
  const dd = h("dd", { text: value });
  if (delta !== null) {
    dd.append(
      h("span", {
        className: "kpi-delta",
        text: formatDelta(delta),
        attrs: { "data-delta-tone": delta > 0 ? "worse" : delta < 0 ? "better" : "flat" },
      }),
    );
  }
  return h("div", {}, [h("dt", { text: label }), dd]);
}

function renderHeadline(diff) {
  const delta = diff.blast_radius_delta;
  const verdict = VERDICTS[delta.verdict] || VERDICTS.unchanged;
  const badge = byId("diff-verdict");
  badge.textContent = verdict.label;
  badge.setAttribute("data-tone", verdict.tone);
  byId("diff-stats").replaceChildren(
    stat("Blast radius", `${delta.base_score} -> ${delta.head_score}`, delta.score_delta),
    stat("Nodes", formatDelta(delta.total_nodes_delta)),
    stat("Unpinned", formatDelta(delta.unpinned_delta), delta.unpinned_delta),
    stat("Added direct / transitive", `${diff.added_direct_count} / ${diff.added_transitive_count}`),
  );
}

/** Render a SupplyDiffResponse into the PR diff panel. */
export function renderDiff(diff) {
  renderHeadline(diff);
  fillList("added", (diff.added_packages || []).map((p) => packageRow(p, "added")), "No packages added.");
  fillList("removed", (diff.removed_packages || []).map((p) => packageRow(p, "removed")), "No packages removed.");
  fillList("versions", (diff.version_changes || []).map(versionRow), "No version changes.");
  fillList(
    "cves",
    [
      ...(diff.introduced_vulnerabilities || []).map((v) => vulnRow(v, "introduced")),
      ...(diff.resolved_vulnerabilities || []).map((v) => vulnRow(v, "resolved")),
    ],
    "No CVEs introduced or resolved.",
  );
  const alerts = (items) => (items || []).filter((f) => ALERT_CATEGORIES.has(f.category));
  fillList(
    "alerts",
    [
      ...alerts(diff.introduced_findings).map((f) => findingRow(f, "introduced")),
      ...alerts(diff.resolved_findings).map((f) => findingRow(f, "resolved")),
    ],
    "No new slopsquatting, typosquatting, or mutable-tag alerts.",
  );
  fillList("licenses", ((diff.license_drift || {}).changes || []).map(licenseRow), "No license drift.");
  byId("diff-results").hidden = false;
}

/** Hide the diff results block. */
export function clearDiff() {
  byId("diff-results").hidden = true;
}
