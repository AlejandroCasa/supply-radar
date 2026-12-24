// Pure radial / layered layout calculators plus a DOM-safe SVG renderer with
// reachability-chain highlighting, zoom, and pan. No HTML string parsing.

const SVG_NS = "http://www.w3.org/2000/svg";

export const VIEW_WIDTH = 1000;
export const VIEW_HEIGHT = 720;

const SLOP_CATEGORIES = new Set(["typosquatting", "ai_slopsquatting"]);
const DRIFT_CATEGORIES = new Set(["mutable_reference", "license_risk"]);
const SEVERITY_RANK = Object.freeze({ critical: 4, high: 3, medium: 2, low: 1, info: 0 });
const LABEL_MAX = 24;
const MIN_ZOOM_WIDTH = VIEW_WIDTH / 4;
const MAX_ZOOM_WIDTH = VIEW_WIDTH * 2.5;
const DRAG_THRESHOLD_PX = 4;

export function severityRank(severity) {
  return SEVERITY_RANK[severity] ?? -1;
}

// ---------------------------------------------------------------- Risk index

function toneFor(entry) {
  if (entry.root) {
    return "root";
  }
  if (entry.rank >= 4) {
    return "critical";
  }
  if (entry.rank === 3) {
    return "high";
  }
  if (entry.rank >= 1) {
    return "moderate";
  }
  return entry.drift ? "drift" : "safe";
}

/** Map node id -> { vulns, findings, slop, drift, tone } for styling and inspection. */
export function buildRiskIndex(analysis) {
  const roots = new Set(analysis.roots || []);
  const index = new Map();
  for (const node of analysis.nodes || []) {
    index.set(node.id, {
      vulns: [],
      findings: [],
      slop: false,
      drift: !node.pinned,
      root: roots.has(node.id),
      rank: -1,
      tone: "safe",
    });
  }
  for (const vuln of analysis.vulnerabilities || []) {
    const entry = index.get(vuln.node_id);
    if (entry) {
      entry.vulns.push(vuln);
      entry.rank = Math.max(entry.rank, severityRank(vuln.severity));
    }
  }
  for (const finding of analysis.findings || []) {
    const entry = finding.node_id ? index.get(finding.node_id) : undefined;
    if (!entry) {
      continue;
    }
    entry.findings.push(finding);
    if (SLOP_CATEGORIES.has(finding.category)) {
      entry.slop = true;
      entry.rank = Math.max(entry.rank, severityRank(finding.severity));
    } else if (DRIFT_CATEGORIES.has(finding.category)) {
      entry.drift = true;
    }
  }
  for (const entry of index.values()) {
    entry.tone = toneFor(entry);
  }
  return index;
}

// ---------------------------------------------------------------- Reachability

export function buildAdjacency(edges) {
  const outgoing = new Map();
  const incoming = new Map();
  for (const { source, target } of edges || []) {
    if (!outgoing.has(source)) outgoing.set(source, []);
    if (!incoming.has(target)) incoming.set(target, []);
    outgoing.get(source).push(target);
    incoming.get(target).push(source);
  }
  return { outgoing, incoming };
}

/** Target plus every node that can reach it (its full upstream blast chain). */
export function upstreamClosure(targetId, adjacency) {
  const seen = new Set([targetId]);
  const queue = [targetId];
  while (queue.length > 0) {
    const current = queue.shift();
    for (const parent of adjacency.incoming.get(current) || []) {
      if (!seen.has(parent)) {
        seen.add(parent);
        queue.push(parent);
      }
    }
  }
  return seen;
}

/** Deterministic shortest root -> ... -> target path (BFS, sorted neighbors). */
export function shortestPath(roots, targetId, adjacency) {
  const previous = new Map();
  const queue = [];
  for (const root of [...roots].sort()) {
    previous.set(root, null);
    queue.push(root);
  }
  while (queue.length > 0) {
    const current = queue.shift();
    if (current === targetId) {
      const path = [];
      for (let step = current; step !== null; step = previous.get(step)) {
        path.unshift(step);
      }
      return path;
    }
    for (const next of [...(adjacency.outgoing.get(current) || [])].sort()) {
      if (!previous.has(next)) {
        previous.set(next, current);
        queue.push(next);
      }
    }
  }
  return [targetId];
}

// ---------------------------------------------------------------- Layout

function barycenter(id, adjacency, position) {
  const parents = (adjacency.incoming.get(id) || []).filter((p) => position.has(p));
  if (parents.length === 0) {
    return 0.5;
  }
  return parents.reduce((sum, p) => sum + position.get(p), 0) / parents.length;
}

/** Group nodes by depth and order each layer by parent barycenter (crossing reduction). */
export function orderLayers(nodes, adjacency) {
  const byDepth = new Map();
  for (const node of nodes) {
    if (!byDepth.has(node.depth)) byDepth.set(node.depth, []);
    byDepth.get(node.depth).push(node);
  }
  const position = new Map();
  const layers = [];
  for (const depth of [...byDepth.keys()].sort((a, b) => a - b)) {
    const ranked = byDepth.get(depth).map((node) => ({ node, key: barycenter(node.id, adjacency, position) }));
    ranked.sort((a, b) => a.key - b.key || a.node.name.localeCompare(b.node.name) || a.node.id.localeCompare(b.node.id));
    ranked.forEach((item, i) => position.set(item.node.id, (i + 0.5) / ranked.length));
    layers.push({ depth, nodes: ranked.map((item) => item.node) });
  }
  return layers;
}

function polar(cx, cy, angle, radius) {
  return { x: cx + Math.cos(angle) * radius, y: cy + Math.sin(angle) * radius };
}

/** Root at the center, one concentric orbit per dependency depth. */
export function radialLayout(nodes, adjacency, width = VIEW_WIDTH, height = VIEW_HEIGHT) {
  const layers = orderLayers(nodes, adjacency);
  const cx = width / 2;
  const cy = height / 2;
  const maxDepth = Math.max(1, ...layers.map((layer) => layer.depth));
  const step = (Math.min(width, height) / 2 - 64) / maxDepth;
  const positions = new Map();
  for (const layer of layers) {
    const count = layer.nodes.length;
    const radius = layer.depth === 0 ? (count > 1 ? 28 : 0) : layer.depth * step;
    layer.nodes.forEach((node, i) => {
      const angle = -Math.PI / 2 + ((i + 0.5) / count) * Math.PI * 2;
      positions.set(node.id, { ...polar(cx, cy, angle, radius), angle, radius });
    });
  }
  const guides = layers
    .filter((layer) => layer.depth > 0)
    .map((layer) => ({ depth: layer.depth, radius: layer.depth * step }));
  return { kind: "radial", cx, cy, positions, guides };
}

/** Depth columns left-to-right, rows ordered by parent barycenter. */
export function layeredLayout(nodes, adjacency, width = VIEW_WIDTH, height = VIEW_HEIGHT) {
  const layers = orderLayers(nodes, adjacency);
  const left = 70;
  const right = 190;
  const top = 64;
  const bottom = 36;
  const columnStep = (width - left - right) / Math.max(1, layers.length - 1);
  const positions = new Map();
  const guides = layers.map((layer, column) => {
    const x = left + column * columnStep;
    layer.nodes.forEach((node, i) => {
      const y = top + ((i + 0.5) / layer.nodes.length) * (height - top - bottom);
      positions.set(node.id, { x, y, angle: 0, radius: 0 });
    });
    return { depth: layer.depth, x };
  });
  return { kind: "layered", positions, guides, top, bottom };
}

function radialEdgePath(source, target, layout) {
  const sameOrbit = Math.abs(source.radius - target.radius) < 1;
  const mid = sameOrbit ? source.radius * 0.55 : (source.radius + target.radius) / 2;
  const startAngle = source.radius === 0 ? target.angle : source.angle;
  const endAngle = target.radius === 0 ? source.angle : target.angle;
  const c1 = polar(layout.cx, layout.cy, startAngle, mid);
  const c2 = polar(layout.cx, layout.cy, endAngle, mid);
  return `M${fmt(source.x)} ${fmt(source.y)} C${fmt(c1.x)} ${fmt(c1.y)} ${fmt(c2.x)} ${fmt(c2.y)} ${fmt(target.x)} ${fmt(target.y)}`;
}

function layeredEdgePath(source, target) {
  const dx = target.x - source.x;
  if (dx > 0) {
    const mx = source.x + dx / 2;
    return `M${fmt(source.x)} ${fmt(source.y)} C${fmt(mx)} ${fmt(source.y)} ${fmt(mx)} ${fmt(target.y)} ${fmt(target.x)} ${fmt(target.y)}`;
  }
  // Same-column or backward edge: bow outward so it stays legible.
  const bow = 60;
  return `M${fmt(source.x)} ${fmt(source.y)} C${fmt(source.x + bow)} ${fmt(source.y - bow / 2)} ${fmt(target.x + bow)} ${fmt(target.y + bow / 2)} ${fmt(target.x)} ${fmt(target.y)}`;
}

export function edgePath(source, target, layout) {
  return layout.kind === "radial" ? radialEdgePath(source, target, layout) : layeredEdgePath(source, target);
}

function fmt(value) {
  return Number(value.toFixed(2));
}

// ---------------------------------------------------------------- SVG helpers

function svgEl(tag, attrs = {}, text = null) {
  const element = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value !== null && value !== undefined) {
      element.setAttribute(key, String(value));
    }
  }
  if (text !== null) {
    element.textContent = text;
  }
  return element;
}

function truncate(text, max = LABEL_MAX) {
  return text.length > max ? `${text.slice(0, max - 3)}...` : text;
}

function nodeRadius(node, info) {
  if (info.root) {
    return 12;
  }
  const reach = Math.min(4, Math.sqrt(node.transitive_reach + node.fan_in) * 1.1);
  return 5.5 + reach + (info.rank >= 3 ? 1.5 : 0);
}

function labelPlacement(pos, radius, layout) {
  if (layout.kind === "layered") {
    return { x: radius + 7, y: 4, anchor: "start" };
  }
  if (pos.radius === 0) {
    return { x: 0, y: radius + 16, anchor: "middle" };
  }
  const cos = Math.cos(pos.angle);
  const sin = Math.sin(pos.angle);
  if (Math.abs(cos) < 0.2) {
    return { x: 0, y: sin > 0 ? radius + 15 : -(radius + 8), anchor: "middle" };
  }
  const offset = radius + 7;
  return { x: cos * offset, y: sin * offset + 4, anchor: cos > 0 ? "start" : "end" };
}

function nodeShape(info, radius) {
  if (info.slop) {
    const s = radius * 1.35;
    return svgEl("path", { class: "node-shape", d: `M0 ${-s} L${s} 0 L0 ${s} L${-s} 0 Z` });
  }
  return svgEl("circle", { class: "node-shape", r: radius });
}

function describeNode(node, info) {
  const version = node.version ? `@${node.version}` : "";
  const flags = [];
  if (info.vulns.length > 0) flags.push(`${info.vulns.length} advisories`);
  if (info.slop) flags.push("slopsquat suspect");
  if (info.drift) flags.push("mutable or copyleft");
  return `${node.name}${version}, depth ${node.depth}${flags.length ? `, ${flags.join(", ")}` : ""}`;
}

const MARK_LABELS = Object.freeze({
  added: "added in head",
  changed: "version changed in head",
  remediated: "what-if remediated",
});

function buildNode(node, info, pos, layout, mark) {
  const radius = nodeRadius(node, info);
  const markLabel = MARK_LABELS[mark];
  const group = svgEl("g", {
    class: "node",
    "data-id": node.id,
    "data-tone": info.tone,
    "data-slop": info.slop ? "true" : null,
    "data-mark": markLabel ? mark : null,
    transform: `translate(${fmt(pos.x)} ${fmt(pos.y)})`,
    tabindex: "0",
    role: "button",
    "aria-label": `${describeNode(node, info)}${markLabel ? `, ${markLabel}` : ""}`,
  });
  group.append(svgEl("title", {}, `${node.name}${node.version ? `@${node.version}` : ""}`));
  group.append(svgEl("circle", { class: "node-focus", r: radius + 7 }));
  group.append(svgEl("circle", { class: "node-mark", r: radius + 4.5 }));
  if (info.drift && !info.root) {
    group.append(svgEl("circle", { class: "node-halo", r: radius + 3.5 }));
  }
  group.append(nodeShape(info, radius));
  const label = labelPlacement(pos, radius, layout);
  group.append(
    svgEl("text", { class: "node-label", x: fmt(label.x), y: fmt(label.y), "text-anchor": label.anchor }, truncate(node.name)),
  );
  return group;
}

function depthLabel(depth) {
  if (depth === 0) return "ROOT";
  if (depth === 1) return "DIRECT";
  return `TRANSITIVE D${depth}`;
}

function buildGuides(layout) {
  const group = svgEl("g", { class: "guides", "aria-hidden": "true" });
  if (layout.kind === "radial") {
    for (const guide of layout.guides) {
      group.append(svgEl("circle", { class: "ring", cx: layout.cx, cy: layout.cy, r: fmt(guide.radius) }));
      group.append(
        svgEl("text", { class: "guide-label", x: layout.cx + 6, y: fmt(layout.cy - guide.radius - 6) }, depthLabel(guide.depth)),
      );
    }
    return group;
  }
  for (const guide of layout.guides) {
    group.append(
      svgEl("line", { class: "column-guide", x1: fmt(guide.x), x2: fmt(guide.x), y1: layout.top - 12, y2: VIEW_HEIGHT - layout.bottom + 12 }),
    );
    group.append(
      svgEl("text", { class: "guide-label", x: fmt(guide.x), y: layout.top - 24, "text-anchor": "middle" }, depthLabel(guide.depth)),
    );
  }
  return group;
}

// ---------------------------------------------------------------- View

/**
 * Create an interactive graph view bound to an <svg>.
 * onSelect(nodeId | null) fires on node click/keyboard activation or background click.
 */
export function createGraphView(svg, { onSelect = () => {} } = {}) {
  const state = {
    adjacency: buildAdjacency([]),
    nodeEls: new Map(),
    edgeEls: [],
    focus: null,
    marks: new Map(),
    view: { x: 0, y: 0, w: VIEW_WIDTH, h: VIEW_HEIGHT },
    drag: null,
    suppressClick: false,
  };
  const root = svgEl("g", { class: "graph-root" });
  svg.setAttribute("data-base-viewbox", `0 0 ${VIEW_WIDTH} ${VIEW_HEIGHT}`);
  svg.replaceChildren(root);

  function applyView() {
    const { x, y, w, h } = state.view;
    svg.setAttribute("viewBox", `${fmt(x)} ${fmt(y)} ${fmt(w)} ${fmt(h)}`);
  }

  /**
   * marks: Map<nodeId, "added" | "changed" | "remediated">; persists across renders.
   * note: optional scope caption drawn inside the SVG so exports carry it too.
   */
  function render(analysis, risk, layoutKind, marks = null, note = null) {
    if (marks) state.marks = marks;
    const nodes = analysis.nodes || [];
    state.adjacency = buildAdjacency(analysis.edges);
    state.nodeEls = new Map();
    state.edgeEls = [];
    if (nodes.length === 0) {
      root.replaceChildren(
        svgEl("text", { class: "graph-empty", x: VIEW_WIDTH / 2, y: VIEW_HEIGHT / 2, "text-anchor": "middle" }, "No dependencies parsed from this input."),
      );
      return;
    }
    const layout = layoutKind === "layered"
      ? layeredLayout(nodes, state.adjacency)
      : radialLayout(nodes, state.adjacency);
    const edgeGroup = svgEl("g", { class: "edges" });
    for (const edge of analysis.edges || []) {
      const source = layout.positions.get(edge.source);
      const target = layout.positions.get(edge.target);
      if (!source || !target) continue;
      const path = svgEl("path", { class: "edge", d: edgePath(source, target, layout) });
      edgeGroup.append(path);
      state.edgeEls.push({ source: edge.source, target: edge.target, el: path });
    }
    const nodeGroup = svgEl("g", { class: "nodes" });
    for (const node of nodes) {
      const element = buildNode(node, risk.get(node.id), layout.positions.get(node.id), layout, state.marks.get(node.id));
      nodeGroup.append(element);
      state.nodeEls.set(node.id, element);
    }
    const layers = [buildGuides(layout), edgeGroup, nodeGroup];
    if (note) {
      layers.push(svgEl("text", { class: "graph-note", x: 16, y: VIEW_HEIGHT - 14 }, note));
    }
    root.replaceChildren(...layers);
    if (state.focus && state.nodeEls.has(state.focus.id)) {
      highlight(state.focus.id, state.focus.trail);
    } else {
      clearHighlight();
    }
  }

  function highlight(targetId, trail = []) {
    const target = state.nodeEls.get(targetId);
    if (!target) {
      clearHighlight();
      return;
    }
    state.focus = { id: targetId, trail };
    const closure = upstreamClosure(targetId, state.adjacency);
    const trailEdges = new Set();
    for (let i = 1; i < trail.length; i += 1) {
      trailEdges.add(`${trail[i - 1]}\n${trail[i]}`);
    }
    root.classList.add("has-focus");
    for (const [id, element] of state.nodeEls) {
      element.classList.toggle("is-path", closure.has(id));
      element.classList.toggle("is-selected", id === targetId);
    }
    for (const { source, target: to, el } of state.edgeEls) {
      el.classList.toggle("is-path", closure.has(source) && closure.has(to));
      el.classList.toggle("is-trail", trailEdges.has(`${source}\n${to}`));
    }
    // Draw the selected node above its neighbors.
    target.parentNode.append(target);
  }

  function clearHighlight() {
    state.focus = null;
    root.classList.remove("has-focus");
    for (const element of state.nodeEls.values()) {
      element.classList.remove("is-path", "is-selected");
    }
    for (const { el } of state.edgeEls) {
      el.classList.remove("is-path", "is-trail");
    }
  }

  function resetView() {
    state.view = { x: 0, y: 0, w: VIEW_WIDTH, h: VIEW_HEIGHT };
    applyView();
  }

  function toSvgPoint(clientX, clientY) {
    const matrix = svg.getScreenCTM();
    if (!matrix) {
      return { x: state.view.x + state.view.w / 2, y: state.view.y + state.view.h / 2 };
    }
    const point = new DOMPoint(clientX, clientY).matrixTransform(matrix.inverse());
    return { x: point.x, y: point.y };
  }

  function zoomAt(point, factor) {
    const { x, y, w, h } = state.view;
    const nextW = Math.min(MAX_ZOOM_WIDTH, Math.max(MIN_ZOOM_WIDTH, w * factor));
    const k = nextW / w;
    state.view = { x: point.x - (point.x - x) * k, y: point.y - (point.y - y) * k, w: nextW, h: h * k };
    applyView();
  }

  function onWheel(event) {
    event.preventDefault();
    zoomAt(toSvgPoint(event.clientX, event.clientY), Math.exp(event.deltaY * 0.0015));
  }

  function onPointerDown(event) {
    if (event.button !== 0) return;
    const matrix = svg.getScreenCTM();
    state.drag = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      origin: { ...state.view },
      scale: matrix ? matrix.a : 1,
      panning: false,
    };
  }

  function onPointerMove(event) {
    const drag = state.drag;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const dx = event.clientX - drag.startX;
    const dy = event.clientY - drag.startY;
    if (!drag.panning && Math.hypot(dx, dy) < DRAG_THRESHOLD_PX) return;
    if (!drag.panning) {
      // Capture only once a real drag starts so plain clicks still hit nodes.
      drag.panning = true;
      svg.setPointerCapture(event.pointerId);
      svg.classList.add("is-panning");
    }
    state.view = { ...drag.origin, x: drag.origin.x - dx / drag.scale, y: drag.origin.y - dy / drag.scale };
    applyView();
  }

  function onPointerUp(event) {
    const drag = state.drag;
    if (!drag || drag.pointerId !== event.pointerId) return;
    state.suppressClick = drag.panning;
    state.drag = null;
    svg.classList.remove("is-panning");
    if (svg.hasPointerCapture(event.pointerId)) {
      svg.releasePointerCapture(event.pointerId);
    }
  }

  function nodeIdFrom(target) {
    const element = target instanceof Element ? target.closest(".node") : null;
    return element ? element.getAttribute("data-id") : null;
  }

  function onClick(event) {
    if (state.suppressClick) {
      state.suppressClick = false;
      return;
    }
    onSelect(nodeIdFrom(event.target));
  }

  function onKeyDown(event) {
    if (event.key === "Escape") {
      onSelect(null);
      return;
    }
    const id = nodeIdFrom(event.target);
    if (id && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      onSelect(id);
    }
  }

  svg.addEventListener("wheel", onWheel, { passive: false });
  svg.addEventListener("pointerdown", onPointerDown);
  svg.addEventListener("pointermove", onPointerMove);
  svg.addEventListener("pointerup", onPointerUp);
  svg.addEventListener("pointercancel", onPointerUp);
  svg.addEventListener("click", onClick);
  svg.addEventListener("keydown", onKeyDown);
  applyView();

  return {
    render,
    setMarks(marks) {
      state.marks = marks || new Map();
    },
    highlight,
    clearHighlight,
    resetView,
    /** True when ``nodeId`` is drawn in the current (possibly scoped) render. */
    has(nodeId) {
      return state.nodeEls.has(nodeId);
    },
    get adjacency() {
      return state.adjacency;
    },
  };
}
