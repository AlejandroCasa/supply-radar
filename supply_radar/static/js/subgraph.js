// Pure, DOM-free graph scoping for the cockpit: the default "Risk-First
// Subgraph" (roots + risky nodes + every root-to-risk reachability path), the
// explicit "Full Graph" mode, and a deterministic anti-hairball node-cap guard.
// Every function is side-effect free so `node --test` can exercise 1000+ node
// synthetic graphs without a browser.

export const SCOPE_RISK = "risk";
export const SCOPE_FULL = "full";
export const DEFAULT_NODE_CAP = 140;
export const ZERO_RISK_OVERVIEW = 40;

const SEVERITY_RANK = Object.freeze({ critical: 4, high: 3, medium: 2, low: 1, info: 0 });

// Priority tiers inside the node cap (lower renders first).
const TIER_PINNED = 0;
const TIER_RISKY = 1;
const TIER_PATH = 2;
const TIER_HEALTHY = 3;

function severityOf(item) {
  return SEVERITY_RANK[item.severity] ?? 0;
}

/** Map node id -> highest severity rank across its vulnerabilities and findings. */
export function riskRanks(analysis) {
  const known = new Set((analysis.nodes || []).map((node) => node.id));
  const ranks = new Map();
  const bump = (id, rank) => {
    if (id && known.has(id)) ranks.set(id, Math.max(ranks.get(id) ?? -1, rank));
  };
  for (const vuln of analysis.vulnerabilities || []) bump(vuln.node_id, severityOf(vuln));
  for (const finding of analysis.findings || []) bump(finding.node_id, severityOf(finding));
  return ranks;
}

function adjacencyOf(edges) {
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

/** Every node reachable from ``starts`` following ``links`` (starts included). */
function closure(starts, links) {
  const seen = new Set(starts);
  const queue = [...seen];
  for (let head = 0; head < queue.length; head += 1) {
    for (const next of links.get(queue[head]) || []) {
      if (!seen.has(next)) {
        seen.add(next);
        queue.push(next);
      }
    }
  }
  return seen;
}

/** Declared roots that exist in the graph; depth-0 nodes when none are declared. */
export function rootIds(analysis) {
  const nodes = analysis.nodes || [];
  const known = new Set(nodes.map((node) => node.id));
  const declared = (analysis.roots || []).filter((id) => known.has(id));
  return new Set(declared.length > 0 ? declared : nodes.filter((n) => n.depth === 0).map((n) => n.id));
}

/**
 * Risk-First node set: roots, risky (and pinned) nodes, and every intermediate
 * node lying on some root -> risky path (downstream(roots) n upstream(targets)).
 */
export function riskFirstIds(analysis, { pinned = [] } = {}) {
  const known = new Set((analysis.nodes || []).map((node) => node.id));
  const roots = rootIds(analysis);
  const risky = new Set(riskRanks(analysis).keys());
  const targets = new Set([...risky, ...[...pinned].filter((id) => known.has(id))]);
  const adjacency = adjacencyOf(analysis.edges);
  const downstream = closure(roots, adjacency.outgoing);
  const upstream = closure(targets, adjacency.incoming);
  const keep = new Set([...roots, ...targets]);
  for (const id of downstream) {
    if (upstream.has(id)) keep.add(id);
  }
  return { keep, roots, risky };
}

function impactOf(node) {
  return (node.transitive_reach || 0) + (node.fan_in || 0);
}

function tierOf(id, ctx) {
  if (ctx.roots.has(id) || ctx.pinned.has(id)) return TIER_PINNED;
  if (ctx.ranks.has(id)) return TIER_RISKY;
  return ctx.onPath.has(id) ? TIER_PATH : TIER_HEALTHY;
}

function compareIds(a, b) {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

/**
 * Deterministic priority order: pinned/roots, then risky (most severe first),
 * then path intermediates, then healthy; ties break on shallowest depth,
 * highest impact (transitive reach + fan-in), then id.
 */
export function prioritizeNodes(nodes, ctx) {
  const keyed = nodes.map((node) => ({
    node,
    tier: tierOf(node.id, ctx),
    rank: ctx.ranks.get(node.id) ?? -1,
  }));
  keyed.sort(
    (a, b) =>
      a.tier - b.tier ||
      b.rank - a.rank ||
      (a.node.depth ?? 0) - (b.node.depth ?? 0) ||
      impactOf(b.node) - impactOf(a.node) ||
      compareIds(a.node.id, b.node.id),
  );
  return keyed.map((item) => item.node);
}

/** Keep at most ``cap`` nodes by priority; returns the kept nodes in input order. */
export function applyNodeCap(nodes, ctx, cap = DEFAULT_NODE_CAP) {
  if (!Number.isFinite(cap) || nodes.length <= cap) return nodes;
  const chosen = new Set(prioritizeNodes(nodes, ctx).slice(0, Math.max(0, cap)).map((n) => n.id));
  return nodes.filter((node) => chosen.has(node.id));
}

function scopeCandidates(nodes, scope, ctx, overview) {
  if (scope === SCOPE_FULL) return nodes;
  if (ctx.ranks.size === 0) {
    // Zero findings: roots plus the shallowest healthy overview, never a blank canvas.
    return applyNodeCap(nodes, ctx, Math.max(overview, ctx.onPath.size));
  }
  return nodes.filter((node) => ctx.onPath.has(node.id));
}

/**
 * Project ``analysis`` onto the active cockpit scope.
 * Returns { analysis, scope, total, totalEdges, candidates, shown, risky,
 *           collapsedHealthy, truncated, capped, zeroRisk } where ``analysis`` is
 * a shallow copy whose ``nodes``/``edges`` are the rendered subgraph.
 */
export function projectView(
  analysis,
  { scope = SCOPE_RISK, cap = DEFAULT_NODE_CAP, pinned = [], overview = ZERO_RISK_OVERVIEW } = {},
) {
  const nodes = analysis.nodes || [];
  const edges = analysis.edges || [];
  const pinnedSet = new Set(pinned);
  const { keep, roots, risky } = riskFirstIds(analysis, { pinned: pinnedSet });
  const ctx = { roots, pinned: pinnedSet, ranks: riskRanks(analysis), onPath: keep };
  const normalized = scope === SCOPE_FULL ? SCOPE_FULL : SCOPE_RISK;
  const candidates = scopeCandidates(nodes, normalized, ctx, overview);
  const shownNodes = applyNodeCap(candidates, ctx, cap);
  const shownIds = new Set(shownNodes.map((node) => node.id));
  const shownEdges = edges.filter((e) => shownIds.has(e.source) && shownIds.has(e.target));
  return {
    analysis: { ...analysis, nodes: shownNodes, edges: shownEdges },
    scope: normalized,
    total: nodes.length,
    totalEdges: edges.length,
    candidates: candidates.length,
    shown: shownNodes.length,
    risky: risky.size,
    collapsedHealthy: nodes.length - candidates.length,
    truncated: candidates.length - shownNodes.length,
    capped: shownNodes.length < candidates.length,
    zeroRisk: risky.size === 0,
  };
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function scopePill(view) {
  if (view.scope === SCOPE_FULL) return `Full graph | ${plural(view.total, "node")}`;
  const collapsed = `${plural(view.collapsedHealthy, "healthy node")} collapsed`;
  return view.zeroRisk ? `Zero risk findings | ${collapsed}` : `${plural(view.risky, "risky node")} | ${collapsed}`;
}

function scopeBanner(view) {
  if (view.capped) {
    return `Showing ${view.shown} of ${view.candidates} nodes — hairball guard active (${view.truncated} hidden)`;
  }
  if (view.scope !== SCOPE_FULL && view.zeroRisk) {
    return `No findings in this analysis — showing roots and the shallowest ${view.shown} of ${view.total} nodes`;
  }
  return null;
}

/**
 * Human-readable scope indicators (emoji-free): { pill, banner, note }.
 * ``banner`` is null unless the node-cap guard or zero-risk fallback is active;
 * ``note`` is the compact caption embedded in the SVG (and therefore exports).
 */
export function viewSummary(view) {
  const mode = view.scope === SCOPE_FULL ? "FULL GRAPH" : "RISK-FIRST";
  const note = `${mode} | ${view.shown}/${view.total} NODES${view.capped ? " | HAIRBALL GUARD" : ""}`;
  return { pill: scopePill(view), banner: scopeBanner(view), note };
}
