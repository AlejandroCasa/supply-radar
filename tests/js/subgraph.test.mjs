// node --test suite for the cockpit's Risk-First subgraph, Full Graph scope,
// and anti-hairball node-cap guard (pure ES module helpers, no DOM).

import assert from "node:assert/strict";
import { describe, test } from "node:test";

const js = new URL("../../supply_radar/static/js/", import.meta.url);
const {
  DEFAULT_NODE_CAP,
  SCOPE_FULL,
  SCOPE_RISK,
  ZERO_RISK_OVERVIEW,
  applyNodeCap,
  prioritizeNodes,
  projectView,
  riskFirstIds,
  riskRanks,
  rootIds,
  viewSummary,
} = await import(new URL("subgraph.js", js));
const { findingLabel } = await import(new URL("inspector.js", js));

// ------------------------------------------------------------------ fixtures

function node(id, depth, extra = {}) {
  return { id, name: id, depth, transitive_reach: 0, fan_in: 0, pinned: true, ...extra };
}

function edge(source, target) {
  return { source, target };
}

/**
 * root -> a -> b (CVE high)       root -> c -> d (healthy)
 * root -> f -> b (diamond)        a -> e (healthy)     b -> g (healthy child)
 * orphan x (healthy, unreachable)
 */
function smallGraph() {
  return {
    roots: ["root"],
    nodes: [
      node("root", 0),
      node("a", 1),
      node("c", 1),
      node("f", 1),
      node("b", 2),
      node("d", 2),
      node("e", 2),
      node("g", 3),
      node("x", 1),
    ],
    edges: [
      edge("root", "a"),
      edge("root", "c"),
      edge("root", "f"),
      edge("a", "b"),
      edge("f", "b"),
      edge("c", "d"),
      edge("a", "e"),
      edge("b", "g"),
    ],
    vulnerabilities: [{ node_id: "b", severity: "high" }],
    findings: [],
  };
}

/** Deterministic linear congruential generator. */
function lcg(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 2 ** 32;
  };
}

/**
 * Synthetic lockfile-shaped DAG: 1 root, 8 direct deps, the rest spread over
 * depths 2..6, each with 1-2 parents from the previous layer. ``riskEvery``
 * attaches a finding/CVE to every k-th non-root node (0 = zero risk).
 */
function syntheticGraph(size, { riskEvery = 0, seed = 7, criticalEvery = 0 } = {}) {
  const random = lcg(seed);
  const nodes = [node("pkg-0000", 0, { transitive_reach: size - 1 })];
  const edges = [];
  const layers = [["pkg-0000"]];
  for (let i = 1; i < size; i += 1) {
    const depth = i <= 8 ? 1 : 2 + Math.floor(((i - 9) / Math.max(1, size - 9)) * 5);
    while (layers.length <= depth) layers.push([]);
    const id = `pkg-${String(i).padStart(4, "0")}`;
    nodes.push(node(id, depth, { transitive_reach: Math.floor(random() * 50), fan_in: 1 + Math.floor(random() * 4) }));
    const parents = layers[depth - 1];
    const first = parents[Math.floor(random() * parents.length)];
    edges.push(edge(first, id));
    if (parents.length > 1 && random() < 0.4) {
      const second = parents[Math.floor(random() * parents.length)];
      if (second !== first) edges.push(edge(second, id));
    }
    layers[depth].push(id);
  }
  const vulnerabilities = [];
  const findings = [];
  if (riskEvery > 0) {
    for (let i = riskEvery; i < size; i += riskEvery) {
      const id = nodes[i].id;
      if (criticalEvery > 0 && i % criticalEvery === 0) {
        vulnerabilities.push({ node_id: id, severity: "critical" });
      } else if (i % 2 === 0) {
        vulnerabilities.push({ node_id: id, severity: "medium" });
      } else {
        findings.push({ node_id: id, severity: "low", category: "lockfile_signal", signal: "missing_integrity_hash" });
      }
    }
  }
  return { roots: ["pkg-0000"], nodes, edges, vulnerabilities, findings };
}

const ids = (view) => view.analysis.nodes.map((n) => n.id).sort();

function edgesAreInduced(view) {
  const shown = new Set(view.analysis.nodes.map((n) => n.id));
  return view.analysis.edges.every((e) => shown.has(e.source) && shown.has(e.target));
}

function upstreamWithin(view, target) {
  const parents = new Map();
  for (const { source, target: to } of view.analysis.edges) {
    if (!parents.has(to)) parents.set(to, []);
    parents.get(to).push(source);
  }
  const seen = new Set([target]);
  const queue = [target];
  while (queue.length) {
    for (const p of parents.get(queue.shift()) || []) {
      if (!seen.has(p)) {
        seen.add(p);
        queue.push(p);
      }
    }
  }
  return seen;
}

// ------------------------------------------------------------------ risk-first

describe("Risk-First subgraph extraction", () => {
  test("keeps roots, risky nodes, and every root-to-risk path intermediate", () => {
    const view = projectView(smallGraph());
    assert.equal(view.scope, SCOPE_RISK);
    assert.deepEqual(ids(view), ["a", "b", "f", "root"]);
    assert.deepEqual(
      view.analysis.edges.map((e) => `${e.source}>${e.target}`).sort(),
      ["a>b", "f>b", "root>a", "root>f"],
    );
    assert.equal(view.total, 9);
    assert.equal(view.risky, 1);
    assert.equal(view.collapsedHealthy, 5); // c, d, e, g, x
    assert.equal(view.truncated, 0);
    assert.equal(view.capped, false);
    assert.equal(view.zeroRisk, false);
  });

  test("non-CVE findings (lockfile signals, licenses) count as risk", () => {
    const graph = smallGraph();
    graph.findings.push({ node_id: "d", severity: "medium", category: "lockfile_signal", signal: "npm_lifecycle_script" });
    graph.findings.push({ node_id: null, severity: "high", category: "expired_suppression", signal: "ttl_expired" });
    const view = projectView(graph);
    assert.deepEqual(ids(view), ["a", "b", "c", "d", "f", "root"]);
    assert.equal(view.risky, 2);
    assert.equal(view.collapsedHealthy, 3);
  });

  test("risky nodes unreachable from roots are still shown", () => {
    const graph = smallGraph();
    graph.findings.push({ node_id: "x", severity: "high", category: "typosquatting", signal: "edit_distance" });
    assert.ok(ids(projectView(graph)).includes("x"));
  });

  test("pinned nodes (diff marks, selections) are kept with their chains", () => {
    const view = projectView(smallGraph(), { pinned: ["d", "ghost-id"] });
    assert.deepEqual(ids(view), ["a", "b", "c", "d", "f", "root"]);
  });

  test("risk ranks take the max severity across vulns and findings", () => {
    const graph = smallGraph();
    graph.findings.push({ node_id: "b", severity: "critical", category: "ai_slopsquatting" });
    graph.findings.push({ node_id: "missing", severity: "critical", category: "ai_slopsquatting" });
    assert.deepEqual([...riskRanks(graph).entries()], [["b", 4]]);
  });

  test("falls back to depth-0 nodes when roots are undeclared", () => {
    const graph = { ...smallGraph(), roots: [] };
    assert.deepEqual([...rootIds(graph)], ["root"]);
    assert.deepEqual([...riskFirstIds(graph).keep].sort(), ["a", "b", "f", "root"]);
  });

  test("empty analysis yields an empty, non-throwing view", () => {
    const view = projectView({ nodes: [], edges: [], roots: [] });
    assert.equal(view.shown, 0);
    assert.equal(view.zeroRisk, true);
    assert.equal(view.capped, false);
  });

  test("every kept risky node stays connected to a root inside the view", () => {
    const graph = syntheticGraph(600, { riskEvery: 97 });
    const view = projectView(graph, { cap: Infinity });
    for (const risky of riskRanks(graph).keys()) {
      assert.ok(upstreamWithin(view, risky).has("pkg-0000"), `${risky} reachable from root in view`);
    }
  });
});

// ------------------------------------------------------------------ zero risk

describe("zero-finding graphs", () => {
  test("show roots plus a capped shallow overview instead of a blank canvas", () => {
    const graph = syntheticGraph(300);
    const view = projectView(graph);
    assert.equal(view.zeroRisk, true);
    assert.equal(view.shown, ZERO_RISK_OVERVIEW);
    const shown = new Set(ids(view));
    assert.ok(shown.has("pkg-0000"));
    const maxShownDepth = Math.max(...view.analysis.nodes.map((n) => n.depth));
    const minHiddenDepth = Math.min(...graph.nodes.filter((n) => !shown.has(n.id)).map((n) => n.depth));
    assert.ok(maxShownDepth <= minHiddenDepth, "overview prefers the shallowest nodes");
    assert.equal(view.collapsedHealthy, 300 - ZERO_RISK_OVERVIEW);
    const summary = viewSummary(view);
    assert.equal(summary.pill, "Zero risk findings | 260 healthy nodes collapsed");
    assert.match(summary.banner, /^No findings in this analysis/);
  });

  test("tiny zero-risk graphs render whole", () => {
    const view = projectView({ ...smallGraph(), vulnerabilities: [] });
    assert.equal(view.shown, 9);
    assert.equal(view.collapsedHealthy, 0);
  });

  test("overview size is configurable", () => {
    assert.equal(projectView(syntheticGraph(300), { overview: 12 }).shown, 12);
  });
});

// ------------------------------------------------------------------ full toggle

describe("Full Graph toggle vs Risk-First", () => {
  test("full scope renders every node when under the cap", () => {
    const view = projectView(smallGraph(), { scope: SCOPE_FULL });
    assert.equal(view.scope, SCOPE_FULL);
    assert.equal(view.shown, 9);
    assert.equal(view.analysis.edges.length, 8);
    assert.equal(view.collapsedHealthy, 0);
    const summary = viewSummary(view);
    assert.equal(summary.pill, "Full graph | 9 nodes");
    assert.equal(summary.banner, null);
    assert.equal(summary.note, "FULL GRAPH | 9/9 NODES");
  });

  test("risk-first is a strict subset of full on a mixed graph", () => {
    const graph = syntheticGraph(400, { riskEvery: 37 });
    const risk = new Set(ids(projectView(graph, { cap: Infinity })));
    const full = new Set(ids(projectView(graph, { scope: SCOPE_FULL, cap: Infinity })));
    assert.equal(full.size, 400);
    assert.ok(risk.size < full.size);
    for (const id of risk) assert.ok(full.has(id));
  });

  test("unknown scopes normalize to risk-first", () => {
    assert.equal(projectView(smallGraph(), { scope: "bogus" }).scope, SCOPE_RISK);
  });

  test("projection never mutates the input analysis", () => {
    const graph = smallGraph();
    const snapshot = JSON.stringify(graph);
    projectView(graph, { scope: SCOPE_FULL, cap: 3 });
    projectView(graph);
    assert.equal(JSON.stringify(graph), snapshot);
  });
});

// ------------------------------------------------------------------ hairball guard

describe("anti-hairball node-cap guard", () => {
  test("full graph of 1000 nodes is capped at the default cap", () => {
    const graph = syntheticGraph(1000, { riskEvery: 50 });
    const view = projectView(graph, { scope: SCOPE_FULL });
    assert.equal(DEFAULT_NODE_CAP, 140);
    assert.equal(view.shown, DEFAULT_NODE_CAP);
    assert.equal(view.candidates, 1000);
    assert.equal(view.truncated, 860);
    assert.equal(view.capped, true);
    assert.ok(edgesAreInduced(view));
    const shown = new Set(ids(view));
    assert.ok(shown.has("pkg-0000"), "root always survives the cap");
    for (const risky of riskRanks(graph).keys()) assert.ok(shown.has(risky), `risky ${risky} kept`);
    const summary = viewSummary(view);
    assert.equal(summary.banner, "Showing 140 of 1000 nodes — hairball guard active (860 hidden)");
    assert.equal(summary.note, "FULL GRAPH | 140/1000 NODES | HAIRBALL GUARD");
  });

  test("risk-first on 1200 nodes with many findings prioritizes severity", () => {
    const graph = syntheticGraph(1200, { riskEvery: 3, criticalEvery: 45 });
    const view = projectView(graph);
    assert.equal(view.shown, DEFAULT_NODE_CAP);
    assert.ok(view.candidates > DEFAULT_NODE_CAP);
    assert.equal(view.truncated, view.candidates - DEFAULT_NODE_CAP);
    assert.ok(edgesAreInduced(view));
    const shown = new Set(ids(view));
    const criticals = graph.vulnerabilities.filter((v) => v.severity === "critical").map((v) => v.node_id);
    assert.ok(criticals.length > 0 && criticals.length < DEFAULT_NODE_CAP);
    for (const id of criticals) assert.ok(shown.has(id), `critical ${id} kept`);
    const mediums = graph.vulnerabilities.filter((v) => v.severity === "medium").map((v) => v.node_id);
    assert.ok(mediums.some((id) => !shown.has(id)), "fixture overflows the cap with mediums");
    const lows = graph.findings.map((f) => f.node_id);
    assert.ok(lows.every((id) => !shown.has(id)), "lower severities fill only after higher ones");
    assert.match(viewSummary(view).pill, /^\d+ risky nodes \| \d+ healthy nodes collapsed$/);
    assert.match(viewSummary(view).banner, /hairball guard active/);
  });

  test("cap enforcement is deterministic and input-order independent", () => {
    const graph = syntheticGraph(900, { riskEvery: 29 });
    const first = ids(projectView(graph, { scope: SCOPE_FULL }));
    const second = ids(projectView(graph, { scope: SCOPE_FULL }));
    const reversed = { ...graph, nodes: [...graph.nodes].reverse(), edges: [...graph.edges].reverse() };
    assert.deepEqual(first, second);
    assert.deepEqual(first, ids(projectView(reversed, { scope: SCOPE_FULL })));
  });

  test("cap is configurable via a pure parameter and Infinity disables it", () => {
    const graph = syntheticGraph(800, { riskEvery: 40 });
    assert.equal(projectView(graph, { scope: SCOPE_FULL, cap: 60 }).shown, 60);
    assert.equal(projectView(graph, { scope: SCOPE_FULL, cap: 120 }).shown, 120);
    const unlimited = projectView(graph, { scope: SCOPE_FULL, cap: Infinity });
    assert.equal(unlimited.shown, 800);
    assert.equal(unlimited.capped, false);
    assert.equal(viewSummary(unlimited).banner, null);
  });

  test("healthy fill after risk prefers shallow, high-impact nodes", () => {
    const graph = syntheticGraph(1000, { riskEvery: 100 });
    const view = projectView(graph, { scope: SCOPE_FULL });
    const shown = new Set(ids(view));
    for (const n of graph.nodes.filter((item) => item.depth === 1)) assert.ok(shown.has(n.id), `direct dep ${n.id} kept`);
    const ranks = riskRanks(graph);
    const deepest = Math.max(...graph.nodes.map((n) => n.depth));
    const deepHealthy = view.analysis.nodes.filter((n) => n.depth === deepest && !ranks.has(n.id));
    assert.ok(deepHealthy.length < 5, "deep healthy leaves are the first to be trimmed");
  });

  test("pinned nodes survive the cap ahead of risky nodes", () => {
    const graph = syntheticGraph(1000, { riskEvery: 2 });
    const view = projectView(graph, { scope: SCOPE_FULL, cap: 30, pinned: ["pkg-0999"] });
    assert.ok(ids(view).includes("pkg-0999"));
    assert.equal(view.shown, 30);
  });

  test("projects a 1200-node graph quickly", () => {
    const graph = syntheticGraph(1200, { riskEvery: 7 });
    const start = performance.now();
    for (let i = 0; i < 5; i += 1) {
      projectView(graph);
      projectView(graph, { scope: SCOPE_FULL });
    }
    assert.ok(performance.now() - start < 2000);
  });
});

// ------------------------------------------------------------------ primitives

describe("prioritization primitives", () => {
  const ctx = {
    roots: new Set(["r"]),
    pinned: new Set(["p"]),
    ranks: new Map([
      ["hi", 3],
      ["crit", 4],
    ]),
    onPath: new Set(["mid"]),
  };
  const nodes = [
    node("zz", 1, { transitive_reach: 1 }),
    node("aa", 1, { transitive_reach: 1 }),
    node("big", 1, { transitive_reach: 30 }),
    node("deep", 4),
    node("mid", 3),
    node("hi", 5),
    node("crit", 6),
    node("p", 7),
    node("r", 0),
  ];

  test("orders by tier, severity, depth, impact, then id", () => {
    assert.deepEqual(
      prioritizeNodes(nodes, ctx).map((n) => n.id),
      ["r", "p", "crit", "hi", "mid", "big", "aa", "zz", "deep"],
    );
  });

  test("applyNodeCap keeps input order and handles degenerate caps", () => {
    assert.deepEqual(
      applyNodeCap(nodes, ctx, 3).map((n) => n.id),
      ["crit", "p", "r"],
    );
    assert.equal(applyNodeCap(nodes, ctx, 0).length, 0);
    assert.equal(applyNodeCap(nodes, ctx, Infinity), nodes);
    assert.equal(applyNodeCap(nodes, ctx, 50), nodes);
  });

  test("singular and plural summary wording", () => {
    const summary = viewSummary(projectView(smallGraph()));
    assert.equal(summary.pill, "1 risky node | 5 healthy nodes collapsed");
    assert.equal(summary.banner, null);
    assert.equal(summary.note, "RISK-FIRST | 4/9 NODES");
  });
});

// ------------------------------------------------------------------ labels

describe("finding labels", () => {
  test("lockfile and registry signals have human-readable labels", () => {
    const expected = {
      missing_integrity_hash: "Missing integrity hash",
      direct_url_dependency: "Direct URL dependency",
      sdist_only_package: "Sdist-only package",
      npm_lifecycle_script: "Install lifecycle script",
      expired_suppression: "Expired suppression",
      unregistered_package: "Unregistered package",
    };
    for (const [signal, label] of Object.entries(expected)) {
      assert.equal(findingLabel({ signal, category: "lockfile_signal" }), label);
    }
  });

  test("falls back to category label, then raw category", () => {
    assert.equal(findingLabel({ signal: "edit_distance", category: "typosquatting" }), "Typosquat");
    assert.equal(findingLabel({ signal: "ttl_expired", category: "expired_suppression" }), "Expired suppression");
    assert.equal(findingLabel({ signal: "x", category: "novel_category" }), "novel_category");
  });
});
