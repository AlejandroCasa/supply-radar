// Node harness for the cockpit's pure delta helpers (no DOM required).
// Reads {base, head, diff, whatif} API payloads as JSON on stdin and prints the
// values the browser would render, so pytest can cross-check them against the
// server-side engine.

import { readFileSync } from "node:fs";

const js = new URL("../../supply_radar/static/js/", import.meta.url);
const { diffMarks, packageKey, scoreLine } = await import(new URL("diff.js", js));
const { deltaTone, formatDelta, kpiMetrics } = await import(new URL("inspector.js", js));
const { metricsDelta, selectedRemediations } = await import(new URL("whatif.js", js));

const input = JSON.parse(readFileSync(0, "utf8"));

function kpiDelta(before, after) {
  const a = kpiMetrics(before);
  const b = kpiMetrics(after);
  return Object.fromEntries(Object.keys(a).map((key) => [key, b[key] - a[key]]));
}

const options = input.whatif.options;
const pick = new Set(options.filter((_, i) => i % 2 === 0).map((o) => o.id));

const output = {
  kpiBase: kpiMetrics(input.base),
  kpiHead: kpiMetrics(input.head),
  kpiDiffDelta: kpiDelta(input.base, input.head),
  kpiWhatIfDelta: kpiDelta(input.whatif.baseline_analysis, input.whatif.analysis),
  whatifDelta: metricsDelta(input.whatif.baseline, input.whatif.simulated),
  marks: Object.fromEntries(diffMarks(input.head, input.diff)),
  scoreLine: scoreLine(input.diff.blast_radius_delta),
  formatted: [5, -12, 0].map(formatDelta),
  tones: [deltaTone("blast", 3), deltaTone("cves", -2), deltaTone("nodes", 4), deltaTone("drift", 0)],
  packageKey: packageKey("PyPI", "Requests"),
  remediations: selectedRemediations([...options].reverse(), pick),
};

process.stdout.write(JSON.stringify(output));
