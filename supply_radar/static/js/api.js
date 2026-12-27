// Fetch wrappers for the offline SupplyRadar /api/v1 surface.

export const ENDPOINTS = Object.freeze({
  meta: "/api/v1/meta",
  scenarios: "/api/v1/scenarios",
  analyze: "/api/v1/analyze",
  diff: "/api/v1/diff",
  whatif: "/api/v1/whatif",
});

/** Error raised for non-2xx API responses or network failures. */
export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function describeDetail(detail, fallback) {
  if (typeof detail === "string" && detail.trim()) {
    return detail;
  }
  if (Array.isArray(detail) && detail.length > 0) {
    // FastAPI validation errors: [{loc, msg, type}, ...]
    return detail
      .map((item) => (item && typeof item.msg === "string" ? item.msg : String(item)))
      .join("; ");
  }
  return fallback;
}

async function readError(response) {
  const fallback = `Request failed with HTTP ${response.status}`;
  try {
    const payload = await response.json();
    return describeDetail(payload && payload.detail, fallback);
  } catch {
    return fallback;
  }
}

async function requestJson(url, init = {}) {
  let response;
  try {
    response = await fetch(url, {
      ...init,
      headers: { Accept: "application/json", ...(init.headers || {}) },
    });
  } catch (error) {
    throw new ApiError(`Network error: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!response.ok) {
    throw new ApiError(await readError(response), response.status);
  }
  return response.json();
}

/** GET /api/v1/meta */
export function getMeta() {
  return requestJson(ENDPOINTS.meta);
}

/** GET /api/v1/scenarios */
export async function getScenarios() {
  const payload = await requestJson(ENDPOINTS.scenarios);
  return Array.isArray(payload.scenarios) ? payload.scenarios : [];
}

/** GET /api/v1/scenarios/{id} */
export function getScenario(scenarioId) {
  return requestJson(`${ENDPOINTS.scenarios}/${encodeURIComponent(scenarioId)}`);
}

/** Build an AnalyzeRequest body ({content, input_format, filename}). */
export function analyzeBody({ content, inputFormat = null, filename = null }) {
  return {
    content,
    input_format: inputFormat || null,
    filename: filename ? String(filename).slice(0, 255) : null,
  };
}

function postJson(url, body) {
  return requestJson(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

/** POST /api/v1/analyze */
export function analyzeInput(input) {
  return postJson(ENDPOINTS.analyze, analyzeBody(input));
}

/** POST /api/v1/diff with inline base and head inputs. */
export function diffInputs({ base, head }) {
  return postJson(ENDPOINTS.diff, { base: analyzeBody(base), head: analyzeBody(head) });
}

/**
 * POST /api/v1/whatif. source is { scenarioId } or { input: {content, inputFormat, filename} };
 * remediations is a list of { action, node_id } toggles.
 */
export function simulateWhatIf({ source, remediations = [] }) {
  const body = source.scenarioId
    ? { scenario_id: source.scenarioId, remediations }
    : { base: analyzeBody(source.input), remediations };
  return postJson(ENDPOINTS.whatif, body);
}
