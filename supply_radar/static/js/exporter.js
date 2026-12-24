// Standalone SVG serializer and 2x PNG rasterizer for the dependency graph.
// Computed styles (including resolved CSS custom properties) are inlined as SVG
// presentation attributes so the exported file renders identically in any viewer
// without cockpit.css. Presentation attributes (unlike `style="..."`) are not
// subject to the Content-Security-Policy `style-src` directive.

const SVG_NS = "http://www.w3.org/2000/svg";
const INLINE_PROPERTIES = Object.freeze([
  "fill",
  "fill-opacity",
  "stroke",
  "stroke-width",
  "stroke-opacity",
  "stroke-dasharray",
  "stroke-linejoin",
  "stroke-linecap",
  "opacity",
  "paint-order",
  "font-family",
  "font-size",
  "font-weight",
  "letter-spacing",
  "visibility",
]);
const FALLBACK_BG = "#0b0f17";

function baseBox(svg) {
  const raw = svg.getAttribute("data-base-viewbox") || svg.getAttribute("viewBox") || "0 0 1000 720";
  const [x, y, width, height] = raw.split(/\s+/).map(Number);
  return { x, y, width, height };
}

function cssVar(name, fallback) {
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || fallback;
}

function inlineStyles(source, target) {
  const computed = getComputedStyle(source);
  for (const property of INLINE_PROPERTIES) {
    const value = computed.getPropertyValue(property);
    if (value) {
      target.setAttribute(property, value);
    }
  }
  target.removeAttribute("style");
  target.removeAttribute("class");
  target.removeAttribute("tabindex");
}

function captionText(box, caption) {
  const text = document.createElementNS(SVG_NS, "text");
  text.setAttribute("x", String(box.x + 20));
  text.setAttribute("y", String(box.y + 28));
  text.setAttribute("fill", cssVar("--muted", "#8ea0bc"));
  text.setAttribute("font-family", cssVar("--font-mono", "monospace"));
  text.setAttribute("font-size", "12px");
  text.setAttribute("letter-spacing", "0.08em");
  text.textContent = caption;
  return text;
}

/** Serialize the graph <svg> into a self-contained SVG document string. */
export function serializeSvg(svg, { caption = "" } = {}) {
  const box = baseBox(svg);
  const clone = svg.cloneNode(true);
  const sources = [svg, ...svg.querySelectorAll("*")];
  const targets = [clone, ...clone.querySelectorAll("*")];
  sources.forEach((source, index) => {
    if (index > 0) inlineStyles(source, targets[index]);
  });
  clone.setAttribute("xmlns", SVG_NS);
  clone.setAttribute("viewBox", `${box.x} ${box.y} ${box.width} ${box.height}`);
  clone.setAttribute("width", String(box.width));
  clone.setAttribute("height", String(box.height));
  for (const attribute of ["class", "style", "role", "aria-labelledby", "data-base-viewbox"]) {
    clone.removeAttribute(attribute);
  }
  const background = document.createElementNS(SVG_NS, "rect");
  background.setAttribute("x", String(box.x));
  background.setAttribute("y", String(box.y));
  background.setAttribute("width", String(box.width));
  background.setAttribute("height", String(box.height));
  background.setAttribute("fill", cssVar("--bg", FALLBACK_BG));
  clone.prepend(background);
  if (caption) {
    background.after(captionText(box, caption));
  }
  const markup = new XMLSerializer().serializeToString(clone);
  return `<?xml version="1.0" encoding="UTF-8"?>\n${markup}`;
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.hidden = true;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function loadImage(url) {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("The SVG could not be rasterized."));
    image.src = url;
  });
}

/** Download the graph as a standalone .svg file. */
export function exportSvg(svg, { filename = "supplyradar-graph.svg", caption = "" } = {}) {
  const markup = serializeSvg(svg, { caption });
  triggerDownload(new Blob([markup], { type: "image/svg+xml;charset=utf-8" }), filename);
}

/** Rasterize the graph to a PNG at `scale` (default 2x) and download it. */
export async function exportPng(svg, { filename = "supplyradar-graph.png", caption = "", scale = 2 } = {}) {
  const box = baseBox(svg);
  const markup = serializeSvg(svg, { caption });
  const url = URL.createObjectURL(new Blob([markup], { type: "image/svg+xml;charset=utf-8" }));
  try {
    const image = await loadImage(url);
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(box.width * scale);
    canvas.height = Math.round(box.height * scale);
    const context = canvas.getContext("2d");
    if (!context) {
      throw new Error("Canvas 2D context unavailable.");
    }
    context.scale(scale, scale);
    context.drawImage(image, 0, 0, box.width, box.height);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
    if (!blob) {
      throw new Error("PNG encoding failed.");
    }
    triggerDownload(blob, filename);
  } finally {
    URL.revokeObjectURL(url);
  }
}
