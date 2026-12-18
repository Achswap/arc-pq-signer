/**
 * Zero-innerHTML, CSP-safe SVG icon helpers for Arc PQ Signer UI.
 * Every SVG node is constructed strictly via document.createElementNS.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(
  tag: string,
  attrs: Record<string, string>,
  ...children: SVGElement[]
): SVGElement {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, v);
  }
  for (const c of children) node.appendChild(c);
  return node;
}

/** Brand emblem matching the 4x supersampled extension icon (open quantum arc + lattice diamond). */
export function createBrandEmblem(size = 32): SVGElement {
  const gradId = `arc-pq-grad-${size}`;
  const defs = svgEl(
    "defs",
    {},
    svgEl(
      "linearGradient",
      { id: gradId, x1: "0%", y1: "0%", x2: "100%", y2: "100%" },
      svgEl("stop", { offset: "0%", "stop-color": "#60a5fa" }),
      svgEl("stop", { offset: "55%", "stop-color": "#38bdf8" }),
      svgEl("stop", { offset: "100%", "stop-color": "#2563eb" }),
    ),
  );

  return svgEl(
    "svg",
    {
      width: String(size),
      height: String(size),
      viewBox: "0 0 32 32",
      fill: "none",
      class: "brand-emblem",
      "aria-hidden": "true",
    },
    defs,
    svgEl("rect", {
      x: "1",
      y: "1",
      width: "30",
      height: "30",
      rx: "9",
      fill: "#0b1222",
      stroke: "rgba(147,197,253,0.28)",
      "stroke-width": "1",
    }),
    // Open orbital arc (~285 deg)
    svgEl("path", {
      d: "M 23.6 18.8 A 8.4 8.4 0 1 1 22.8 10.6",
      stroke: `url(#${gradId})`,
      "stroke-width": "2.4",
      "stroke-linecap": "round",
    }),
    // Orbital terminal node
    svgEl("circle", {
      cx: "23.2",
      cy: "10.3",
      r: "2.1",
      fill: "#7dd3fc",
    }),
    // Center post-quantum lattice diamond
    svgEl("path", {
      d: "M 16 11.4 L 20.6 16 L 16 20.6 L 11.4 16 Z",
      fill: "#93c5fd",
      stroke: "#e0f2fe",
      "stroke-width": "0.75",
    }),
  );
}

export type IconName =
  | "lock"
  | "key"
  | "layers"
  | "shield"
  | "sliders"
  | "copy"
  | "check"
  | "spark"
  | "refresh"
  | "plus"
  | "arrowRight"
  | "alert";

export function createIcon(name: IconName, size = 14): SVGElement {
  const base = {
    width: String(size),
    height: String(size),
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "2",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    class: "ui-icon",
    "aria-hidden": "true",
  };

  switch (name) {
    case "lock":
      return svgEl(
        "svg",
        base,
        svgEl("rect", { x: "4", y: "11", width: "16", height: "10", rx: "2.5" }),
        svgEl("path", { d: "M 8 11 V 7 a 4 4 0 0 1 8 0 v 4" }),
      );
    case "key":
      return svgEl(
        "svg",
        base,
        svgEl("circle", { cx: "7.5", cy: "15.5", r: "4.5" }),
        svgEl("path", { d: "m 11 12 9 -9" }),
        svgEl("path", { d: "m 17 6 3 3" }),
        svgEl("path", { d: "m 14 9 2.5 2.5" }),
      );
    case "layers":
      return svgEl(
        "svg",
        base,
        svgEl("polygon", { points: "12 2 2 7 12 12 22 7 12 2" }),
        svgEl("polyline", { points: "2 12 12 17 22 12" }),
        svgEl("polyline", { points: "2 17 12 22 22 17" }),
      );
    case "shield":
      return svgEl(
        "svg",
        base,
        svgEl("path", { d: "M 12 22 s 8 -4 8 -10 V 5 l -8 -3 l -8 3 v 7 c 0 6 8 10 8 10 z" }),
        svgEl("path", { d: "m 9 12 2 2 4 -4" }),
      );
    case "sliders":
      return svgEl(
        "svg",
        base,
        svgEl("line", { x1: "4", y1: "6", x2: "20", y2: "6" }),
        svgEl("line", { x1: "4", y1: "12", x2: "20", y2: "12" }),
        svgEl("line", { x1: "4", y1: "18", x2: "20", y2: "18" }),
        svgEl("circle", { cx: "9", cy: "6", r: "2", fill: "currentColor" }),
        svgEl("circle", { cx: "15", cy: "12", r: "2", fill: "currentColor" }),
        svgEl("circle", { cx: "10", cy: "18", r: "2", fill: "currentColor" }),
      );
    case "copy":
      return svgEl(
        "svg",
        base,
        svgEl("rect", { x: "9", y: "9", width: "13", height: "13", rx: "2" }),
        svgEl("path", { d: "M 5 15 H 4 a 2 2 0 0 1 -2 -2 V 4 a 2 2 0 0 1 2 -2 h 9 a 2 2 0 0 1 2 2 v 1" }),
      );
    case "check":
      return svgEl("svg", base, svgEl("polyline", { points: "20 6 9 17 4 12" }));
    case "spark":
      return svgEl(
        "svg",
        base,
        svgEl("path", { d: "M 12 3 l 1.8 5.2 L 19 10 l -5.2 1.8 L 12 17 l -1.8 -5.2 L 5 10 l 5.2 -1.8 Z" }),
      );
    case "refresh":
      return svgEl(
        "svg",
        base,
        svgEl("path", { d: "M 21 12 a 9 9 0 0 0 -15.5 -6.3 L 3 8" }),
        svgEl("path", { d: "M 3 3 v 5 h 5" }),
        svgEl("path", { d: "M 3 12 a 9 9 0 0 0 15.5 6.3 L 21 16" }),
        svgEl("path", { d: "M 16 16 h 5 v 5" }),
      );
    case "plus":
      return svgEl(
        "svg",
        base,
        svgEl("line", { x1: "12", y1: "5", x2: "12", y2: "19" }),
        svgEl("line", { x1: "5", y1: "12", x2: "19", y2: "12" }),
      );
    case "arrowRight":
      return svgEl(
        "svg",
        base,
        svgEl("line", { x1: "5", y1: "12", x2: "19", y2: "12" }),
        svgEl("polyline", { points: "12 5 19 12 12 19" }),
      );
    case "alert":
      return svgEl(
        "svg",
        base,
        svgEl("path", { d: "M 10.29 3.86 L 1.82 18 a 2 2 0 0 0 1.71 3 h 16.94 a 2 2 0 0 0 1.71 -3 L 13.71 3.86 a 2 2 0 0 0 -3.42 0 z" }),
        svgEl("line", { x1: "12", y1: "9", x2: "12", y2: "13" }),
        svgEl("line", { x1: "12", y1: "17", x2: "12.01", y2: "17" }),
      );
  }
}
