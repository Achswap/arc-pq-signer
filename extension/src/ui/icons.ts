/**
 * Zero-innerHTML, CSP-safe SVG icon helpers for Arc PQ Signer UI.
 * Every SVG node is constructed strictly via document.createElementNS.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

/** Official AchSwap orbital-A symbol path (viewBox 0 0 1203 940, aspect 1203:940). */
const ACHSWAP_SYMBOL_PATH =
  "M 59.00 702.00 L 58.00 768.00 L 79.00 816.00 L 118.00 851.00 L 189.00 877.00 L 322.00 881.00 L 471.00 851.00 L 630.00 792.00 L 776.00 716.00 L 873.00 883.00 L 1061.00 883.00 L 911.00 622.00 L 1034.00 507.00 L 1109.00 404.00 L 1146.00 303.00 L 1147.00 265.00 L 1137.00 225.00 L 1118.00 195.00 L 1081.00 165.00 L 986.00 137.00 L 850.00 141.00 L 692.00 180.00 L 704.00 200.00 L 794.00 177.00 L 875.00 167.00 L 939.00 169.00 L 985.00 180.00 L 1019.00 199.00 L 1042.00 229.00 L 1048.00 271.00 L 1038.00 311.00 L 986.00 394.00 L 890.00 487.00 L 786.00 561.00 L 645.00 637.00 L 508.00 690.00 L 379.00 720.00 L 273.00 724.00 L 200.00 704.00 L 169.00 677.00 L 155.00 639.00 L 161.00 592.00 L 182.00 547.00 L 229.00 484.00 L 279.00 434.00 L 424.00 327.00 L 225.00 680.00 L 281.00 692.00 L 410.00 682.00 L 583.00 383.00 L 695.00 575.00 L 833.00 490.00 L 584.00 56.00 L 450.00 288.00 L 314.00 379.00 L 198.00 480.00 L 107.00 592.00 L 78.00 645.00 Z";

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

/** AchSwap rounded app emblem (#FFFFFF symbol on #003579 field, faithful 1203:940 proportion). */
export function createBrandEmblem(size = 34): SVGElement {
  // Fit 1203x940 centered inside a 100x100 square with generous breathing room (width 74 -> height 57.82)
  const scale = 74 / 1203;
  const tx = (100 - 1203 * scale) / 2;
  const ty = (100 - 940 * scale) / 2;

  return svgEl(
    "svg",
    {
      width: String(size),
      height: String(size),
      viewBox: "0 0 100 100",
      fill: "none",
      class: "brand-emblem",
      "aria-hidden": "true",
    },
    svgEl("rect", {
      x: "1.5",
      y: "1.5",
      width: "97",
      height: "97",
      rx: "24",
      fill: "#003579",
      stroke: "rgba(128, 172, 229, 0.34)",
      "stroke-width": "2.5",
    }),
    svgEl(
      "g",
      { transform: `translate(${tx.toFixed(2)} ${ty.toFixed(2)}) scale(${scale.toFixed(6)})` },
      svgEl("path", { d: ACHSWAP_SYMBOL_PATH, fill: "#FFFFFF" }),
    ),
  );
}

/** Compact AchSwap inline mark (white symbol, exact 1203:940 aspect ratio). */
export function createAchSwapMark(height = 13): SVGElement {
  const width = Math.round((height * 1203) / 940);
  return svgEl(
    "svg",
    {
      width: String(width),
      height: String(height),
      viewBox: "0 0 1203 940",
      fill: "none",
      class: "ui-icon",
      "aria-hidden": "true",
    },
    svgEl("path", { d: ACHSWAP_SYMBOL_PATH, fill: "currentColor" }),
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
