// Accessibility checks for `lns publish` (step 1, after the site folder check).
//
// Runs on every HTML page in the site folder, with zero network access and no npm
// dependencies. It has its own small HTML tree builder and CSS cascade (it does not
// import sanitize.mjs, whose helpers are private and change independently).
//
// Checks (WCAG 2.2 AA used as the benchmark; this is a subset, not a conformance test):
//   1. Contrast of text against its background, light pass and dark pass.
//   2. Heading order: one h1, no skipped level going down, no empty heading.
//   3. Names: links, buttons, images, form fields, svg role=img, iframes.
//   4. Basics: <html lang>, non-empty <title>, meta viewport that allows zoom.
//
// Severity: "error" (blocks with --strict), "warning" (never blocks), and per-file
// "not checked" notes for text whose colours cannot be worked out from the source.
// Zero npm dependencies, Node 24+.

import { lstat, readdir, readFile, writeFile } from "node:fs/promises";
import { join, relative, resolve, sep } from "node:path";

import { compileExcludeMatcher } from "./publish.mjs";
import { parseGatewayHost } from "./reserved.mjs";

export const A11Y_MAX_PAGE_BYTES = 5 * 1024 * 1024;
export const A11Y_VIEWPORT_WIDTH = 1280;
export const A11Y_VIEWPORT_HEIGHT = 800;
const MAX_CSS_IMPORT_DEPTH = 4;
const MAX_VAR_DEPTH = 8;
const MAX_WALK_DEPTH = 64;

// Default colours when a page sets none.
// Light: ordinary browser defaults (black text, white canvas, blue links).
// Dark: the Names Browser's dark theme (static_render.rs ua_defaults_for_tag), which it
// applies to every page in dark mode, whether or not the page has dark rules.
export const SCHEMES = {
  light: { name: "light", fg: "#000000", bg: "#ffffff", link: "#0000ee" },
  dark: { name: "dark", fg: "#e6edf7", bg: "#0f172a", link: "#60a5fa" },
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

const ENTITIES = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "©", reg: "®",
  middot: "·", mdash: "—", ndash: "–", hellip: "…", lsquo: "‘", rsquo: "’",
  ldquo: "“", rdquo: "”", laquo: "«", raquo: "»", bull: "•", times: "×",
  rarr: "→", larr: "←", uarr: "↑", darr: "↓", sect: "§", para: "¶",
  trade: "™", deg: "°", thinsp: " ", ensp: " ", emsp: " ", zwj: "‍",
  zwnj: "‌", shy: "­", euro: "€", pound: "£", yen: "¥", cent: "¢",
};

export function decodeEntities(text) {
  if (!text || text.indexOf("&") < 0) return text || "";
  return text.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z][a-z0-9]*);?/gi, (m, body) => {
    if (body[0] === "#") {
      const code = body[1] === "x" || body[1] === "X" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff) return m;
      try {
        return String.fromCodePoint(code);
      } catch {
        return m;
      }
    }
    const v = ENTITIES[body.toLowerCase()];
    return v === undefined ? m : v;
  });
}

function collapseWs(s) {
  return String(s || "").replace(/[\s ​]+/g, " ").trim();
}

function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

// ---------------------------------------------------------------------------
// HTML tree builder (tolerant; enough structure for the checks, not a full HTML5 parser)
// ---------------------------------------------------------------------------

const VOID_TAGS = new Set([
  "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr",
]);
const RAW_TEXT_TAGS = new Set(["script", "style", "xmp", "iframe", "noembed", "noframes", "noscript", "textarea", "title"]);
const P_CLOSERS = new Set([
  "address", "article", "aside", "blockquote", "details", "div", "dl", "fieldset", "figcaption", "figure", "footer",
  "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "main", "menu", "nav", "ol", "p", "pre",
  "section", "table", "ul",
]);
const IMPLIED_CLOSE = {
  li: { close: ["li"], boundary: ["ul", "ol", "menu"] },
  dt: { close: ["dt", "dd"], boundary: ["dl"] },
  dd: { close: ["dt", "dd"], boundary: ["dl"] },
  tr: { close: ["tr", "td", "th"], boundary: ["table", "thead", "tbody", "tfoot"] },
  td: { close: ["td", "th"], boundary: ["tr", "table"] },
  th: { close: ["td", "th"], boundary: ["tr", "table"] },
  thead: { close: ["thead", "tbody", "tfoot", "tr", "td", "th"], boundary: ["table"] },
  tbody: { close: ["thead", "tbody", "tfoot", "tr", "td", "th"], boundary: ["table"] },
  tfoot: { close: ["thead", "tbody", "tfoot", "tr", "td", "th"], boundary: ["table"] },
  option: { close: ["option"], boundary: ["select", "datalist", "optgroup"] },
};

function parseAttrs(html, pos) {
  const attrs = new Map();
  const n = html.length;
  let i = pos;
  while (i < n) {
    while (i < n && /\s/.test(html[i])) i += 1;
    if (i >= n) break;
    const ch = html[i];
    if (ch === ">") return { attrs, end: i + 1, selfClosing: false };
    if (ch === "/") {
      if (html[i + 1] === ">") return { attrs, end: i + 2, selfClosing: true };
      i += 1;
      continue;
    }
    const s = i;
    while (i < n && !/[\s/>=]/.test(html[i])) i += 1;
    if (i === s) {
      i += 1;
      continue;
    }
    const name = html.slice(s, i).toLowerCase();
    let j = i;
    while (j < n && /\s/.test(html[j])) j += 1;
    let value = "";
    if (html[j] === "=") {
      j += 1;
      while (j < n && /\s/.test(html[j])) j += 1;
      const q = html[j];
      if (q === '"' || q === "'") {
        let e = html.indexOf(q, j + 1);
        if (e < 0) e = n;
        value = html.slice(j + 1, e);
        j = e + 1;
      } else {
        const vs = j;
        while (j < n && !/[\s>]/.test(html[j])) j += 1;
        value = html.slice(vs, j);
      }
      i = j;
    }
    if (!attrs.has(name)) attrs.set(name, decodeEntities(value));
  }
  return { attrs, end: n, selfClosing: false };
}

function makeElement(tag, attrs, parent, line) {
  const el = { type: "el", tag, attrs, parent, children: [], line, elChildren: [], elIndex: 0 };
  const cls = attrs.get("class");
  el.classes = new Set(cls ? cls.split(/\s+/).filter(Boolean) : []);
  return el;
}

/** Parses HTML into a small element tree with line numbers. */
export function parseHtml(html) {
  const text = String(html || "");
  const lineAt = lineIndex(text);
  const doc = { type: "el", tag: "#document", attrs: new Map(), parent: null, children: [], elChildren: [], line: 1, classes: new Set() };
  const stack = [doc];
  const top = () => stack[stack.length - 1];
  const append = (node) => {
    const p = top();
    node.parent = p;
    p.children.push(node);
    if (node.type === "el") {
      node.elIndex = p.elChildren.length;
      p.elChildren.push(node);
    }
  };
  const addText = (t, offset) => {
    if (!t) return;
    append({ type: "text", text: decodeEntities(t), line: lineAt(offset), parent: null });
  };
  const popTo = (idx) => {
    stack.length = idx;
  };
  const findOpen = (names, boundary) => {
    for (let k = stack.length - 1; k > 0; k -= 1) {
      const t = stack[k].tag;
      if (names.includes(t)) return k;
      if (boundary && boundary.includes(t)) return -1;
    }
    return -1;
  };
  let inSvg = 0;

  let i = 0;
  const n = text.length;
  while (i < n) {
    const lt = text.indexOf("<", i);
    if (lt < 0) {
      addText(text.slice(i), i);
      break;
    }
    if (lt > i) addText(text.slice(i, lt), i);
    if (text.startsWith("<!--", lt)) {
      const e = text.indexOf("-->", lt + 4);
      i = e < 0 ? n : e + 3;
      continue;
    }
    if (text[lt + 1] === "!" || text[lt + 1] === "?") {
      const e = text.indexOf(">", lt);
      i = e < 0 ? n : e + 1;
      continue;
    }
    if (text[lt + 1] === "/") {
      const m = /^<\/([a-zA-Z][a-zA-Z0-9:_-]*)[^>]*>/.exec(text.slice(lt, lt + 300));
      if (!m) {
        addText("<", lt);
        i = lt + 1;
        continue;
      }
      const name = m[1].toLowerCase();
      const k = findOpen([name], null);
      if (k > 0) {
        for (let q = stack.length - 1; q >= k; q -= 1) if (stack[q].tag === "svg") inSvg -= 1;
        popTo(k);
      }
      i = lt + m[0].length;
      continue;
    }
    const nm = /^<([a-zA-Z][a-zA-Z0-9:_-]*)/.exec(text.slice(lt, lt + 200));
    if (!nm) {
      addText("<", lt);
      i = lt + 1;
      continue;
    }
    const tag = nm[1].toLowerCase();
    const { attrs, end, selfClosing } = parseAttrs(text, lt + nm[0].length);
    const line = lineAt(lt);

    if (!inSvg) {
      if (P_CLOSERS.has(tag)) {
        const k = findOpen(["p"], ["button", "td", "th", "li", "table"]);
        if (k > 0) popTo(k);
      }
      const ic = IMPLIED_CLOSE[tag];
      if (ic) {
        const k = findOpen(ic.close, ic.boundary);
        if (k > 0) popTo(k);
      }
    }
    const el = makeElement(tag, attrs, null, line);
    el.start = lt;
    el.tagEnd = end;
    if (inSvg) el.inSvg = true;
    append(el);

    if (RAW_TEXT_TAGS.has(tag) && !inSvg) {
      const re = new RegExp(`</${tag}\\b[^>]*>`, "ig");
      re.lastIndex = end;
      const m = re.exec(text);
      const contentEnd = m ? m.index : n;
      const content = text.slice(end, contentEnd);
      if (content) {
        el.rawText = content;
        if (tag === "title" || tag === "textarea") {
          el.children.push({ type: "text", text: decodeEntities(content), line: lineAt(end), parent: el });
        }
      }
      i = m ? m.index + m[0].length : n;
      continue;
    }
    if (selfClosing && (inSvg || VOID_TAGS.has(tag) || tag === "svg")) {
      i = end;
      continue;
    }
    if (VOID_TAGS.has(tag) && !inSvg) {
      i = end;
      continue;
    }
    if (tag === "svg") inSvg += 1;
    stack.push(el);
    i = end;
  }
  return doc;
}

function* walkElements(node, depth = 0) {
  for (const c of node.children) {
    if (c.type !== "el") continue;
    yield c;
    if (depth < 4096) yield* walkElements(c, depth + 1);
  }
}

function findFirst(root, pred) {
  for (const el of walkElements(root)) if (pred(el)) return el;
  return null;
}

function textContent(node) {
  if (node.type === "text") return node.text;
  let out = "";
  for (const c of node.children) out += textContent(c);
  return out;
}

// ---------------------------------------------------------------------------
// Colours
// ---------------------------------------------------------------------------

const NAMED_COLORS = Object.fromEntries(
  (
    "aliceblue f0f8ff antiquewhite faebd7 aqua 00ffff aquamarine 7fffd4 azure f0ffff beige f5f5dc bisque ffe4c4 " +
    "black 000000 blanchedalmond ffebcd blue 0000ff blueviolet 8a2be2 brown a52a2a burlywood deb887 cadetblue 5f9ea0 " +
    "chartreuse 7fff00 chocolate d2691e coral ff7f50 cornflowerblue 6495ed cornsilk fff8dc crimson dc143c cyan 00ffff " +
    "darkblue 00008b darkcyan 008b8b darkgoldenrod b8860b darkgray a9a9a9 darkgreen 006400 darkgrey a9a9a9 " +
    "darkkhaki bdb76b darkmagenta 8b008b darkolivegreen 556b2f darkorange ff8c00 darkorchid 9932cc darkred 8b0000 " +
    "darksalmon e9967a darkseagreen 8fbc8f darkslateblue 483d8b darkslategray 2f4f4f darkslategrey 2f4f4f " +
    "darkturquoise 00ced1 darkviolet 9400d3 deeppink ff1493 deepskyblue 00bfff dimgray 696969 dimgrey 696969 " +
    "dodgerblue 1e90ff firebrick b22222 floralwhite fffaf0 forestgreen 228b22 fuchsia ff00ff gainsboro dcdcdc " +
    "ghostwhite f8f8ff gold ffd700 goldenrod daa520 gray 808080 green 008000 greenyellow adff2f grey 808080 " +
    "honeydew f0fff0 hotpink ff69b4 indianred cd5c5c indigo 4b0082 ivory fffff0 khaki f0e68c lavender e6e6fa " +
    "lavenderblush fff0f5 lawngreen 7cfc00 lemonchiffon fffacd lightblue add8e6 lightcoral f08080 lightcyan e0ffff " +
    "lightgoldenrodyellow fafad2 lightgray d3d3d3 lightgreen 90ee90 lightgrey d3d3d3 lightpink ffb6c1 " +
    "lightsalmon ffa07a lightseagreen 20b2aa lightskyblue 87cefa lightslategray 778899 lightslategrey 778899 " +
    "lightsteelblue b0c4de lightyellow ffffe0 lime 00ff00 limegreen 32cd32 linen faf0e6 magenta ff00ff maroon 800000 " +
    "mediumaquamarine 66cdaa mediumblue 0000cd mediumorchid ba55d3 mediumpurple 9370db mediumseagreen 3cb371 " +
    "mediumslateblue 7b68ee mediumspringgreen 00fa9a mediumturquoise 48d1cc mediumvioletred c71585 " +
    "midnightblue 191970 mintcream f5fffa mistyrose ffe4e1 moccasin ffe4b5 navajowhite ffdead navy 000080 " +
    "oldlace fdf5e6 olive 808000 olivedrab 6b8e23 orange ffa500 orangered ff4500 orchid da70d6 palegoldenrod eee8aa " +
    "palegreen 98fb98 paleturquoise afeeee palevioletred db7093 papayawhip ffefd5 peachpuff ffdab9 peru cd853f " +
    "pink ffc0cb plum dda0dd powderblue b0e0e6 purple 800080 rebeccapurple 663399 red ff0000 rosybrown bc8f8f " +
    "royalblue 4169e1 saddlebrown 8b4513 salmon fa8072 sandybrown f4a460 seagreen 2e8b57 seashell fff5ee " +
    "sienna a0522d silver c0c0c0 skyblue 87ceeb slateblue 6a5acd slategray 708090 slategrey 708090 snow fffafa " +
    "springgreen 00ff7f steelblue 4682b4 tan d2b48c teal 008080 thistle d8bfd8 tomato ff6347 turquoise 40e0d0 " +
    "violet ee82ee wheat f5deb3 white ffffff whitesmoke f5f5f5 yellow ffff00 yellowgreen 9acd32"
  )
    .split(" ")
    .reduce((acc, tok, idx, arr) => {
      if (idx % 2 === 0) acc.push([tok, arr[idx + 1]]);
      return acc;
    }, []),
);

const UNSUPPORTED_COLOR_FN = /\b(?:lab|lch|oklab|oklch|color|color-mix|hwb|device-cmyk|contrast-color|relative)\s*\(/i;

function clamp01(x) {
  return Math.min(1, Math.max(0, x));
}

function parseNumberOrPercent(tok, scale) {
  const t = tok.trim();
  if (t.endsWith("%")) {
    const v = parseFloat(t);
    return Number.isFinite(v) ? (v / 100) * scale : NaN;
  }
  if (t === "none") return 0;
  const v = parseFloat(t);
  return Number.isFinite(v) && /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(t) ? v : NaN;
}

function parseHue(tok) {
  const m = /^([+-]?(?:\d+\.?\d*|\.\d+))(deg|rad|grad|turn)?$/i.exec(tok.trim());
  if (!m) return NaN;
  const v = parseFloat(m[1]);
  const u = (m[2] || "deg").toLowerCase();
  if (u === "rad") return (v * 180) / Math.PI;
  if (u === "grad") return v * 0.9;
  if (u === "turn") return v * 360;
  return v;
}

function hslToRgb(h, s, l) {
  h = ((h % 360) + 360) % 360;
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
  const m = l - c / 2;
  let r = 0;
  let g = 0;
  let b = 0;
  if (h < 60) [r, g, b] = [c, x, 0];
  else if (h < 120) [r, g, b] = [x, c, 0];
  else if (h < 180) [r, g, b] = [0, c, x];
  else if (h < 240) [r, g, b] = [0, x, c];
  else if (h < 300) [r, g, b] = [x, 0, c];
  else [r, g, b] = [c, 0, x];
  return [(r + m) * 255, (g + m) * 255, (b + m) * 255];
}

/**
 * Parses a CSS colour. Returns {r,g,b,a} (0-255, alpha 0-1), or null when it is not a
 * colour this checker understands.
 */
export function parseColor(raw) {
  if (raw == null) return null;
  const v = String(raw).trim().toLowerCase();
  if (!v) return null;
  if (v === "transparent") return { r: 0, g: 0, b: 0, a: 0 };
  if (v[0] === "#") {
    const h = v.slice(1);
    if (!/^[0-9a-f]+$/.test(h)) return null;
    if (h.length === 3 || h.length === 4) {
      const p = h.split("").map((c) => parseInt(c + c, 16));
      return { r: p[0], g: p[1], b: p[2], a: h.length === 4 ? p[3] / 255 : 1 };
    }
    if (h.length === 6 || h.length === 8) {
      const p = [0, 2, 4, 6].map((k) => parseInt(h.slice(k, k + 2), 16));
      return { r: p[0], g: p[1], b: p[2], a: h.length === 8 ? p[3] / 255 : 1 };
    }
    return null;
  }
  if (NAMED_COLORS[v]) return parseColor("#" + NAMED_COLORS[v]);
  const fm = /^(rgba?|hsla?)\(\s*([^)]*)\)$/.exec(v);
  if (!fm) return null;
  const fn = fm[1];
  let parts;
  let alphaTok = null;
  if (fm[2].includes(",")) {
    parts = fm[2].split(",").map((s) => s.trim());
    if (parts.length === 4) alphaTok = parts.pop();
  } else {
    const [main, alpha] = fm[2].split("/");
    parts = main.trim().split(/\s+/);
    if (alpha !== undefined) alphaTok = alpha.trim();
  }
  if (parts.length !== 3) return null;
  let a = 1;
  if (alphaTok !== null) {
    a = parseNumberOrPercent(alphaTok, 1);
    if (!Number.isFinite(a)) return null;
    a = clamp01(a);
  }
  if (fn.startsWith("rgb")) {
    const c = parts.map((p) => parseNumberOrPercent(p, 255));
    if (c.some((x) => !Number.isFinite(x))) return null;
    return { r: Math.min(255, Math.max(0, c[0])), g: Math.min(255, Math.max(0, c[1])), b: Math.min(255, Math.max(0, c[2])), a };
  }
  const h = parseHue(parts[0]);
  const s = parseNumberOrPercent(parts[1].endsWith("%") ? parts[1] : `${parts[1]}%`, 1);
  const l = parseNumberOrPercent(parts[2].endsWith("%") ? parts[2] : `${parts[2]}%`, 1);
  if (![h, s, l].every(Number.isFinite)) return null;
  const [r, g, b] = hslToRgb(h, clamp01(s), clamp01(l));
  return { r, g, b, a };
}

function blend(top, bottom) {
  const a = top.a + bottom.a * (1 - top.a);
  if (a <= 0) return { r: 0, g: 0, b: 0, a: 0 };
  const mix = (t, b) => (t * top.a + b * bottom.a * (1 - top.a)) / a;
  return { r: mix(top.r, bottom.r), g: mix(top.g, bottom.g), b: mix(top.b, bottom.b), a };
}

function relLuminance({ r, g, b }) {
  const ch = (c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b);
}

export function contrastRatio(fg, bg) {
  const l1 = relLuminance(fg);
  const l2 = relLuminance(bg);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

/** Truncates (never rounds up) so 4.49 never prints as 4.5. */
export function formatRatio(r) {
  return (Math.floor(r * 100) / 100).toFixed(2);
}

function toHex({ r, g, b }) {
  const h = (x) => Math.round(Math.min(255, Math.max(0, x))).toString(16).padStart(2, "0");
  return `#${h(r)}${h(g)}${h(b)}`;
}

// ---------------------------------------------------------------------------
// CSS parsing
// ---------------------------------------------------------------------------

function skipString(css, i) {
  const q = css[i];
  let j = i + 1;
  while (j < css.length && css[j] !== q) {
    if (css[j] === "\\") j += 1;
    j += 1;
  }
  return j + 1;
}

function matchBrace(css, open) {
  let depth = 0;
  for (let i = open; i < css.length; i += 1) {
    const c = css[i];
    if (c === '"' || c === "'") {
      i = skipString(css, i) - 1;
    } else if (c === "{") depth += 1;
    else if (c === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return css.length;
}

function findTopLevel(css, start, end, chars) {
  let paren = 0;
  for (let i = start; i < end; i += 1) {
    const c = css[i];
    if (c === '"' || c === "'") {
      i = skipString(css, i) - 1;
    } else if (c === "(") paren += 1;
    else if (c === ")") paren = Math.max(0, paren - 1);
    else if (paren === 0 && chars.includes(c)) return i;
  }
  return -1;
}

function splitTopLevel(text, sepChar) {
  const out = [];
  let depth = 0;
  let cur = "";
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === '"' || c === "'") {
      const e = skipString(text, i);
      cur += text.slice(i, e);
      i = e - 1;
      continue;
    }
    if (c === "(" || c === "[") depth += 1;
    else if (c === ")" || c === "]") depth = Math.max(0, depth - 1);
    if (c === sepChar && depth === 0) {
      out.push(cur);
      cur = "";
    } else cur += c;
  }
  out.push(cur);
  return out;
}

/** Parses a declaration block (`a: b; c: d !important`). Nested blocks are skipped. */
export function parseDeclarations(text) {
  const decls = [];
  let body = String(text || "");
  if (body.includes("{")) {
    let out = "";
    let i = 0;
    while (i < body.length) {
      const o = findTopLevel(body, i, body.length, "{");
      if (o < 0) {
        out += body.slice(i);
        break;
      }
      // Drop the nested rule's prelude (back to the previous ';') and its block.
      const prev = out.lastIndexOf(";");
      out = prev >= 0 ? out.slice(0, prev + 1) : "";
      out += body.slice(i, o).includes(";") ? body.slice(i, i + body.slice(i, o).lastIndexOf(";") + 1) : "";
      i = matchBrace(body, o) + 1;
    }
    body = out;
  }
  for (const part of splitTopLevel(body, ";")) {
    const c = part.indexOf(":");
    if (c <= 0) continue;
    const prop = part.slice(0, c).trim().toLowerCase();
    let value = part.slice(c + 1).trim();
    if (!prop || !/^-{0,2}[a-z_][a-z0-9_-]*$/i.test(prop)) continue;
    let important = false;
    const im = /!\s*important\s*$/i.exec(value);
    if (im) {
      important = true;
      value = value.slice(0, im.index).trim();
    }
    if (!value && !prop.startsWith("--")) continue;
    decls.push({ prop: prop.startsWith("--") ? part.slice(0, c).trim() : prop, value, important });
  }
  return decls;
}

/**
 * Parses a stylesheet into flat rules: {selectors, decls, media:[conditions], order}.
 * `@media` and `@supports` nest; `@import` of a site file is loaded through `importCss`.
 */
async function parseStylesheet(cssText, { media = [], importCss = null, depth = 0, counter }) {
  const css = String(cssText || "").replace(/\/\*[\s\S]*?\*\//g, " ");
  const rules = [];
  async function block(start, end, mediaStack) {
    let i = start;
    while (i < end) {
      while (i < end && /[\s;]/.test(css[i])) i += 1;
      if (i >= end) break;
      if (css[i] === "@") {
        const nm = /^@([a-zA-Z-]+)/.exec(css.slice(i, i + 64));
        const name = nm ? nm[1].toLowerCase() : "";
        const stop = findTopLevel(css, i, end, "{;");
        if (stop < 0) break;
        const prelude = css.slice(i + (nm ? nm[0].length : 1), stop).trim();
        if (css[stop] === ";") {
          if (name === "import" && importCss && depth < MAX_CSS_IMPORT_DEPTH) {
            const um = /^(?:url\(\s*)?["']?([^"')\s]+)["']?\s*\)?\s*(.*)$/i.exec(prelude);
            if (um) {
              const imported = await importCss(um[1]);
              if (imported != null) {
                const extra = um[2] && um[2].trim() ? [um[2].trim()] : [];
                const sub = await parseStylesheet(imported.text, {
                  media: mediaStack.concat(extra),
                  importCss: imported.importCss,
                  depth: depth + 1,
                  counter,
                });
                rules.push(...sub);
              }
            }
          }
          i = stop + 1;
          continue;
        }
        const close = matchBrace(css, stop);
        if (name === "media") await block(stop + 1, close, mediaStack.concat([prelude]));
        else if (name === "supports" || name === "layer" || name === "scope" || name === "container") {
          await block(stop + 1, close, mediaStack);
        }
        i = close + 1;
        continue;
      }
      const open = findTopLevel(css, i, end, "{");
      if (open < 0) break;
      const close = matchBrace(css, open);
      const selectorText = css.slice(i, open).trim();
      const decls = parseDeclarations(css.slice(open + 1, Math.min(close, end)));
      if (selectorText && decls.length > 0) {
        const selectors = splitTopLevel(selectorText, ",")
          .map((s) => parseSelector(s.trim()))
          .filter(Boolean);
        if (selectors.length > 0) {
          counter.n += 1;
          rules.push({ selectors, decls, media: mediaStack, order: counter.n });
        }
      }
      i = close + 1;
    }
  }
  await block(0, css.length, media);
  return rules;
}

// --- media queries ---

function mediaLengthPx(v) {
  const m = /^([0-9.]+)(px|em|rem)?$/i.exec(v.trim());
  if (!m) return NaN;
  const n = parseFloat(m[1]);
  return m[2] && m[2].toLowerCase() !== "px" ? n * 16 : n;
}

/** Evaluates a media query list for {scheme, width}. Unknown features never match. */
export function evalMedia(query, env) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) return true;
  return splitTopLevel(q, ",").some((one) => {
    let s = one.trim();
    let negate = false;
    if (s.startsWith("not ")) {
      negate = true;
      s = s.slice(4).trim();
    }
    s = s.replace(/^only\s+/, "");
    const parts = s.split(/\s+and\s+/);
    let ok = true;
    for (const raw of parts) {
      const p = raw.trim();
      if (p === "all" || p === "screen") continue;
      if (p === "print" || p === "speech" || p === "tv" || p === "handheld") {
        ok = false;
        continue;
      }
      const fm = /^\(\s*([a-z-]+)\s*(?::\s*([^)]*))?\)$/.exec(p);
      if (!fm) {
        ok = false;
        continue;
      }
      const feat = fm[1];
      const val = (fm[2] || "").trim();
      if (feat === "prefers-color-scheme") ok = ok && val === env.scheme;
      else if (feat === "min-width") ok = ok && env.width >= mediaLengthPx(val);
      else if (feat === "max-width") ok = ok && env.width <= mediaLengthPx(val);
      else if (feat === "min-height") ok = ok && env.height >= mediaLengthPx(val);
      else if (feat === "max-height") ok = ok && env.height <= mediaLengthPx(val);
      else if (feat === "orientation") ok = ok && val === "landscape";
      else if (feat === "prefers-reduced-motion") ok = ok && val === "no-preference";
      else if (feat === "prefers-contrast") ok = ok && val === "no-preference";
      else if (feat === "forced-colors") ok = ok && val === "none";
      else if (feat === "hover") ok = ok && val === "hover";
      else if (feat === "pointer") ok = ok && val === "fine";
      else if (feat === "color") ok = ok && true;
      else ok = false;
    }
    return negate ? !ok : ok;
  });
}

// --- selectors ---

// Pseudo-classes that depend on user interaction or document state. A rule using one of
// them describes a state the page is not in by default, so the whole rule is dropped
// (it must never be applied to the base element).
const MATCHABLE_PSEUDOS = new Set([
  "root", "first-child", "last-child", "only-child", "nth-child", "nth-last-child", "first-of-type",
  "last-of-type", "only-of-type", "nth-of-type", "nth-last-of-type", "not", "is", "where", "matches",
  "link", "any-link", "empty", "defined",
]);

function readIdent(s, i) {
  let out = "";
  while (i < s.length) {
    const c = s[i];
    if (c === "\\") {
      const hex = /^[0-9a-fA-F]{1,6}\s?/.exec(s.slice(i + 1, i + 8));
      if (hex) {
        out += String.fromCodePoint(parseInt(hex[0].trim(), 16) || 0xfffd);
        i += 1 + hex[0].length;
      } else {
        out += s[i + 1] || "";
        i += 2;
      }
    } else if (/[a-zA-Z0-9_\- -￿]/.test(c)) {
      out += c;
      i += 1;
    } else break;
  }
  return [out, i];
}

function readParens(s, i) {
  // s[i] === "("
  let depth = 0;
  for (let j = i; j < s.length; j += 1) {
    if (s[j] === "(") depth += 1;
    else if (s[j] === ")") {
      depth -= 1;
      if (depth === 0) return [s.slice(i + 1, j), j + 1];
    }
  }
  return [s.slice(i + 1), s.length];
}

function parseNth(arg) {
  const a = arg.trim().toLowerCase().replace(/\s+of\s+.*$/, "");
  if (a === "odd") return { a: 2, b: 1 };
  if (a === "even") return { a: 2, b: 0 };
  const m = /^([+-]?\d*)n\s*(?:([+-])\s*(\d+))?$/.exec(a);
  if (m) {
    const av = m[1] === "" || m[1] === "+" ? 1 : m[1] === "-" ? -1 : parseInt(m[1], 10);
    const bv = m[2] ? (m[2] === "-" ? -1 : 1) * parseInt(m[3], 10) : 0;
    return { a: av, b: bv };
  }
  if (/^[+-]?\d+$/.test(a)) return { a: 0, b: parseInt(a, 10) };
  return null;
}

function nthMatches({ a, b }, pos) {
  if (a === 0) return pos === b;
  const k = (pos - b) / a;
  return Number.isInteger(k) && k >= 0;
}

/**
 * Parses one complex selector. Returns {parts:[{compound, comb}], spec:[a,b,c]}, or null
 * when the selector uses a pseudo-element, a state pseudo-class or syntax this checker
 * does not support (such a selector never matches).
 */
export function parseSelector(text) {
  const s = String(text || "").trim();
  if (!s) return null;
  const parts = [];
  let compound = newCompound();
  let comb = null;
  let i = 0;
  let sawAny = false;
  function newCompound() {
    return { tag: null, ids: [], classes: [], attrs: [], pseudos: [] };
  }
  function pushCompound() {
    if (!sawAny) return false;
    parts.push({ compound, comb });
    compound = newCompound();
    sawAny = false;
    return true;
  }
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c) || c === ">" || c === "+" || c === "~") {
      let j = i;
      let k = " ";
      while (j < s.length && /[\s>+~]/.test(s[j])) {
        if (s[j] !== " " && !/\s/.test(s[j])) {
          if (k !== " ") return null;
          k = s[j];
        }
        j += 1;
      }
      if (j >= s.length) break;
      if (!pushCompound()) return null;
      comb = k;
      i = j;
      continue;
    }
    if (c === "*") {
      compound.tag = "*";
      sawAny = true;
      i += 1;
    } else if (c === "#") {
      const [id, j] = readIdent(s, i + 1);
      if (!id) return null;
      compound.ids.push(id);
      sawAny = true;
      i = j;
    } else if (c === ".") {
      const [cl, j] = readIdent(s, i + 1);
      if (!cl) return null;
      compound.classes.push(cl);
      sawAny = true;
      i = j;
    } else if (c === "[") {
      const e = s.indexOf("]", i);
      if (e < 0) return null;
      const body = s.slice(i + 1, e).trim();
      const am = /^([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:([~|^$*]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+))\s*([iIsS])?)?$/.exec(body);
      if (!am) return null;
      compound.attrs.push({
        name: am[1].toLowerCase(),
        op: am[2] || null,
        value: am[3] ?? am[4] ?? am[5] ?? null,
        ci: (am[6] || "").toLowerCase() === "i",
      });
      sawAny = true;
      i = e + 1;
    } else if (c === ":") {
      if (s[i + 1] === ":") return null; // pseudo-element
      const [name0, j] = readIdent(s, i + 1);
      const name = name0.toLowerCase();
      if (!name) return null;
      if (name === "before" || name === "after" || name === "first-line" || name === "first-letter") return null;
      if (!MATCHABLE_PSEUDOS.has(name)) return null; // state pseudo-class or unsupported
      let arg = null;
      let k = j;
      if (s[j] === "(") {
        [arg, k] = readParens(s, j);
      }
      const p = { name, arg };
      if (["not", "is", "where", "matches"].includes(name)) {
        if (arg == null) return null;
        const list = splitTopLevel(arg, ",").map((x) => parseSelector(x.trim()));
        if (list.some((x) => !x)) return null;
        p.list = list;
      } else if (name.startsWith("nth-")) {
        if (arg == null) return null;
        p.nth = parseNth(arg);
        if (!p.nth) return null;
      } else if (arg != null) return null;
      compound.pseudos.push(p);
      sawAny = true;
      i = k;
    } else if (/[a-zA-Z_\\ -￿-]/.test(c)) {
      const [tag, j] = readIdent(s, i);
      if (!tag) return null;
      compound.tag = tag.toLowerCase();
      sawAny = true;
      i = j;
    } else {
      return null;
    }
  }
  if (!pushCompound()) return null;
  return { parts, spec: specificityOf(parts) };
}

function specificityOf(parts) {
  let a = 0;
  let b = 0;
  let c = 0;
  for (const { compound } of parts) {
    a += compound.ids.length;
    b += compound.classes.length + compound.attrs.length;
    if (compound.tag && compound.tag !== "*") c += 1;
    for (const p of compound.pseudos) {
      if (p.name === "where") continue;
      if (p.list) {
        let best = [0, 0, 0];
        for (const sel of p.list) if (cmpSpec(sel.spec, best) > 0) best = sel.spec;
        a += best[0];
        b += best[1];
        c += best[2];
      } else b += 1;
    }
  }
  return [a, b, c];
}

function cmpSpec(x, y) {
  return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
}

function parentEl(el) {
  const p = el.parent;
  return p && p.tag !== "#document" ? p : null;
}

function matchAttr(el, { name, op, value, ci }) {
  if (!el.attrs.has(name)) return false;
  if (!op) return true;
  let v = el.attrs.get(name);
  let want = value ?? "";
  if (ci) {
    v = v.toLowerCase();
    want = want.toLowerCase();
  }
  switch (op) {
    case "=":
      return v === want;
    case "~=":
      return v.split(/\s+/).includes(want);
    case "|=":
      return v === want || v.startsWith(want + "-");
    case "^=":
      return want !== "" && v.startsWith(want);
    case "$=":
      return want !== "" && v.endsWith(want);
    case "*=":
      return want !== "" && v.includes(want);
    default:
      return false;
  }
}

function matchPseudo(el, p) {
  const sibs = el.parent ? el.parent.elChildren : [el];
  const idx = el.elIndex;
  switch (p.name) {
    case "root":
      return el.tag === "html";
    case "first-child":
      return idx === 0;
    case "last-child":
      return idx === sibs.length - 1;
    case "only-child":
      return sibs.length === 1;
    case "nth-child":
      return nthMatches(p.nth, idx + 1);
    case "nth-last-child":
      return nthMatches(p.nth, sibs.length - idx);
    case "first-of-type":
    case "last-of-type":
    case "only-of-type":
    case "nth-of-type":
    case "nth-last-of-type": {
      const same = sibs.filter((x) => x.tag === el.tag);
      const pos = same.indexOf(el);
      if (p.name === "first-of-type") return pos === 0;
      if (p.name === "last-of-type") return pos === same.length - 1;
      if (p.name === "only-of-type") return same.length === 1;
      if (p.name === "nth-of-type") return nthMatches(p.nth, pos + 1);
      return nthMatches(p.nth, same.length - pos);
    }
    case "not":
      return !p.list.some((sel) => matchSelector(el, sel));
    case "is":
    case "where":
    case "matches":
      return p.list.some((sel) => matchSelector(el, sel));
    case "link":
    case "any-link":
      return (el.tag === "a" || el.tag === "area") && el.attrs.has("href");
    case "empty":
      return el.children.every((c) => c.type === "el" ? false : c.text === "");
    case "defined":
      return true;
    default:
      return false;
  }
}

function matchCompound(el, c) {
  if (c.tag && c.tag !== "*" && el.tag !== c.tag) return false;
  for (const id of c.ids) if (el.attrs.get("id") !== id) return false;
  for (const cl of c.classes) if (!el.classes.has(cl)) return false;
  for (const a of c.attrs) if (!matchAttr(el, a)) return false;
  for (const p of c.pseudos) if (!matchPseudo(el, p)) return false;
  return true;
}

function matchAt(el, parts, idx) {
  if (!matchCompound(el, parts[idx].compound)) return false;
  if (idx === 0) return true;
  const comb = parts[idx].comb;
  if (comb === ">") {
    const p = parentEl(el);
    return p ? matchAt(p, parts, idx - 1) : false;
  }
  if (comb === " ") {
    for (let p = parentEl(el); p; p = parentEl(p)) if (matchAt(p, parts, idx - 1)) return true;
    return false;
  }
  const sibs = el.parent ? el.parent.elChildren : [];
  if (comb === "+") {
    const s = sibs[el.elIndex - 1];
    return s ? matchAt(s, parts, idx - 1) : false;
  }
  if (comb === "~") {
    for (let k = el.elIndex - 1; k >= 0; k -= 1) if (matchAt(sibs[k], parts, idx - 1)) return true;
    return false;
  }
  return false;
}

export function matchSelector(el, sel) {
  return matchAt(el, sel.parts, sel.parts.length - 1);
}

// ---------------------------------------------------------------------------
// Values: var(), lengths, font shorthand, background shorthand
// ---------------------------------------------------------------------------

const UNRESOLVED = Symbol("unresolved");

function resolveVars(value, custom, depth = 0) {
  if (value == null) return UNRESOLVED;
  const v = String(value);
  if (!/var\(/i.test(v)) return v;
  if (depth > MAX_VAR_DEPTH) return UNRESOLVED;
  let out = "";
  let i = 0;
  while (i < v.length) {
    const k = v.toLowerCase().indexOf("var(", i);
    if (k < 0) {
      out += v.slice(i);
      break;
    }
    out += v.slice(i, k);
    const [inner, end] = readParens(v, k + 3);
    const comma = findTopLevel(inner, 0, inner.length, ",");
    const name = (comma >= 0 ? inner.slice(0, comma) : inner).trim();
    const fallback = comma >= 0 ? inner.slice(comma + 1).trim() : null;
    let rep = custom.has(name) ? custom.get(name) : null;
    if (rep != null) rep = resolveVars(rep, custom, depth + 1);
    if ((rep == null || rep === UNRESOLVED || String(rep).trim() === "") && fallback != null) {
      rep = resolveVars(fallback, custom, depth + 1);
    }
    if (rep == null || rep === UNRESOLVED) return UNRESOLVED;
    out += rep;
    i = end;
  }
  return out;
}

const FONT_SIZE_KEYWORDS = {
  "xx-small": 9, "x-small": 10, small: 13, medium: 16, large: 18, "x-large": 24, "xx-large": 32, "xxx-large": 48,
};

/** Evaluates a CSS length (with calc/min/max/clamp) to px. Returns null if unknown. */
export function evalLength(raw, ctx) {
  const src = String(raw || "").trim().toLowerCase();
  if (!src) return null;
  let pos = 0;
  const peek = () => {
    while (pos < src.length && /\s/.test(src[pos])) pos += 1;
    return src[pos];
  };
  function num() {
    const m = /^([+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?)(px|em|rem|%|pt|pc|in|cm|mm|q|vw|vh|vmin|vmax|ex|ch|lh|rlh)?/.exec(src.slice(pos));
    if (!m) return null;
    pos += m[0].length;
    const n = parseFloat(m[1]);
    const u = m[2];
    if (!u) return { v: n, len: false };
    const em = ctx.parentPx;
    const map = {
      px: 1, em, rem: ctx.rootPx, "%": ctx.percentBase / 100, pt: 4 / 3, pc: 16, in: 96, cm: 96 / 2.54,
      mm: 96 / 25.4, q: 96 / 101.6, vw: ctx.vw / 100, vh: ctx.vh / 100, vmin: Math.min(ctx.vw, ctx.vh) / 100,
      vmax: Math.max(ctx.vw, ctx.vh) / 100, ex: em / 2, ch: em / 2, lh: em * 1.2, rlh: ctx.rootPx * 1.2,
    };
    return { v: n * map[u], len: true };
  }
  function fnCall(name) {
    pos += name.length + 1;
    const args = [];
    for (;;) {
      const a = expr();
      if (!a) return null;
      args.push(a);
      const c = peek();
      if (c === ",") {
        pos += 1;
        continue;
      }
      if (c === ")") {
        pos += 1;
        break;
      }
      return null;
    }
    if (name === "calc") return args.length === 1 ? args[0] : null;
    if (name === "min") return { v: Math.min(...args.map((a) => a.v)), len: args.some((a) => a.len) };
    if (name === "max") return { v: Math.max(...args.map((a) => a.v)), len: args.some((a) => a.len) };
    if (name === "clamp" && args.length === 3) {
      return { v: Math.max(args[0].v, Math.min(args[1].v, args[2].v)), len: true };
    }
    return null;
  }
  function atom() {
    const c = peek();
    if (c === "(") {
      pos += 1;
      const e = expr();
      if (!e || peek() !== ")") return null;
      pos += 1;
      return e;
    }
    for (const f of ["calc", "min", "max", "clamp"]) {
      if (src.startsWith(f + "(", pos)) return fnCall(f);
    }
    return num();
  }
  function term() {
    let left = atom();
    while (left) {
      const c = peek();
      if (c !== "*" && c !== "/") break;
      pos += 1;
      const right = atom();
      if (!right) return null;
      if (c === "*") left = { v: left.v * right.v, len: left.len || right.len };
      else {
        if (right.len || right.v === 0) return null;
        left = { v: left.v / right.v, len: left.len };
      }
    }
    return left;
  }
  function expr() {
    let left = term();
    while (left) {
      const c = peek();
      if (c !== "+" && c !== "-") break;
      pos += 1;
      const right = term();
      if (!right) return null;
      left = { v: c === "+" ? left.v + right.v : left.v - right.v, len: left.len || right.len };
    }
    return left;
  }
  const r = expr();
  if (!r || peek() !== undefined) return null;
  if (!r.len && r.v !== 0) return null;
  return Number.isFinite(r.v) ? r.v : null;
}

function fontSizeFrom(value, parentPx, rootPx, env) {
  const v = String(value).trim().toLowerCase();
  if (FONT_SIZE_KEYWORDS[v]) return FONT_SIZE_KEYWORDS[v];
  if (v === "smaller") return parentPx / 1.2;
  if (v === "larger") return parentPx * 1.2;
  return evalLength(v, { parentPx, rootPx, percentBase: parentPx, vw: env.width, vh: env.height });
}

function fontWeightFrom(value, parentWeight) {
  const v = String(value).trim().toLowerCase();
  if (v === "normal") return 400;
  if (v === "bold") return 700;
  if (v === "bolder") return parentWeight < 350 ? 400 : parentWeight < 550 ? 700 : 900;
  if (v === "lighter") return parentWeight < 550 ? 100 : parentWeight < 750 ? 400 : 700;
  const n = Number(v);
  return Number.isFinite(n) && n >= 1 && n <= 1000 ? n : null;
}

const CSS_WIDE = new Set(["inherit", "initial", "unset", "revert", "revert-layer"]);

/** Splits the `font` shorthand into {size, weight}; null when it is not understood. */
function splitFontShorthand(value) {
  const v = String(value).trim();
  if (/^(caption|icon|menu|message-box|small-caption|status-bar)$/i.test(v)) return null;
  const tokens = splitTopLevel(v, " ").filter(Boolean);
  let weight = "normal";
  for (const tok of tokens) {
    const t = tok.toLowerCase();
    if (/^(bold|bolder|lighter|[1-9]00|[1-9]\d{0,2}(?:\.\d+)?)$/.test(t) && !/[a-z%]$/.test(t.replace(/^(bold|bolder|lighter)$/, ""))) {
      weight = t;
      continue;
    }
    if (/^(normal|italic|oblique|small-caps|condensed|expanded|semi-condensed|semi-expanded)$/.test(t)) continue;
    const size = t.split("/")[0];
    return { size, weight };
  }
  return null;
}

/** Extracts {color, image} from the `background` shorthand (colour is in the last layer). */
function splitBackgroundShorthand(value) {
  const v = String(value).trim();
  const image = /(?:gradient|url|image-set|image|element|cross-fade)\s*\(/i.test(v);
  const layers = splitTopLevel(v, ",");
  const last = layers[layers.length - 1] || "";
  let color = null;
  for (const tok of splitTopLevel(last.replace(/\//g, " "), " ")) {
    const t = tok.trim();
    if (!t) continue;
    if (parseColor(t) || /^(currentcolor|canvas|canvastext)$/i.test(t) || /^light-dark\(/i.test(t) || UNSUPPORTED_COLOR_FN.test(t)) {
      color = t;
    }
  }
  return { color: color || "transparent", image };
}

// ---------------------------------------------------------------------------
// Cascade
// ---------------------------------------------------------------------------

const GROUPS = {
  "background-color": ["background-color", "background"],
  "background-image": ["background-image", "background"],
  "font-size": ["font-size", "font"],
  "font-weight": ["font-weight", "font"],
  color: ["color"],
  display: ["display"],
  visibility: ["visibility"],
  opacity: ["opacity"],
  position: ["position"],
};

const HEADING_EM = { h1: 2, h2: 1.5, h3: 1.17, h4: 1, h5: 0.83, h6: 0.67 };
const BOLD_TAGS = new Set(["h1", "h2", "h3", "h4", "h5", "h6", "b", "strong", "th", "dt"]);
const FORM_CONTROLS = new Set(["button", "select", "textarea", "input", "option", "optgroup"]);
const SKIP_TEXT_TAGS = new Set(["head", "script", "style", "template", "noscript", "title", "textarea", "iframe", "object", "noembed", "noframes", "xmp"]);

function cmpCandidate(x, y) {
  return x.layer - y.layer || cmpSpec(x.spec, y.spec) || x.order - y.order;
}

function winnerFor(cands, group) {
  let best = null;
  for (const prop of group) {
    const list = cands.get(prop);
    if (!list) continue;
    for (const c of list) if (!best || cmpCandidate(c, best) > 0) best = { ...c, prop };
  }
  return best;
}

function colorValue(raw, scheme, parentColor) {
  // Returns {color} | {unresolved: reason} | {invalid: true}
  const v = String(raw).trim();
  const low = v.toLowerCase();
  if (low === "currentcolor") return { color: parentColor };
  if (low === "canvastext") return { color: parseColor(SCHEMES[scheme].fg) };
  if (low === "canvas") return { color: parseColor(SCHEMES[scheme].bg) };
  if (low === "linktext") return { color: parseColor(SCHEMES[scheme].link) };
  const ld = /^light-dark\(([\s\S]*)\)$/i.exec(v);
  if (ld) {
    const args = splitTopLevel(ld[1], ",");
    if (args.length !== 2) return { invalid: true };
    return colorValue(args[scheme === "dark" ? 1 : 0], scheme, parentColor);
  }
  const c = parseColor(v);
  if (c) return { color: c };
  if (UNSUPPORTED_COLOR_FN.test(v)) return { unresolved: "colour function not supported by the checker" };
  return { invalid: true };
}

/**
 * Computes styles for every element for one pass (scheme + viewport width).
 * Returns Map<element, style>.
 */
function computeStyles(doc, matched, env) {
  const styles = new Map();
  const scheme = env.scheme;
  const rootPx = { v: 16 };
  const rootStyle = {
    color: parseColor(SCHEMES[scheme].fg),
    colorReason: null,
    colorDefault: true,
    fontPx: 16,
    weight: 400,
    custom: new Map(),
    hidden: false,
    invisible: false,
    lowOpacity: false,
  };

  function visit(el, parent, depth) {
    const cands = new Map();
    for (const m of matched.get(el) || []) {
      if (!m.rule.media.every((q) => evalMedia(q, env))) continue;
      for (const d of m.rule.decls) {
        const layer = d.important ? 3 : 1;
        const c = { value: d.value, layer, spec: m.spec, order: m.rule.order };
        if (!cands.has(d.prop)) cands.set(d.prop, []);
        cands.get(d.prop).push(c);
      }
    }
    for (const d of el.inlineDecls || []) {
      const c = { value: d.value, layer: d.important ? 4 : 2, spec: [0, 0, 0], order: 0 };
      if (!cands.has(d.prop)) cands.set(d.prop, []);
      cands.get(d.prop).push(c);
    }

    // Custom properties (inherited).
    const custom = new Map(parent.custom);
    for (const [prop, list] of cands) {
      if (!prop.startsWith("--")) continue;
      let best = null;
      for (const c of list) if (!best || cmpCandidate(c, best) > 0) best = c;
      const val = best.value.trim();
      if (CSS_WIDE.has(val.toLowerCase())) {
        if (val.toLowerCase() !== "inherit") custom.delete(prop);
      } else custom.set(prop, best.value);
    }

    const get = (name) => {
      const w = winnerFor(cands, GROUPS[name]);
      if (!w) return null;
      let value = resolveVars(w.value, custom);
      if (value === UNRESOLVED) return { unresolved: true, prop: w.prop };
      if (w.prop === "background") {
        const bg = splitBackgroundShorthand(value);
        value = name === "background-color" ? bg.color : bg.image ? "image" : "none";
      } else if (w.prop === "font") {
        const f = splitFontShorthand(value);
        if (!f) return { unresolved: true, prop: w.prop };
        value = name === "font-size" ? f.size : f.weight;
      }
      return { value: String(value).trim(), prop: w.prop };
    };

    const st = { tag: el.tag, custom, parent };

    // display / visibility / hidden
    const disp = get("display");
    st.hidden = parent.hidden || el.attrs.has("hidden") || (disp && !disp.unresolved && disp.value.toLowerCase() === "none");
    const vis = get("visibility");
    if (vis && !vis.unresolved && !CSS_WIDE.has(vis.value.toLowerCase())) {
      st.invisible = vis.value.toLowerCase() !== "visible";
    } else st.invisible = parent.invisible;
    const op = get("opacity");
    let opv = 1;
    if (op) {
      if (op.unresolved) opv = 0.5;
      else {
        const o = op.value.trim();
        opv = o.endsWith("%") ? parseFloat(o) / 100 : parseFloat(o);
        if (!Number.isFinite(opv)) opv = 1;
      }
    }
    st.lowOpacity = parent.lowOpacity || opv < 1;
    const pos = get("position");
    st.positioned = Boolean(pos && (pos.unresolved || /^(absolute|fixed)$/i.test(pos.value)));

    // font-size
    const fs = get("font-size");
    if (fs) {
      if (fs.unresolved || CSS_WIDE.has(fs.value.toLowerCase())) {
        st.fontPx = fs.unresolved ? null : fs.value.toLowerCase() === "initial" ? 16 : parent.fontPx;
      } else {
        st.fontPx = parent.fontPx == null ? null : fontSizeFrom(fs.value, parent.fontPx, rootPx.v, env);
      }
    } else if (HEADING_EM[el.tag]) {
      st.fontPx = parent.fontPx == null ? null : parent.fontPx * HEADING_EM[el.tag];
    } else if (el.tag === "small" || el.tag === "sub" || el.tag === "sup") {
      st.fontPx = parent.fontPx == null ? null : parent.fontPx / 1.2;
    } else st.fontPx = parent.fontPx;
    if (el.tag === "html" && st.fontPx != null) rootPx.v = st.fontPx;

    // font-weight
    const fw = get("font-weight");
    if (fw && !fw.unresolved && !CSS_WIDE.has(fw.value.toLowerCase())) {
      st.weight = fontWeightFrom(fw.value, parent.weight) ?? parent.weight;
    } else if (fw && fw.unresolved) st.weight = parent.weight;
    else st.weight = BOLD_TAGS.has(el.tag) ? Math.max(700, parent.weight) : parent.weight;

    // color
    st.color = parent.color;
    st.colorReason = parent.colorReason;
    st.colorDefault = parent.colorDefault;
    const col = get("color");
    if (col) {
      if (col.unresolved) {
        st.color = null;
        st.colorReason = "text colour uses a var() that is not set";
      } else if (!CSS_WIDE.has(col.value.toLowerCase())) {
        const cv = colorValue(col.value, scheme, parent.color);
        if (cv.color) {
          st.color = cv.color;
          st.colorReason = null;
          st.colorDefault = /^currentcolor$/i.test(col.value) ? parent.colorDefault : /^(canvas|canvastext|linktext)$/i.test(col.value);
        } else {
          st.color = null;
          st.colorReason = cv.unresolved || "colour value not understood by the checker";
        }
      } else if (col.value.toLowerCase() === "initial") {
        st.color = parseColor(SCHEMES[scheme].fg);
        st.colorReason = null;
        st.colorDefault = true;
      }
    } else if ((el.tag === "a" && el.attrs.has("href")) || el.tag === "area") {
      st.color = parseColor(SCHEMES[scheme].link);
      st.colorReason = null;
      st.colorDefault = true;
    } else if (el.tag === "mark") {
      st.color = parseColor("#000000");
      st.colorReason = null;
      st.colorDefault = false;
    }

    // background
    st.bg = { r: 0, g: 0, b: 0, a: 0 };
    st.bgReason = null;
    st.bgSet = false;
    const bgc = get("background-color");
    if (bgc) {
      st.bgSet = true;
      if (bgc.unresolved) st.bgReason = "background uses a var() that is not set";
      else if (!CSS_WIDE.has(bgc.value.toLowerCase())) {
        const cv = colorValue(bgc.value, scheme, st.color || parent.color);
        if (cv.color) st.bg = cv.color;
        else st.bgReason = cv.unresolved || "background colour not understood by the checker";
      }
    } else if (el.tag === "mark") {
      st.bg = parseColor("#ffff00");
      st.bgSet = true;
    }
    const bgi = get("background-image");
    if (bgi) {
      if (bgi.unresolved) st.bgReason = st.bgReason || "background uses a var() that is not set";
      else if (bgi.value.toLowerCase() === "image" || /(?:gradient|url|image-set|image|element|cross-fade)\s*\(/i.test(bgi.value)) {
        st.bgReason = "background image or gradient";
        st.bgSet = true;
      }
    }

    styles.set(el, st);
    if (depth < MAX_WALK_DEPTH * 64) {
      for (const c of el.elChildren) visit(c, st, depth + 1);
    }
  }
  for (const c of doc.elChildren) visit(c, rootStyle, 0);
  return styles;
}

// ---------------------------------------------------------------------------
// Page model: tree + stylesheets + matched rules
// ---------------------------------------------------------------------------

function resolveSitePath(href, pagePath) {
  const h = String(href || "").trim().split(/[?#]/)[0];
  if (!h || /^[a-z][a-z0-9+.-]*:/i.test(h) || h.startsWith("//")) return null;
  let decoded;
  try {
    decoded = decodeURIComponent(h);
  } catch {
    decoded = h;
  }
  const baseDir = pagePath.endsWith("/") ? pagePath : pagePath.slice(0, pagePath.lastIndexOf("/") + 1);
  const joined = decoded.startsWith("/") ? decoded : baseDir + decoded;
  const out = [];
  for (const seg of joined.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") out.pop();
    else out.push(seg);
  }
  return "/" + out.join("/");
}

async function buildPage(html, { pagePath, loadCss }) {
  const doc = parseHtml(html);
  const counter = { n: 0 };
  const rules = [];
  const notes = [];
  const makeImporter = (basePath) => async (href) => {
    const p = resolveSitePath(href, basePath);
    if (!p || !loadCss) return null;
    const text = await loadCss(p);
    if (text == null) return null;
    return { text, importCss: makeImporter(p) };
  };
  for (const el of walkElements(doc)) {
    if (el.inSvg) continue;
    if (el.tag === "style") {
      const media = el.attrs.get("media");
      rules.push(...(await parseStylesheet(el.rawText || "", {
        media: media ? [media] : [],
        importCss: makeImporter(pagePath),
        counter,
      })));
    } else if (el.tag === "link") {
      const rel = (el.attrs.get("rel") || "").toLowerCase().split(/\s+/);
      if (!rel.includes("stylesheet") || rel.includes("alternate")) continue;
      const href = el.attrs.get("href") || "";
      const p = resolveSitePath(href, pagePath);
      if (!p) {
        notes.push(`stylesheet ${href || "(empty)"} is outside the site, not read`);
        continue;
      }
      const text = loadCss ? await loadCss(p) : null;
      if (text == null) {
        notes.push(`stylesheet ${p} not found in the site folder`);
        continue;
      }
      const media = el.attrs.get("media");
      rules.push(...(await parseStylesheet(text, {
        media: media ? [media] : [],
        importCss: makeImporter(p),
        counter,
      })));
    }
  }
  // Match every rule once; media conditions are filtered per pass.
  const matched = new Map();
  for (const el of walkElements(doc)) {
    if (el.inSvg) continue;
    const style = el.attrs.get("style");
    if (style) el.inlineDecls = parseDeclarations(style);
    const list = [];
    for (const rule of rules) {
      let best = null;
      for (const sel of rule.selectors) {
        if (matchSelector(el, sel) && (!best || cmpSpec(sel.spec, best) > 0)) best = sel.spec;
      }
      if (best) list.push({ rule, spec: best });
    }
    if (list.length) matched.set(el, list);
  }
  return { doc, rules, matched, notes };
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

function describe(el) {
  let s = el.tag;
  const id = el.attrs.get("id");
  if (id) s += `#${id}`;
  const cls = [...el.classes].slice(0, 3);
  if (cls.length) s += "." + cls.join(".");
  return s;
}

function quoteSample(text, max = 40) {
  const t = collapseWs(text);
  return t.length > max ? `"${t.slice(0, max - 1)}…"` : `"${t}"`;
}

function isHiddenByAttr(el) {
  for (let e = el; e && e.tag !== "#document"; e = e.parent) {
    if (e.attrs.has("hidden") || e.tag === "template") return true;
  }
  return false;
}

/** Simplified accessible name from content (text, img alt, svg labels), skipping aria-hidden. */
function nameFromContent(node, depth = 0) {
  if (depth > 64) return "";
  if (node.type === "text") return node.text;
  const el = node;
  if (el.attrs.get("aria-hidden") === "true" || el.attrs.has("hidden")) return "";
  if (["script", "style", "template", "noscript"].includes(el.tag)) return "";
  const label = (el.attrs.get("aria-label") || "").trim();
  if (label && depth > 0) return ` ${label} `;
  if (el.tag === "img" || (el.tag === "input" && (el.attrs.get("type") || "").toLowerCase() === "image")) {
    return ` ${el.attrs.get("alt") || ""} `;
  }
  if (el.tag === "svg") {
    const t = el.elChildren.find((c) => c.tag === "title");
    return t ? ` ${textContent(t)} ` : "";
  }
  let out = "";
  for (const c of el.children) out += nameFromContent(c, depth + 1);
  if (/^(div|p|li|h[1-6]|br|section|article|header|footer|nav|main|td|th|tr|dt|dd|ul|ol)$/.test(el.tag)) out = ` ${out} `;
  return out;
}

function accessibleName(el, idMap, { fromContent = true } = {}) {
  const lb = (el.attrs.get("aria-labelledby") || "").trim();
  if (lb) {
    const parts = lb.split(/\s+/).map((id) => idMap.get(id)).filter(Boolean);
    const t = collapseWs(parts.map((p) => nameFromContent(p, 1)).join(" "));
    if (t) return t;
  }
  const al = collapseWs(el.attrs.get("aria-label") || "");
  if (al) return al;
  if (fromContent) {
    const t = collapseWs(nameFromContent(el, 0));
    if (t) return t;
  }
  return collapseWs(el.attrs.get("title") || "");
}

// The HTTPS gateways that serve LNS sites as `https://<name>.<domain>/`. A link written that way only works
// through the gateway; `lns://<name>` works in LNS browsers and the gateway turns it into the https address.
export const LNS_GATEWAY_DOMAINS = ["lnsweb.online", "nameswallet.app"];

/**
 * `https://vest.lnsweb.online/docs/` -> `lns://vest/docs/`; null for anything that is not one LNS site on a
 * gateway domain (the apex, reserved hosts like `lez` and `www`, other domains, ports, user info, `/.lns/` paths).
 */
export function gatewayLinkToLns(href) {
  const raw = String(href ?? "").trim();
  if (!/^https:\/\//i.test(raw)) return null;
  let u;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password || u.port) return null;
  for (const domain of LNS_GATEWAY_DOMAINS) {
    const host = parseGatewayHost(u.hostname, domain);
    if (!host.ok) continue;
    if (u.pathname.startsWith("/.lns/")) return null;
    const rest = (u.pathname === "/" ? "" : u.pathname) + u.search + u.hash;
    return `lns://${host.name}${rest}`;
  }
  return null;
}

const VAGUE_LINK_TEXT = new Set(["click here", "here", "read more", "link", "more", "click", "this link", "learn more", "more info", "this"]);

function normalizeHref(href, pagePath) {
  const h = String(href || "").trim();
  try {
    const u = new URL(h, `https://site.invalid${pagePath}`);
    if (u.host === "site.invalid" && u.protocol === "https:") {
      return u.pathname.replace(/\/index\.html?$/i, "/") + u.search + u.hash;
    }
    return u.href;
  } catch {
    return h;
  }
}

export const ALT_GUIDANCE =
  "Describe the image as if to someone who has never seen it: what is in it, what is happening, any text it shows. Plain words, no selling.";

export const ALT_PROMO_WORDS = [
  "stunning", "amazing", "beautiful", "best", "world-class", "cutting-edge", "revolutionary", "innovative",
  "premium", "perfect", "ultimate", "exclusive", "unique", "seamless", "leading", "powerful", "discover",
  "unlock", "elevate", "experience", "solution",
];
const ALT_PROMO_RE = new RegExp(`(?<![\\w-])(${ALT_PROMO_WORDS.map((w) => w.replace(/-/g, "\\-")).join("|")})(?![\\w-])`, "gi");
const ALT_GENERIC = new Set(["image", "photo", "picture", "logo", "img", "photograph"]);
const ALT_FILENAME_RE = /^(?:[^\s/]+\.(?:jpe?g|png|gif|webp|avif|svg|bmp|tiff?)|(?:img|dsc|dscn|pxl|image|photo|screenshot)[-_ ]?\d+)$/i;
const ALT_OF_RE = /^(?:an?\s+|the\s+)?(?:image|picture|photo|photograph)\s+of\b/i;

function shortSrc(src) {
  return src.length > 60 ? src.slice(0, 57) + "..." : src;
}

/** Warnings about the wording of a non-empty alt (or svg label). */
export function checkAltQuality(alt, line, what, add) {
  const text = collapseWs(alt);
  const low = text.toLowerCase().replace(/[.\s]+$/, "");
  const hint = { hint: ALT_GUIDANCE };
  if (ALT_FILENAME_RE.test(text)) {
    add(line, "warning", "a11y-img-alt-generic", `${what} "${text}" is a file name, not a description`, hint);
  } else if (ALT_GENERIC.has(low)) {
    add(line, "warning", "a11y-img-alt-generic", `${what} "${text}" says only what kind of thing it is`, hint);
  } else if (ALT_OF_RE.test(text)) {
    add(line, "warning", "a11y-img-alt-generic", `${what} "${text}" starts with "${ALT_OF_RE.exec(text)[0]}"; screen readers already say it is an image`, hint);
  } else if (text.split(/\s+/).filter(Boolean).length < 4) {
    add(line, "warning", "a11y-img-alt-short", `${what} "${text}" is under 4 words`, hint);
  }
  const promo = new Set();
  for (const m of text.matchAll(ALT_PROMO_RE)) promo.add(m[1].toLowerCase());
  if (text.includes("!")) promo.add("!");
  if (promo.size > 0) {
    add(line, "warning", "a11y-img-alt-promo", `${what} "${text}" uses promotional wording: ${[...promo].map((w) => `"${w}"`).join(", ")}`, hint);
  }
}

function hasEmptyAltImg(el) {
  return el.elChildren.some((c) => (c.tag === "img" && c.attrs.has("alt") && !collapseWs(c.attrs.get("alt"))) || hasEmptyAltImg(c));
}

/** Says why an alt="" image still needs a name (a link's or figure's only content), or null. */
function emptyAltNeedsName(img) {
  for (let p = img.parent; p && p.tag !== "#document"; p = p.parent) {
    if (p.tag === "a" && p.attrs.has("href")) {
      if (!collapseWs(p.attrs.get("aria-label") || "") && !collapseWs(nameFromContent(p, 0))) return "the only content of a link";
      return null;
    }
    if (p.tag === "figure") {
      if (!collapseWs(p.attrs.get("aria-label") || "") && !collapseWs(nameFromContent(p, 0))) return "the only thing in a <figure>";
      return null;
    }
  }
  return null;
}

function checkBasics(doc, add) {
  const html = findFirst(doc, (e) => e.tag === "html");
  if (!html) add(1, "error", "a11y-lang", "No <html lang>: add <html lang=\"en\"> (or the page's language)");
  else if (!(html.attrs.get("lang") || "").trim()) {
    add(html.line, "error", "a11y-lang", "<html> has no lang: add lang=\"en\" (or the page's language)");
  }
  const title = findFirst(doc, (e) => e.tag === "title" && !e.inSvg);
  if (!title) add(1, "error", "a11y-title", "No <title>");
  else if (!collapseWs(textContent(title))) add(title.line, "error", "a11y-title", "<title> is empty");

  for (const el of walkElements(doc)) {
    if (el.tag !== "meta" || (el.attrs.get("name") || "").toLowerCase() !== "viewport") continue;
    const content = (el.attrs.get("content") || "").toLowerCase();
    const kv = new Map();
    for (const part of content.split(/[,;]/)) {
      const [k, v] = part.split("=").map((x) => (x || "").trim());
      if (k) kv.set(k, v || "");
    }
    const us = kv.get("user-scalable");
    if (us !== undefined && (us === "no" || us === "0" || (Number.isFinite(parseFloat(us)) && parseFloat(us) < 1 && parseFloat(us) > -1))) {
      add(el.line, "error", "a11y-viewport-zoom", `meta viewport sets user-scalable=${us}, which stops zooming`);
    }
    const ms = kv.get("maximum-scale");
    if (ms !== undefined && Number.isFinite(parseFloat(ms)) && parseFloat(ms) < 2) {
      add(el.line, "error", "a11y-viewport-zoom", `meta viewport sets maximum-scale=${ms}; zoom must reach at least 2 (200%)`);
    }
  }
}

function checkHeadings(doc, idMap, add) {
  const heads = [];
  for (const el of walkElements(doc)) {
    if (el.inSvg || isHiddenByAttr(el)) continue;
    const m = /^h([1-6])$/.exec(el.tag);
    if (m) heads.push({ el, level: Number(m[1]) });
  }
  const h1s = heads.filter((h) => h.level === 1);
  if (h1s.length === 0) add(heads[0]?.el.line || 1, "warning", "a11y-h1-count", "No <h1>: give the page one main heading");
  else if (h1s.length > 1) {
    add(h1s[1].el.line, "warning", "a11y-h1-count", `${h1s.length} <h1> headings (lines ${h1s.map((h) => h.el.line).join(", ")}); use one`);
  }
  let prev = null;
  for (const h of heads) {
    if (!accessibleName(h.el, idMap)) add(h.el.line, "error", "a11y-heading-empty", `Empty <${h.el.tag}>`);
    if (prev && h.level > prev.level + 1) {
      const missing = Array.from({ length: h.level - prev.level - 1 }, (_, k) => `h${prev.level + 1 + k}`).join(", ");
      add(h.el.line, "error", "a11y-heading-skip", `<h${h.level}> follows <h${prev.level}> (line ${prev.el.line}), skipping ${missing}`);
    }
    prev = h;
  }
}

function checkNames(doc, idMap, pagePath, add) {
  const labelsFor = new Map();
  for (const el of walkElements(doc)) {
    if (el.tag === "label" && el.attrs.get("for")) {
      const id = el.attrs.get("for");
      labelsFor.set(id, (labelsFor.get(id) || "") + " " + nameFromContent(el, 1));
    }
  }
  const linkTargets = new Map(); // text -> {targets:Set, lines:[]}
  const altUses = new Map(); // alt (lower) -> {alt, srcs:Set, lines:[]}

  for (const el of walkElements(doc)) {
    if (isHiddenByAttr(el)) continue;
    const role = (el.attrs.get("role") || "").toLowerCase();
    const ariaHidden = el.attrs.get("aria-hidden") === "true";
    if (el.tag === "a" && el.attrs.has("href")) {
      const lnsHref = gatewayLinkToLns(el.attrs.get("href"));
      if (lnsHref) {
        add(el.line, "warning", "lns-link-gateway", `Link to ${el.attrs.get("href")} goes through the https gateway; use ${lnsHref} instead`, {
          hint: "LNS browsers open lns:// links directly, and the https gateway turns them into https links for ordinary browsers.",
        });
      }
      if (ariaHidden) continue;
      const name = accessibleName(el, idMap);
      if (!name && hasEmptyAltImg(el)) continue; // reported on the <img> (a11y-img-alt-empty)
      if (!name) {
        add(el.line, "error", "a11y-link-name", `Link to ${el.attrs.get("href") || "(empty href)"} has no text (add text, an img alt or aria-label)`);
        continue;
      }
      const key = name.toLowerCase().replace(/[.!:…]+$/, "").trim();
      if (VAGUE_LINK_TEXT.has(key)) {
        add(el.line, "warning", "a11y-link-vague", `Link text "${name}" does not say where it goes; describe the target`);
      }
      const target = normalizeHref(el.attrs.get("href"), pagePath);
      if (!linkTargets.has(key)) linkTargets.set(key, { name, targets: new Set(), lines: [] });
      const entry = linkTargets.get(key);
      entry.targets.add(target);
      entry.lines.push(el.line);
    } else if (el.tag === "button" || role === "button") {
      if (ariaHidden) continue;
      if (!accessibleName(el, idMap)) add(el.line, "error", "a11y-button-name", "Button has no text or aria-label");
    } else if (el.tag === "img" && !el.inSvg) {
      // Every <img> needs an alt attribute (alt="" only for decoration), even with aria-label.
      const src = el.attrs.get("src") || "";
      if (!el.attrs.has("alt")) {
        add(el.line, "error", "a11y-img-alt", `<img${src ? ` src="${shortSrc(src)}"` : ""}> has no alt (use alt="" only if it is decoration)`, { src, start: el.start, tagEnd: el.tagEnd });
        continue;
      }
      const alt = collapseWs(el.attrs.get("alt"));
      if (!alt) {
        const why = emptyAltNeedsName(el);
        if (why) add(el.line, "error", "a11y-img-alt-empty", `<img${src ? ` src="${shortSrc(src)}"` : ""}> has alt="" but is ${why}, so it needs a real alt`, { src });
        continue;
      }
      checkAltQuality(alt, el.line, "alt", add);
      const key = alt.toLowerCase();
      if (!altUses.has(key)) altUses.set(key, { alt, srcs: new Set(), lines: [] });
      const u = altUses.get(key);
      u.srcs.add(normalizeHref(src, pagePath));
      u.lines.push(el.line);
    } else if (el.tag === "input" || el.tag === "select" || el.tag === "textarea") {
      const type = (el.attrs.get("type") || "text").toLowerCase();
      if (el.tag === "input" && type === "hidden") continue;
      if (el.tag === "input" && ["submit", "reset", "button"].includes(type)) {
        // Submit and reset have a default label; a plain button needs a value.
        if (type === "button" && !collapseWs(el.attrs.get("value") || "") && !accessibleName(el, idMap, { fromContent: false })) {
          add(el.line, "error", "a11y-button-name", "<input type=\"button\"> has no value or aria-label");
        }
        continue;
      }
      if (el.tag === "input" && type === "image") {
        if (!collapseWs(el.attrs.get("alt") || "") && !accessibleName(el, idMap, { fromContent: false })) {
          add(el.line, "error", "a11y-img-alt", "<input type=\"image\"> has no alt");
        }
        continue;
      }
      let name = accessibleName(el, idMap, { fromContent: false });
      const id = el.attrs.get("id");
      if (!name && id && labelsFor.has(id)) name = collapseWs(labelsFor.get(id));
      if (!name) {
        for (let p = el.parent; p && p.tag !== "#document"; p = p.parent) {
          if (p.tag === "label") {
            name = collapseWs(nameFromContent(p, 1));
            break;
          }
        }
      }
      if (!name) name = collapseWs(el.attrs.get("placeholder") || "");
      if (!name) add(el.line, "error", "a11y-input-label", `<${el.tag}${el.tag === "input" ? ` type="${type}"` : ""}> has no label (use <label for>, aria-label or aria-labelledby)`);
    } else if (el.tag === "svg" && role === "img") {
      if (ariaHidden) continue;
      const titleEl = el.elChildren.find((c) => c.tag === "title");
      const name = accessibleName(el, idMap, { fromContent: false }) || (titleEl ? collapseWs(textContent(titleEl)) : "");
      if (!name) add(el.line, "error", "a11y-svg-name", "<svg role=\"img\"> has no aria-label, aria-labelledby or <title>");
      else checkAltQuality(name, el.line, "svg label", add);
    } else if (el.tag === "iframe") {
      if (!collapseWs(el.attrs.get("title") || "") && !accessibleName(el, idMap, { fromContent: false })) {
        add(el.line, "error", "a11y-iframe-title", "<iframe> has no title");
      }
    }
  }

  for (const u of altUses.values()) {
    if (u.srcs.size > 1) {
      add(u.lines[1], "warning", "a11y-img-alt-duplicate", `alt "${u.alt}" is used on ${u.srcs.size} different images (lines ${u.lines.slice(0, 6).join(", ")}); give each its own`);
    }
  }

  for (const entry of linkTargets.values()) {
    if (entry.targets.size > 1) {
      const lines = entry.lines.slice(0, 6).join(", ") + (entry.lines.length > 6 ? ", …" : "");
      add(entry.lines[0], "warning", "a11y-link-duplicate", `Link text "${entry.name}" goes to ${entry.targets.size} different places (lines ${lines})`);
    }
  }
}

function checkContrast(page, env, add, notChecked) {
  const styles = computeStyles(page.doc, page.matched, env);
  const canvas = parseColor(SCHEMES[env.scheme].bg);
  const seen = new Map();

  function visitText(node, el) {
    const t = node.text;
    if (!t || /^[\s ​‌‍﻿]*$/.test(t)) return;
    const st = styles.get(el);
    if (!st || st.hidden || st.invisible) return;
    // Climb for svg / form controls
    for (let e = el; e && e.tag !== "#document"; e = e.parent) {
      if (e.inSvg || e.tag === "svg") return notChecked("text inside svg");
      if (FORM_CONTROLS.has(e.tag)) {
        const cs = styles.get(e);
        if (!cs || !cs.bgSet) return notChecked("form control default colours");
        break;
      }
    }
    if (st.lowOpacity) return notChecked("opacity below 1");
    if (!st.color) return notChecked(st.colorReason || "text colour not resolved");
    const layers = [];
    for (let s = st; s && s.tag; s = s.parent) {
      if (s.bgReason) return notChecked(s.bgReason);
      if (s.bg.a > 0) {
        layers.push(s.bg);
        if (s.bg.a >= 1) break;
      }
      // A positioned box without its own opaque background sits over content we cannot see.
      if (s.positioned) return notChecked("positioned box with no opaque background");
    }
    const bgDefault = !(layers.length > 0 && layers[layers.length - 1].a >= 1);
    let bg = canvas;
    for (let k = layers.length - 1; k >= 0; k -= 1) bg = blend(layers[k], bg);
    const fg = st.color.a < 1 ? blend(st.color, bg) : st.color;
    const ratio = contrastRatio(fg, bg);
    const size = st.fontPx;
    let large;
    if (size == null) {
      if (ratio >= 4.5) return;
      if (ratio >= 3) return notChecked("text size unknown");
      large = false;
    } else {
      large = size >= 24 || (size >= 18.66 && st.weight >= 700);
    }
    const need = large ? 3 : 4.5;
    if (ratio >= need) return;
    const key = `${describe(el)}|${toHex(fg)}|${toHex(bg)}|${need}`;
    const prev = seen.get(key);
    if (prev) {
      prev.count += 1;
      return;
    }
    const item = {
      line: node.line,
      el,
      fg: toHex(fg),
      bg: toHex(bg),
      ratio,
      need,
      sample: quoteSample(t),
      large,
      count: 1,
      defaults: [st.colorDefault ? "text colour" : null, bgDefault ? "background" : null].filter(Boolean),
      // Dark pass, page set no background: the fix is a dark-mode background, so warn only.
      darkNoBg: env.scheme === "dark" && bgDefault,
    };
    seen.set(key, item);
  }

  function walk(node, depth) {
    if (depth > 4096) return;
    for (const c of node.children) {
      if (c.type === "text") {
        if (node.tag !== "#document") visitText(c, node);
      } else if (!SKIP_TEXT_TAGS.has(c.tag)) {
        walk(c, depth + 1);
      }
    }
  }
  walk(page.doc, 0);

  for (const it of seen.values()) {
    const more = it.count > 1 ? ` (and ${it.count - 1} more like it)` : "";
    const from = env.scheme === "dark" ? "the Names Browser dark theme" : "browser defaults";
    const dflt = it.defaults.length ? ` [${it.defaults.join(" and ")} not set by the page: ${from}]` : "";
    if (it.darkNoBg) {
      add(
        it.line,
        "warning",
        "a11y-contrast-dark-bg",
        `Low contrast (dark): <${describe(it.el)}> ${it.sample} is ${it.fg} on ${it.bg}, ${formatRatio(it.ratio)}:1; needs ${it.need}:1${it.large ? " (large text)" : ""}. The page sets no background, so the Names Browser dark theme is used: set a background colour for dark mode${more}`,
        { scheme: env.scheme, fg: it.fg, bg: it.bg, ratio: Number(formatRatio(it.ratio)), need: it.need },
      );
      continue;
    }
    add(
      it.line,
      "error",
      "a11y-contrast",
      `Low contrast (${env.scheme}): <${describe(it.el)}> ${it.sample} is ${it.fg} on ${it.bg}, ${formatRatio(it.ratio)}:1; needs ${it.need}:1${it.large ? " (large text)" : ""}${dflt}${more}`,
      { scheme: env.scheme, fg: it.fg, bg: it.bg, ratio: Number(formatRatio(it.ratio)), need: it.need },
    );
  }
}

/**
 * Checks one HTML page. `loadCss(sitePath)` returns the text of a site CSS file or null.
 * Returns {findings:[{line, severity, code, message}], notChecked:{total, reasons}, notes}.
 */
export async function checkHtmlAccessibility(
  html,
  { pagePath = "/index.html", loadCss = null, viewportWidth = A11Y_VIEWPORT_WIDTH, viewportHeight = A11Y_VIEWPORT_HEIGHT } = {},
) {
  const page = await buildPage(String(html || ""), { pagePath, loadCss });
  const findings = [];
  const add = (line, severity, code, message, extra = undefined) => {
    const f = { line, severity, code, message };
    if (extra) {
      const { hint, ...detail } = extra;
      if (hint) f.hint = hint;
      if (Object.keys(detail).length) f.detail = detail;
    }
    if (code.startsWith("a11y-img-alt") && !f.hint) f.hint = ALT_GUIDANCE;
    findings.push(f);
  };
  const idMap = new Map();
  for (const el of walkElements(page.doc)) {
    const id = el.attrs.get("id");
    if (id && !idMap.has(id)) idMap.set(id, el);
  }
  checkBasics(page.doc, add);
  checkHeadings(page.doc, idMap, add);
  checkNames(page.doc, idMap, pagePath, add);

  const reasons = {};
  let total = 0;
  for (const scheme of ["light", "dark"]) {
    const local = {};
    checkContrast(page, { scheme, width: viewportWidth, height: viewportHeight }, add, (reason) => {
      local[reason] = (local[reason] || 0) + 1;
    });
    // Count each text item once across both passes (use the larger pass count per reason).
    for (const [r, n] of Object.entries(local)) reasons[r] = Math.max(reasons[r] || 0, n);
  }
  for (const n of Object.values(reasons)) total += n;
  findings.sort((a, b) => a.line - b.line || (a.severity === b.severity ? 0 : a.severity === "error" ? -1 : 1));
  return { findings, notChecked: { total, reasons }, notes: page.notes };
}

// ---------------------------------------------------------------------------
// Site folder
// ---------------------------------------------------------------------------

/**
 * Checks every .html/.htm page in a site folder (same skips as the publisher:
 * dotfiles, `exclude` patterns, symlinks). Pages over 5 MiB are listed as not checked.
 */
export async function checkSiteAccessibility(
  folderAbs,
  { exclude = [], viewportWidth = A11Y_VIEWPORT_WIDTH, maxPageBytes = A11Y_MAX_PAGE_BYTES } = {},
) {
  const root = resolve(folderAbs);
  const isExcluded = compileExcludeMatcher(exclude);
  const pages = [];
  async function walk(rel, depth) {
    if (depth > MAX_WALK_DEPTH) return;
    let entries;
    try {
      entries = await readdir(rel ? join(root, rel) : root, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (e.name.startsWith(".")) continue;
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) continue;
      if (isExcluded(childRel, e.name, e.isDirectory())) continue;
      if (e.isDirectory()) await walk(childRel, depth + 1);
      else if (e.isFile() && /\.html?$/i.test(e.name)) pages.push(childRel);
    }
  }
  await walk("", 0);

  const cssCache = new Map();
  const loadCss = async (sitePath) => {
    if (cssCache.has(sitePath)) return cssCache.get(sitePath);
    let text = null;
    const abs = resolve(root, "." + sitePath);
    if (abs === root || abs.startsWith(root + sep)) {
      try {
        const st = await lstat(abs);
        if (st.isFile() && st.size <= maxPageBytes) text = await readFile(abs, "utf-8");
      } catch {
        text = null;
      }
    }
    cssCache.set(sitePath, text);
    return text;
  };

  const files = [];
  let errors = 0;
  let warnings = 0;
  let notCheckedTotal = 0;
  for (const rel of pages) {
    const abs = join(root, rel);
    const sitePath = "/" + rel;
    const st = await lstat(abs);
    if (st.size > maxPageBytes) {
      files.push({ path: sitePath, abs, skipped: `over ${maxPageBytes} bytes, not checked`, findings: [], notChecked: { total: 0, reasons: {} }, notes: [] });
      continue;
    }
    const html = await readFile(abs, "utf-8");
    const res = await checkHtmlAccessibility(html, { pagePath: sitePath, loadCss, viewportWidth });
    for (const f of res.findings) {
      if (f.severity === "error") errors += 1;
      else if (f.severity === "warning") warnings += 1;
    }
    notCheckedTotal += res.notChecked.total;
    files.push({ path: sitePath, abs, ...res });
  }
  return {
    ok: errors === 0,
    root,
    exclude,
    errors,
    warnings,
    pages: pages.length,
    pagesWithFindings: files.filter((f) => f.findings.length > 0).length,
    notCheckedTotal,
    viewportWidth,
    files,
  };
}

/** Formats a site result as log lines, grouped per file, with `path:line`. */
export function formatA11yReport(result, { displayBase = null, indent = "  " } = {}) {
  const lines = [];
  const disp = (f) => {
    if (displayBase && f.abs) {
      const r = relative(displayBase, f.abs);
      if (r && !r.startsWith("..")) return r;
    }
    return f.path.replace(/^\//, "");
  };
  lines.push(`${indent}Accessibility: checking ${result.pages} page(s) (contrast in light and dark, headings, names, lang/title/zoom)`);
  for (const f of result.files) {
    const reasons = Object.entries(f.notChecked?.reasons || {});
    if (f.findings.length === 0 && reasons.length === 0 && !f.skipped && !(f.notes || []).length) continue;
    const name = disp(f);
    lines.push(`${indent}  ${name}`);
    if (f.skipped) lines.push(`${indent}    ${name}: ${f.skipped}`);
    for (const x of f.findings) {
      lines.push(`${indent}    ${name}:${x.line}  ${x.severity === "error" ? "error  " : "warning"}  ${x.message}`);
      if (x.hint) lines.push(`${indent}      ${x.hint}`);
    }
    for (const note of f.notes || []) lines.push(`${indent}    ${name}: note: ${note}`);
    if (reasons.length) {
      const total = reasons.reduce((s, [, n]) => s + n, 0);
      lines.push(`${indent}    ${name}: not checked: contrast of ${total} text item(s) (${reasons.map(([r, n]) => `${n} ${r}`).join(", ")})`);
    }
  }
  const nc = result.notCheckedTotal > 0 ? `; contrast not checked for ${result.notCheckedTotal} text item(s)` : "";
  lines.push(
    `${indent}Accessibility: ${result.errors} error(s), ${result.warnings} warning(s) in ${result.pagesWithFindings} of ${result.pages} page(s)${nc}. ` +
      `Automated subset only (no keyboard or screen reader test); width queries read at ${result.viewportWidth}px.`,
  );
  return lines;
}

// ---------------------------------------------------------------------------
// Interactive alt fixes (only when the caller passes `ask` + `confirm`, i.e. a TTY run
// without --yes; never in --dry-run, --json or non-interactive runs)
// ---------------------------------------------------------------------------

function escapeAttrValue(v) {
  return String(v).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/** Returns the tag with ` alt="..."` inserted before its closing `>` or `/>`. */
export function insertAltIntoTag(tagText, alt) {
  const m = /\s*\/?>$/.exec(tagText);
  const at = m ? m.index : tagText.length;
  return `${tagText.slice(0, at)} alt="${escapeAttrValue(alt)}"${tagText.slice(at)}`;
}

/**
 * For each <img> with no alt, shows the file and src, asks for alt text, shows a one-line
 * diff and writes the file only after `confirm` returns true. Re-checks changed pages and
 * updates `result` in place. Returns {edited, files}.
 */
export async function offerAltFixes(result, { ask, confirm, log = console.log, displayBase = null, viewportWidth } = {}) {
  if (typeof ask !== "function" || typeof confirm !== "function") return { edited: 0, files: [] };
  const changedFiles = [];
  let edited = 0;
  for (const f of result.files) {
    const missing = f.findings.filter((x) => x.code === "a11y-img-alt" && x.detail && Number.isInteger(x.detail.start));
    if (missing.length === 0) continue;
    const name = displayBase ? relative(displayBase, f.abs) : f.path.replace(/^\//, "");
    const raw = await readFile(f.abs);
    const original = raw.toString("utf-8");
    if (!Buffer.from(original, "utf-8").equals(raw)) {
      log(`  ${name}: not valid UTF-8, so lns publish will not edit it; add the missing alt text by hand.`);
      continue;
    }
    const edits = [];
    for (const x of missing) {
      const tagText = original.slice(x.detail.start, x.detail.tagEnd);
      if (!/^<img\b/i.test(tagText)) continue;
      log(`  ${name}:${x.line}  <img src="${x.detail.src || ""}"> has no alt.`);
      log(`    ${ALT_GUIDANCE}`);
      const typed = collapseWs(await ask(`    Alt text for this image (Enter to skip, "-" for decoration): `));
      if (!typed) continue;
      const alt = typed === "-" ? "" : typed;
      const newTag = insertAltIntoTag(tagText, alt);
      log(`    - ${tagText}`);
      log(`    + ${newTag}`);
      if (await confirm(`    Write this change to ${name}? [y/N] `)) {
        edits.push({ start: x.detail.start, end: x.detail.tagEnd, from: tagText, to: newTag });
      } else {
        log("    Skipped; the file was not changed.");
      }
    }
    if (edits.length === 0) continue;
    const current = await readFile(f.abs, "utf-8");
    if (current !== original) {
      log(`    ${name} changed while asking; nothing written.`);
      continue;
    }
    let out = current;
    for (const e of edits.sort((a, b) => b.start - a.start)) {
      out = out.slice(0, e.start) + e.to + out.slice(e.end);
    }
    await writeFile(f.abs, out);
    edited += edits.length;
    changedFiles.push(f.path);
    log(`    Wrote ${edits.length} alt change(s) to ${name}.`);
  }
  if (changedFiles.length > 0) {
    // Re-check the edited pages so the totals (and --strict) reflect the new files.
    const fresh = await checkSiteAccessibility(result.root, { exclude: result.exclude || [], viewportWidth: viewportWidth || result.viewportWidth });
    Object.assign(result, fresh);
  }
  return { edited, files: changedFiles };
}
