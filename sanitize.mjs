// HTML, CSS, and SVG sanitizer + link rewriter for static LNS gateway snapshots.
// Enforces zero external subresources, script-src 'none' (shared origin safety),
// lns:// -> /lns/<name>/ link rewriting, strict CSP meta tag, and verification header bar.

import { canonicalizePathString, nameToGatewaySubdomain, normalizeSitePath, parseLnsUrl } from "./derive.mjs";

export const GATEWAY_CSP = [
  "default-src 'none'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "media-src 'self'",
  "script-src 'none'",
  "connect-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
].join("; ");

export const GATEWAY_PDF_HOST_CSP = [
  "default-src 'none'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "media-src 'self'",
  "script-src 'none'",
  "connect-src 'none'",
  "object-src 'none'",
  "frame-src 'self'",
  "form-action 'none'",
  "base-uri 'none'",
].join("; ");

export const GATEWAY_HTTP_CSP = [
  "default-src 'none'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "media-src 'self'",
  "script-src 'none'",
  "connect-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "sandbox allow-downloads",
].join("; ");

export const GATEWAY_PDF_HOST_HTTP_CSP = [
  "default-src 'none'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "media-src 'self'",
  "script-src 'none'",
  "connect-src 'none'",
  "object-src 'none'",
  "frame-src 'self'",
  "frame-ancestors 'none'",
  "form-action 'none'",
  "base-uri 'none'",
].join("; ");

export const REFUSED_ACTIVE_EXTENSIONS = new Set([
  ".xhtml",
  ".xht",
  ".xml",
  ".xsl",
  ".xslt",
  ".shtml",
  ".svgz",
  ".mhtml",
  ".mht",
]);

export const REFUSED_ACTIVE_MIMES = new Set([
  "application/xhtml+xml",
  "application/xml",
  "text/xml",
  "application/xslt+xml",
  "text/xsl",
]);

const SAFE_DATA_IMAGE_RE = /^data:image\/(?:png|jpeg|jpg|gif|webp);base64,[a-z0-9+/=\s]+$/i;
const CID_URL_RE = /^cid:\/\/([A-Za-z0-9]{8,128})(?:\/[^?#]*)?$/i;
const DROP_WITH_BODY = new Set([
  "script",
  "iframe",
  "object",
  "applet",
  "textarea",
  "xmp",
  "noscript",
  "noembed",
  "noframes",
  "template",
  "math",
  "fencedframe",
]);
const DROP_VOID = new Set(["embed", "base", "frameset", "frame", "portal"]);
// Document skeleton tags: the page's own are never emitted (sanitizeHtml writes the skeleton).
const ROOT_TAGS = new Set(["html", "head", "body"]);
// <meta> is allowlisted: no http-equiv at all (refresh, CSP, cookies), no referrer / viewport overrides.
const ALLOWED_META_NAMES = new Set([
  "description",
  "author",
  "keywords",
  "theme-color",
  "color-scheme",
  "generator",
  "application-name",
  "robots",
]);
const ALLOWED_META_ATTRS = new Set(["charset", "name", "property", "itemprop", "content", "media", "lang"]);
// Attributes that put content in the top layer (above any z-index) or otherwise outrank the gateway banner.
const FORBIDDEN_ATTRS = new Set([
  "popover",
  "popovertarget",
  "popovertargetaction",
  "command",
  "commandfor",
  "interestfor",
]);

function isForbiddenAttr(name) {
  return name.startsWith("on") || FORBIDDEN_ATTRS.has(name);
}
const ALLOWED_LINK_REL_TOKENS = new Set(["stylesheet", "icon", "shortcut"]);
const ALLOWED_IFRAME_ATTRS = new Set(["src", "title", "class", "width", "height", "loading"]);
const IFRAME_CTRL_RE = /[\x00-\x1f\x7f-\x9f]/;
export const MAX_PDF_IFRAMES = 4;
const BENIGN_XML_DECL_RE =
  /^<\?xml\s+version=["']1\.[01]["'](?:\s+encoding=["'][A-Za-z0-9._-]+["'])?(?:\s+standalone=["'](?:yes|no)["'])?\s*\?>$/i;

export function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeAttr(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Escapes `<title>` RCDATA content safely: `<` and `>` are always escaped (blocking any tag or `</title>` breakout),
 * while valid HTML character references (`&middot;`, `&mdash;`, `&#183;`, `&#xB7;`, `&amp;`, etc.) are preserved
 * instead of being double-escaped into `&amp;middot;`. Bare `&` not starting an entity is escaped to `&amp;`.
 */
function escapeTitleText(text) {
  return String(text ?? "")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/&(?!(?:[a-zA-Z][a-zA-Z0-9]{1,31}|#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6});)/g, "&amp;");
}

function decodeBasicEntities(text) {
  return String(text ?? "")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&amp;/gi, "&");
}

function isSafeExternalHttps(raw) {
  const s = String(raw || "").trim();
  if (!/^https:\/\/[^\s/@]+\.[^\s/]+/i.test(s) || s.length > 2048) return false;
  try {
    const u = new URL(s);
    if (u.protocol !== "https:") return false;
    if (u.username || u.password) return false;
    return true;
  } catch {
    return false;
  }
}

function safeFragment(raw) {
  const idx = raw.indexOf("#");
  if (idx === -1) return "";
  const frag = raw.slice(idx);
  return /^#[^\s"'<>`]*$/.test(frag) ? frag : "";
}

function resolveSiteRelative(pathOnly, sitePath = "/") {
  if (pathOnly.startsWith("/")) {
    return normalizeSitePath(pathOnly);
  }
  const cleanSite = String(sitePath || "/").split(/[?#]/)[0] || "/";
  const lastSlash = cleanSite.lastIndexOf("/");
  const baseDir = lastSlash >= 0 ? cleanSite.slice(0, lastSlash + 1) : "/";
  return normalizeSitePath(baseDir + pathOnly);
}

/**
 * Rewrites an <a href> target:
 * - In `"path"` mode (default):
 *   - `lns://other[/path][#frag]` -> `/lns/other/[path][#frag]`
 *   - `/path` and relative paths are clamped to `/lns/<currentName>/...`
 * - In `"subdomain"` mode:
 *   - `lns://other[/path][#frag]` -> `https://other.<gatewayDomain>[/path][#frag]` (or `[path][#frag]` if same site)
 *   - `/path` and relative paths stay rooted at `/`
 * - `cid://<cid>` -> resolved local site path when `resolveCidUrl` is provided, else null
 * - safe `https://` links stay external
 * - all unsafe schemes (`http:`, `javascript:`, `data:`, `//`, etc.) return null
 */
export function rewriteHref(
  rawHref,
  currentName,
  { resolveCidUrl = null, sitePath = "/", urlMode = "path", gatewayDomain = "" } = {},
) {
  const trimmed = decodeBasicEntities(String(rawHref ?? "")).trim();
  if (!trimmed || trimmed.includes("\0")) return null;

  if (trimmed.startsWith("#")) {
    return safeFragment(trimmed) || null;
  }

  if (/^lns:/i.test(trimmed)) {
    try {
      const frag = safeFragment(trimmed);
      const parsed = parseLnsUrl(trimmed);
      if (parsed.kind !== "lns") return null;
      if (urlMode === "subdomain") {
        if (currentName && parsed.name === currentName) {
          return `${parsed.path}${frag}`;
        }
        const dom = String(gatewayDomain || "").trim().toLowerCase();
        if (!dom) return null;
        return `https://${nameToGatewaySubdomain(parsed.name)}.${dom}${parsed.path}${frag}`;
      }
      return `/lns/${parsed.name}${parsed.path}${frag}`;
    } catch {
      return null;
    }
  }

  if (/^cid:/i.test(trimmed)) {
    if (typeof resolveCidUrl !== "function") return null;
    const frag = safeFragment(trimmed);
    const withoutFrag = trimmed.split(/[?#]/)[0];
    const m = CID_URL_RE.exec(withoutFrag);
    if (!m) return null;
    const mapped = resolveCidUrl(m[1]);
    return mapped ? `${mapped}${frag}` : null;
  }

  if (/^https:\/\//i.test(trimmed)) {
    return isSafeExternalHttps(trimmed) ? trimmed : null;
  }

  if (trimmed.startsWith("//") || /^[a-z][a-z0-9+.-]*:/i.test(trimmed)) {
    return null;
  }

  const frag = safeFragment(trimmed);
  const hashIdx = trimmed.indexOf("#");
  const withoutFrag = hashIdx !== -1 ? trimmed.slice(0, hashIdx) : trimmed;
  const pathOnly = withoutFrag.split("?")[0];
  if (!pathOnly) return frag || null;

  try {
    // Canonical percent-encoding so the browser requests the one URL the gateway accepts for this file.
    const clean = canonicalizePathString(resolveSiteRelative(pathOnly, sitePath));
    if (urlMode === "subdomain") {
      return `${clean}${frag}`;
    }
    return currentName ? `/lns/${currentName}${clean}${frag}` : `${clean}${frag}`;
  } catch {
    return null;
  }
}

/**
 * Validates and scopes a subresource URL (stylesheet, image, font, media, CSS url).
 * Resolves `cid://<cid>` when `resolveCidUrl` is provided, resolves relative paths against `sitePath`,
 * and scopes local paths under `/lns/<currentName>/` (in `"path"` mode) or `/` / `resolveAssetUrl` (in `"subdomain"` mode).
 * Blocks all external origins and unsafe schemes.
 */
export function rewriteLocalAssetUrl(
  rawUrl,
  currentName,
  { allowDataImage = false, resolveCidUrl = null, sitePath = "/", urlMode = "path", resolveAssetUrl = null } = {},
) {
  const trimmed = decodeBasicEntities(String(rawUrl ?? "")).trim();
  if (!trimmed || trimmed.includes("\0")) return null;

  if (allowDataImage && SAFE_DATA_IMAGE_RE.test(trimmed)) {
    return trimmed.replace(/\s+/g, "");
  }

  if (/^cid:/i.test(trimmed)) {
    if (typeof resolveCidUrl !== "function") return null;
    const withoutFrag = trimmed.split(/[?#]/)[0];
    const m = CID_URL_RE.exec(withoutFrag);
    if (!m) return null;
    return resolveCidUrl(m[1]) || null;
  }

  if (trimmed.startsWith("//") || /^[a-z][a-z0-9+.-]*:/i.test(trimmed)) {
    return null;
  }

  if (trimmed.startsWith("#")) {
    return safeFragment(trimmed) || null;
  }

  const pathOnly = trimmed.split(/[?#]/)[0];
  if (!pathOnly) return null;

  try {
    const clean = resolveSiteRelative(pathOnly, sitePath);
    if (urlMode === "subdomain") {
      if (typeof resolveAssetUrl === "function") {
        const mapped = resolveAssetUrl(clean);
        if (mapped) return mapped;
      }
      return canonicalizePathString(clean);
    }
    return currentName ? `/lns/${currentName}${canonicalizePathString(clean)}` : canonicalizePathString(clean);
  } catch {
    return null;
  }
}

function decodeCssEscapes(css) {
  return String(css ?? "")
    .replace(/\\(?:\r\n|[\n\r\f])/g, "")
    .replace(/\\([0-9a-fA-F]{1,6})(?:\r\n|[ \t\r\n\f])?|\\([^\r\n\f])/g, (_full, hex, ch) => {
      if (hex) {
        const cp = Number.parseInt(hex, 16);
        if (!Number.isFinite(cp) || cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          return "\ufffd";
        }
        return String.fromCodePoint(cp);
      }
      return ch;
    });
}

/**
 * Bumped whenever sanitizer output changes for the same input; part of the ETag of every sanitized response, so a
 * revalidating CDN or browser picks up the new output instead of a 304 for the old one.
 */
export const SANITIZER_REVISION = "s5"; // s5 (2026-12-07): allow verified same-site PDF iframes (pdf host pages)

/** Name of the cascade layer the gateway declares first; user CSS can never use or join it. */
export const PROTECT_LAYER = "lns-gateway-protect";
/** User CSS `z-index` values are clamped below this so nothing can tie or beat the banner (2147483647). */
export const USER_Z_INDEX_MAX = 2147483000;
const BANNER_Z_INDEX = 2147483647;

const CSS_URLISH_FUNCTIONS = new Set(["image-set", "-webkit-image-set", "src", "image", "cross-fade", "-webkit-cross-fade"]);
const CSS_WIDE_KEYWORDS = new Set(["auto", "inherit", "initial", "unset", "revert", "revert-layer"]);
const CSS_DROPPED_PROPERTIES = new Set(["behavior", "-moz-binding"]);

function isCssIdentChar(ch) {
  return (
    (ch >= "a" && ch <= "z") ||
    (ch >= "A" && ch <= "Z") ||
    (ch >= "0" && ch <= "9") ||
    ch === "-" ||
    ch === "_" ||
    ch > "\x7f"
  );
}

/** Percent-encodes characters that could end or break out of a CSS `url("...")` / string token. */
function encodeCssUrl(url) {
  return String(url).replace(/["'()\s\\<>]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`);
}

/** Clamps / normalizes one `z-index: <value>` declaration so user content can never reach the banner's z-index. */
function sanitizeZIndexDeclaration(segment) {
  const m = /^(\s*z-index\s*:)([\s\S]*)$/i.exec(segment);
  if (!m) return segment;
  let value = m[2];
  let important = "";
  const imp = /!\s*important\s*$/i.exec(value);
  if (imp) {
    important = " !important";
    value = value.slice(0, imp.index);
  }
  const v = value.trim();
  let safe;
  if (/^[+-]?\d{1,30}$/.test(v)) {
    const n = Number(v);
    safe = String(Math.max(-USER_Z_INDEX_MAX, Math.min(USER_Z_INDEX_MAX, Number.isFinite(n) ? n : 0)));
  } else if (CSS_WIDE_KEYWORDS.has(v.toLowerCase())) {
    safe = v.toLowerCase();
  } else {
    // calc(), var(), env(), attr(), huge numbers, etc. could all reach 2147483647.
    safe = "auto";
  }
  return `${m[1]}${safe}${important}`;
}

/** Linear neutralization of selectors that target the gateway banner (`[...lns-gateway-bar...]`, `[data-lns-*]`). */
function neutralizeBannerAttrSelectors(prelude) {
  let out = "";
  let k = 0;
  while (k < prelude.length) {
    const open = prelude.indexOf("[", k);
    if (open === -1) {
      out += prelude.slice(k);
      break;
    }
    out += prelude.slice(k, open);
    const close = prelude.indexOf("]", open + 1);
    const inner = close === -1 ? prelude.slice(open) : prelude.slice(open, close + 1);
    out += /lns-gateway-bar|data-lns-/i.test(inner) ? "[data-lns-blocked]" : inner;
    if (close === -1) break;
    k = close + 1;
  }
  return out;
}

/**
 * Sanitizes CSS text in a single linear pass (no backtracking regexes on attacker input):
 * - decodes CSS escapes once and then removes every remaining backslash, so the browser parses exactly
 *   the text that was checked (no `\\6c`-style double-escape tricks);
 * - strips comments (string-aware);
 * - rewrites `url(...)` and URL strings in `image-set()` / `src()` / `@import` to local paths (else `none` / dropped);
 * - clamps every `z-index` below the gateway banner, drops `behavior` / `-moz-binding` / `expression()`;
 * - neutralizes selectors aimed at `#lns-gateway-bar`, the gateway's protection layer name, `@view-transition`
 *   and `::-webkit-scrollbar` (which can paint over the page outside the stacking order).
 */
export function sanitizeCss(
  cssText,
  currentName,
  { resolveCidUrl = null, sitePath = "/", urlMode = "path", resolveAssetUrl = null } = {},
) {
  const rewriteOpts = { resolveCidUrl, sitePath, urlMode, resolveAssetUrl };
  const rewriteUrl = (raw, allowDataImage) =>
    rewriteLocalAssetUrl(String(raw ?? "").trim(), currentName, { ...rewriteOpts, allowDataImage });

  const t = applyCssDenylist(decodeCssEscapes(String(cssText ?? "")).replace(/\\/g, ""));

  const n = t.length;
  const parts = [];
  let segStart = 0; // index into `parts` where the current segment (declaration / prelude / statement) starts
  let depth = 0; // ( and [ nesting: { } ; inside them are not structural (CSS "simple block" rules)
  const funcStack = [];
  let ident = "";
  let i = 0;

  const flushIdent = () => {
    if (ident) {
      parts.push(ident);
      ident = "";
    }
  };

  const finishSegment = (terminator) => {
    flushIdent();
    const seg = parts.splice(segStart).join("");
    let outSeg = seg;
    if (terminator === "{") {
      outSeg = neutralizeBannerAttrSelectors(seg);
    } else {
      const trimmed = seg.trimStart();
      if (/^@import(?![A-Za-z0-9_-])/i.test(trimmed)) {
        outSeg = sanitizeImportStatement(trimmed, rewriteUrl);
      } else {
        const prop = /^\s*([A-Za-z0-9_-]+)\s*:/.exec(seg);
        const name = prop ? prop[1].toLowerCase() : "";
        if (CSS_DROPPED_PROPERTIES.has(name)) outSeg = "";
        else if (name === "z-index") outSeg = sanitizeZIndexDeclaration(seg);
      }
    }
    parts.push(outSeg);
    if (terminator) parts.push(terminator);
    segStart = parts.length;
  };

  while (i < n) {
    const ch = t[i];

    if (isCssIdentChar(ch)) {
      ident += ch;
      i += 1;
      continue;
    }

    // Comments (outside strings) become one space, as the CSS tokenizer treats them: removing them outright would
    // glue `u/**/rl(` into `url(` or `lns-gateway-/**/protect` into the gateway's layer name.
    if (ch === "/" && t[i + 1] === "*") {
      flushIdent();
      const endC = t.indexOf("*/", i + 2);
      i = endC === -1 ? n : endC + 2;
      parts.push(" ");
      continue;
    }

    if (ch === '"' || ch === "'") {
      flushIdent();
      // CSS strings end at the matching quote or (unterminated) at a newline.
      let j = i + 1;
      while (j < n && t[j] !== ch && t[j] !== "\n" && t[j] !== "\r" && t[j] !== "\f") j += 1;
      const body = t.slice(i + 1, j);
      const closed = j < n && t[j] === ch;
      const top = funcStack.length ? funcStack[funcStack.length - 1] : null;
      if (top && top.urlish) {
        const safe = rewriteUrl(body, true);
        if (safe) parts.push(`"${encodeCssUrl(safe)}"`);
        else top.itemBad = true;
      } else {
        parts.push(ch + body + (closed ? ch : ""));
      }
      i = closed ? j + 1 : j;
      continue;
    }

    if (ch === "(") {
      const fname = ident.toLowerCase();
      if (fname === "url") {
        ident = "";
        // url( [ws] ( "string" | 'string' | unquoted ) ... ) — consume to the closing ")" (or end of input).
        let j = i + 1;
        while (j < n && /\s/.test(t[j])) j += 1;
        let raw;
        if (j < n && (t[j] === '"' || t[j] === "'")) {
          const q = t[j];
          let k = j + 1;
          while (k < n && t[k] !== q && t[k] !== "\n" && t[k] !== "\r" && t[k] !== "\f") k += 1;
          raw = t.slice(j + 1, k);
          j = k;
        } else {
          const close = t.indexOf(")", j);
          raw = t.slice(j, close === -1 ? n : close);
          j = close === -1 ? n : close;
        }
        const close = t.indexOf(")", j);
        i = close === -1 ? n : close + 1;
        const safe = rewriteUrl(raw, true);
        const top = funcStack.length ? funcStack[funcStack.length - 1] : null;
        if (safe) parts.push(`url("${encodeCssUrl(safe)}")`);
        else if (top && top.urlish) top.itemBad = true;
        else parts.push("none");
        continue;
      }
      if (fname === "expression" || fname.endsWith("-expression")) {
        ident = "blocked";
      }
      const partStart = parts.length;
      flushIdent();
      depth += 1;
      parts.push("(");
      funcStack.push({ urlish: CSS_URLISH_FUNCTIONS.has(fname), partStart, itemStart: parts.length, itemBad: false, kept: 0 });
      i += 1;
      continue;
    }

    flushIdent();

    if (ch === ")") {
      if (depth > 0) {
        depth -= 1;
        const fn = funcStack.pop();
        if (fn && fn.urlish) {
          // Drop URL items that failed; if none survive, the whole image-set()/src() becomes `none`.
          if (fn.itemBad) parts.splice(fn.itemStart);
          else if (parts.length > fn.itemStart) fn.kept += 1;
          if (fn.kept === 0) {
            parts.splice(fn.partStart);
            parts.push("none");
            i += 1;
            continue;
          }
          if (parts[parts.length - 1] === ",") parts.pop();
        }
      }
      parts.push(ch);
      i += 1;
      continue;
    }
    if (ch === ",") {
      const top = funcStack.length ? funcStack[funcStack.length - 1] : null;
      if (top && top.urlish) {
        if (top.itemBad) {
          parts.splice(top.itemStart);
        } else {
          top.kept += 1;
          parts.push(",");
        }
        top.itemBad = false;
        top.itemStart = parts.length;
      } else {
        parts.push(",");
      }
      i += 1;
      continue;
    }
    if (ch === "[") {
      depth += 1;
      funcStack.push({ urlish: false });
      parts.push(ch);
      i += 1;
      continue;
    }
    if (ch === "]") {
      if (depth > 0) {
        depth -= 1;
        funcStack.pop();
      }
      parts.push(ch);
      i += 1;
      continue;
    }
    if (depth === 0 && (ch === "{" || ch === "}" || ch === ";")) {
      finishSegment(ch);
      i += 1;
      continue;
    }

    parts.push(ch);
    i += 1;
  }
  finishSegment("");
  // Run the denylist again on exactly the text the browser will parse, whatever produced it.
  return applyCssDenylist(parts.join(""));
}

/** Neutralizes names that target the gateway banner, its protection layer, or paint outside the stacking order. */
function applyCssDenylist(text) {
  return text
    .replace(/#lns-gateway-bar(?![A-Za-z0-9_-])/gi, "#lns-blocked-selector")
    .replace(/lns-gateway-protect/gi, "lns-blocked-layer")
    .replace(/@view-transition(?![A-Za-z0-9_-])/gi, "@lns-blocked-view-transition")
    .replace(/::?-webkit-scrollbar/gi, "::-lns-blocked-scrollbar");
}

/** True for a URL the url() pass produced for a local file: a site path, never a scheme, `//host` or `data:`. */
function isLocalImportPath(url) {
  return /^\/(?!\/)/.test(url) && !url.includes("\\") && !/^[a-z][a-z0-9+.-]*:/i.test(url);
}

/** Rewrites one `@import <url-or-string> [layer/supports/media];` statement, or drops it. */
function sanitizeImportStatement(stmt, rewriteUrl) {
  const rest = stmt.replace(/^@import/i, "");
  const lead = rest.length - rest.trimStart().length;
  const body = rest.slice(lead);
  let m;
  if ((m = /^url\("([^"]*)"\)/.exec(body))) {
    // Should already be rewritten (and percent-encoded) to a local path by the url() pass; check it again rather
    // than trust that, and never import a data: URI or anything that is not a site path.
    return isLocalImportPath(m[1]) ? `@import ${body}` : "";
  }
  if ((m = /^"([^"\n]*)"|^'([^'\n]*)'/.exec(body))) {
    const safe = rewriteUrl(m[1] ?? m[2], false);
    return safe ? `@import url("${encodeCssUrl(safe)}")${body.slice(m[0].length)}` : "";
  }
  return "";
}

function parseAttrs(attrText) {
  const attrs = [];
  const s = String(attrText ?? "");
  let i = 0;
  const n = s.length;

  while (i < n) {
    while (i < n && /[\s/]/.test(s[i])) i += 1;
    if (i >= n) break;

    const nameStart = i;
    while (i < n && !/[\s=/>"']/.test(s[i])) i += 1;
    const rawName = s.slice(nameStart, i);
    if (!rawName) {
      i += 1;
      continue;
    }
    const name = rawName.toLowerCase();

    while (i < n && /\s/.test(s[i])) i += 1;
    if (i < n && s[i] === "=") {
      i += 1;
      while (i < n && /\s/.test(s[i])) i += 1;
      let val = "";
      if (i < n && (s[i] === '"' || s[i] === "'")) {
        const quote = s[i];
        i += 1;
        const valStart = i;
        while (i < n && s[i] !== quote) i += 1;
        val = s.slice(valStart, i);
        if (i < n && s[i] === quote) i += 1;
      } else {
        const valStart = i;
        while (i < n && !/[\s>]/.test(s[i])) i += 1;
        val = s.slice(valStart, i);
      }
      attrs.push({ name, rawName, value: decodeBasicEntities(val), hasValue: true });
    } else {
      attrs.push({ name, rawName, value: "", hasValue: false });
    }
  }

  return attrs;
}

function serializeAttrs(attrs) {
  let out = "";
  for (const attr of attrs) {
    if (attr.hasValue) {
      out += ` ${attr.name}="${escapeAttr(attr.value)}"`;
    } else {
      out += ` ${attr.name}`;
    }
  }
  return out;
}

function getAttrValue(attrs, name) {
  const found = attrs.find((a) => a.name === name);
  return found ? found.value : "";
}

function findTagEnd(html, start) {
  let quote = null;
  for (let i = start; i < html.length; i += 1) {
    const ch = html[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ">") {
      return i;
    }
  }
  return -1;
}

// Linear (no `[^>]*` backtracking): find `</tag` then the next `>`; an unterminated end tag means "runs to EOF".
function findClosingTag(html, fromIndex, tagName) {
  const re = new RegExp(`<\\/${tagName}(?=[\\s/>])`, "gi");
  re.lastIndex = fromIndex;
  const m = re.exec(html);
  if (!m) return null;
  const gt = html.indexOf(">", m.index + m[0].length);
  if (gt === -1) return null;
  return { start: m.index, end: gt + 1 };
}

function findMatchingSvgEnd(html, fromIndex) {
  const re = /<(\/?)svg(?=[\s/>])/gi;
  re.lastIndex = fromIndex;
  let depth = 1;
  let lastGt = -1;
  let m;
  while ((m = re.exec(html)) !== null) {
    // Reuse the previous `>` position when it is still ahead, so a run of `<svg <svg <svg ...` stays linear.
    const gt = lastGt > m.index ? lastGt : html.indexOf(">", m.index);
    if (gt === -1) return null;
    lastGt = gt;
    if (m[1] === "/") {
      depth -= 1;
      if (depth === 0) return { start: m.index, end: gt + 1 };
    } else if (html[gt - 1] !== "/") {
      depth += 1;
    }
  }
  return null;
}

function skipBangDeclaration(src, lt) {
  let depth = 0;
  let quote = null;
  for (let j = lt + 2; j < src.length; j += 1) {
    const ch = src[j];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "[") {
      depth += 1;
    } else if (ch === "]" && depth > 0) {
      depth -= 1;
    } else if (ch === ">" && depth === 0) {
      return j + 1;
    }
  }
  return src.length;
}

function rewriteSrcset(
  rawSrcset,
  currentName,
  allowDataImage,
  resolveCidUrl = null,
  sitePath = "/",
  { urlMode = "path", resolveAssetUrl = null } = {},
) {
  const candidates = String(rawSrcset ?? "").split(",");
  const kept = [];
  for (const part of candidates) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const pieces = trimmed.split(/\s+/);
    const safe = rewriteLocalAssetUrl(pieces[0], currentName, {
      allowDataImage,
      resolveCidUrl,
      sitePath,
      urlMode,
      resolveAssetUrl,
    });
    if (!safe) continue;
    kept.push(pieces.length > 1 ? `${safe} ${pieces.slice(1).join(" ")}` : safe);
  }
  return kept.join(", ");
}

/**
 * Extracts `cid://<cid>` asset references from HTML, CSS, or SVG so the snapshot builder
 * can materialize unlisted frozen CIDs into `/_cid/<cid><ext>` before rewriting.
 */
export function extractCidReferences(text, kind = "html") {
  const src = String(text ?? "");
  const refs = new Map();
  const record = (cid, hintFilename = "") => {
    const existing = refs.get(cid);
    if (!existing || (!existing.hintFilename && hintFilename)) {
      refs.set(cid, { cid, hintFilename });
    }
  };

  if (kind === "css") {
    const re = /cid:\/\/([A-Za-z0-9]{8,128})/gi;
    let m;
    while ((m = re.exec(src)) !== null) {
      record(m[1], "");
    }
    return Array.from(refs.values());
  }

  // HTML/SVG: one linear pass over tags (no lazy `[\s\S]*?` / `[^>]*>` regexes on attacker input), skipping
  // script/iframe/object/applet/textarea/xmp/noscript/template blocks and reading `<style>` bodies as CSS.
  const SKIP_BODY = new Set(["script", "iframe", "object", "applet", "textarea", "xmp", "noscript", "noembed", "noframes", "template"]);
  const cssCidRe = /cid:\/\/([A-Za-z0-9]{8,128})/gi;
  let i = 0;
  while (i < src.length) {
    const lt = src.indexOf("<", i);
    if (lt === -1) break;
    if (src.startsWith("<!--", lt)) {
      const endC = src.indexOf("-->", lt + 4);
      i = endC === -1 ? src.length : endC + 3;
      continue;
    }
    if (!/[a-zA-Z]/.test(src[lt + 1] || "")) {
      i = lt + 1;
      continue;
    }
    const end = findTagEnd(src, lt + 1);
    if (end === -1) break;
    const rawInside = src.slice(lt + 1, end);
    const nameMatch = rawInside.match(/^([a-zA-Z][a-zA-Z0-9:-]*)/);
    const tagName = nameMatch[1].toLowerCase();
    if (SKIP_BODY.has(tagName)) {
      const closing = findClosingTag(src, end + 1, tagName);
      i = closing ? closing.end : src.length;
      continue;
    }
    const attrs = parseAttrs(rawInside.slice(nameMatch[0].length));
    const downloadHint = tagName === "a" ? getAttrValue(attrs, "download").trim() : "";
    for (const attr of attrs) {
      if (
        attr.name === "src" ||
        attr.name === "href" ||
        attr.name === "srcset" ||
        attr.name === "poster" ||
        attr.name === "data" ||
        attr.name === "background" ||
        attr.name === "style"
      ) {
        const cidRe = /cid:\/\/([A-Za-z0-9]{8,128})/gi;
        let cm;
        while ((cm = cidRe.exec(attr.value)) !== null) {
          record(cm[1], attr.name === "href" ? downloadHint : "");
        }
      }
    }
    if (tagName === "style") {
      const closing = findClosingTag(src, end + 1, "style");
      const body = closing ? src.slice(end + 1, closing.start) : src.slice(end + 1);
      cssCidRe.lastIndex = 0;
      let cm;
      while ((cm = cssCidRe.exec(body)) !== null) {
        record(cm[1], "");
      }
      i = closing ? closing.end : src.length;
      continue;
    }
    i = end + 1;
  }

  return Array.from(refs.values());
}

const SVG_ALLOWED_TAGS = new Set([
  "svg", "g", "defs", "symbol", "use", "title", "desc", "switch", "view", "style",
  "path", "rect", "circle", "ellipse", "line", "polyline", "polygon",
  "text", "tspan", "textpath", "a", "image",
  "lineargradient", "radialgradient", "stop", "pattern", "clippath", "mask", "marker",
  "filter", "feblend", "fecolormatrix", "fecomponenttransfer", "fecomposite", "feconvolvematrix",
  "fediffuselighting", "fedisplacementmap", "fedistantlight", "fedropshadow", "feflood",
  "fefunca", "fefuncb", "fefuncg", "fefuncr", "fegaussianblur", "femerge", "femergenode",
  "femorphology", "feoffset", "fepointlight", "fespecularlighting", "fespotlight", "fetile", "feturbulence",
]);
const SVG_ALLOWED_ATTRS = new Set([
  "id", "class", "style", "lang", "xml:lang", "xml:space", "role", "tabindex", "focusable",
  "version", "baseprofile", "viewbox", "preserveaspectratio", "transform", "width", "height",
  "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "fx", "fy", "fr", "d", "points", "pathlength",
  "dx", "dy", "rotate", "textlength", "lengthadjust", "startoffset", "method", "spacing", "side",
  "text-anchor", "dominant-baseline", "alignment-baseline", "baseline-shift",
  "font-family", "font-size", "font-size-adjust", "font-weight", "font-style", "font-variant", "font-stretch",
  "letter-spacing", "word-spacing", "text-decoration", "writing-mode", "direction", "unicode-bidi",
  "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-opacity", "stroke-linecap",
  "stroke-linejoin", "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset",
  "opacity", "color", "display", "visibility", "overflow", "clip", "clip-path", "clip-rule", "clippathunits",
  "mask", "maskunits", "maskcontentunits", "marker-start", "marker-mid", "marker-end", "markerwidth",
  "markerheight", "markerunits", "refx", "refy", "orient", "gradientunits", "gradienttransform",
  "spreadmethod", "offset", "stop-color", "stop-opacity", "patternunits", "patterncontentunits",
  "patterntransform", "filter", "filterunits", "primitiveunits", "in", "in2", "result", "stddeviation",
  "mode", "type", "values", "operator", "k1", "k2", "k3", "k4", "scale", "xchannelselector",
  "ychannelselector", "basefrequency", "numoctaves", "seed", "stitchtiles", "flood-color", "flood-opacity",
  "lighting-color", "surfacescale", "diffuseconstant", "specularconstant", "specularexponent",
  "kernelmatrix", "kernelunitlength", "order", "divisor", "bias", "targetx", "targety", "edgemode",
  "preservealpha", "azimuth", "elevation", "pointsatx", "pointsaty", "pointsatz", "limitingconeangle", "z",
  "tablevalues", "slope", "intercept", "amplitude", "exponent", "radius",
  "color-interpolation", "color-interpolation-filters", "shape-rendering", "text-rendering",
  "image-rendering", "paint-order", "vector-effect", "pointer-events", "isolation", "mix-blend-mode",
  "xmlns", "xmlns:xlink", "href", "xlink:href", "target", "rel", "hreflang", "download",
]);
// Containers whose whole subtree is dropped (active content, HTML breakouts, animation, external loads).
const SVG_DROP_WITH_BODY = new Set([
  ...DROP_WITH_BODY,
  "foreignobject", "metadata", "plaintext", "noembed", "noframes",
  "animate", "animatemotion", "animatetransform", "animatecolor", "set", "handler", "listener",
  "feimage", "discard", "mpath", "audio", "video", "canvas",
]);
const SVG_NS = "http://www.w3.org/2000/svg";
/** Deepest element nesting kept in an SVG; deeper start tags are dropped (their children are still sanitized). */
export const MAX_SVG_DEPTH = 256;
const SVG_TEXT_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };

/**
 * Decodes SVG `<style>` text the way an XML / HTML foreign-content parser does, in one linear pass: numeric
 * character references and the common named ones are decoded, `<![CDATA[...]]>` sections are unwrapped verbatim.
 * Named references this does not know are left as is; the caller escapes every `&` in its output, so they reach
 * CSS as literal text either way.
 */
function decodeSvgStyleText(text) {
  const s = String(text ?? "");
  let out = "";
  let i = 0;
  let cdata = s.indexOf("<![CDATA[");
  while (i < s.length) {
    const amp = s.indexOf("&", i);
    if (cdata !== -1 && cdata < i) cdata = s.indexOf("<![CDATA[", i); // only re-scan once we are past it
    if (amp === -1 && cdata === -1) {
      out += s.slice(i);
      break;
    }
    if (cdata !== -1 && (amp === -1 || cdata < amp)) {
      out += s.slice(i, cdata);
      const end = s.indexOf("]]>", cdata + 9);
      out += s.slice(cdata + 9, end === -1 ? s.length : end);
      i = end === -1 ? s.length : end + 3;
      continue;
    }
    out += s.slice(i, amp);
    const m = /^&(?:#([0-9]{1,8})|#[xX]([0-9a-fA-F]{1,7})|([A-Za-z][A-Za-z0-9]{0,31}));?/.exec(s.slice(amp, amp + 42));
    let decoded = null;
    if (m) {
      if (m[1] !== undefined || m[2] !== undefined) {
        const cp = m[1] !== undefined ? Number.parseInt(m[1], 10) : Number.parseInt(m[2], 16);
        decoded = cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ? "\ufffd" : String.fromCodePoint(cp);
      } else if (m[0].endsWith(";") && Object.hasOwn(SVG_TEXT_ENTITIES, m[3])) {
        decoded = SVG_TEXT_ENTITIES[m[3]];
      }
    }
    if (decoded === null) {
      out += "&";
      i = amp + 1;
    } else {
      out += decoded;
      i = amp + m[0].length;
    }
  }
  return out;
}
const XLINK_NS = "http://www.w3.org/1999/xlink";

// CSS functions other than url() that load a URL (image-set(), src(), cross-fade(), ...), plus expression().
const SVG_ATTR_URLISH_RE = new RegExp(
  `(?:^|[^a-z0-9_-])(?:${[...CSS_URLISH_FUNCTIONS, "expression"].map((f) => f.replace(/-/g, "\\-")).join("|")})\\(`,
);

/**
 * True when an SVG attribute value (presentation attributes are parsed as CSS) can only reference same-document
 * `#fragment`s: CSS escapes are decoded first (`\75rl(` is `url(`), any leftover backslash is refused, every `url(`
 * must point at `#...`, and URL-loading functions such as `image-set(` / `src(` / `cross-fade(` are refused.
 */
function svgAttrUrlsAreFragments(value) {
  const raw = String(value);
  const decoded = raw.includes("\\") ? decodeCssEscapes(raw) : raw;
  if (decoded.includes("\\")) return false;
  const lower = decoded.toLowerCase();
  if (SVG_ATTR_URLISH_RE.test(lower)) return false;
  let k = 0;
  while (true) {
    const idx = lower.indexOf("url(", k);
    if (idx === -1) return true;
    let j = idx + 4;
    while (j < lower.length && (lower[j] === " " || lower[j] === "\t" || lower[j] === "\n" || lower[j] === '"' || lower[j] === "'")) j += 1;
    if (lower[j] !== "#") return false;
    k = idx + 4;
  }
}

/**
 * Sanitizes an inline or standalone SVG block with an explicit allowlist of SVG tags and attributes.
 * Everything else is dropped: scripts, `<style>` imports and external URLs (via sanitizeCss), `<meta>`/`<link>`/
 * `<form>`/`<iframe>`/`<object>`/`<embed>`/`<base>`/`<foreignObject>` and other HTML breakouts, SMIL animation,
 * `<?xml-stylesheet?>`, DOCTYPE/ENTITY, all `on*` handlers, and every href that is not a rewritten link (`<a>`),
 * a local or safe data:image (`<image>`), or a same-document `#fragment`.
 */
export function sanitizeSvg(
  svgText,
  currentName = "",
  { resolveCidUrl = null, sitePath = "/", urlMode = "path", gatewayDomain = "", resolveAssetUrl = null } = {},
) {
  const src = String(svgText ?? "");
  let out = "";
  let i = 0;
  const stack = []; // open allowed elements: { lower, raw }
  // How many of each element name are open, so an end tag whose name is not open costs O(1) instead of a stack scan.
  const openCounts = new Map();
  const popOne = () => {
    const top = stack.pop();
    const left = (openCounts.get(top.lower) || 1) - 1;
    if (left <= 0) openCounts.delete(top.lower);
    else openCounts.set(top.lower, left);
    out += `</${top.raw}>`;
  };

  while (i < src.length) {
    const lt = src.indexOf("<", i);
    if (lt === -1) {
      out += src.slice(i);
      break;
    }
    out += src.slice(i, lt);

    if (src.startsWith("<!--", lt)) {
      const end = src.indexOf("-->", lt + 4);
      i = end === -1 ? src.length : end + 3;
      continue;
    }

    if (src.startsWith("<?", lt)) {
      const end = src.indexOf("?>", lt + 2);
      if (end === -1) break;
      const decl = src.slice(lt, end + 2);
      if (lt === 0 && BENIGN_XML_DECL_RE.test(decl)) {
        out += decl;
      }
      i = end + 2;
      continue;
    }

    if (src.startsWith("<![CDATA[", lt)) {
      const end = src.indexOf("]]>", lt + 9);
      if (end === -1) break;
      out += escapeHtml(src.slice(lt + 9, end));
      i = end + 3;
      continue;
    }

    if (src.startsWith("<!", lt)) {
      i = skipBangDeclaration(src, lt);
      continue;
    }

    if (src[lt + 1] === "/") {
      const end = src.indexOf(">", lt + 2);
      if (end === -1) break;
      const closeMatch = src.slice(lt + 2, end).trim().match(/^([a-zA-Z][a-zA-Z0-9:_-]*)/);
      if (closeMatch) {
        const closeName = closeMatch[1].toLowerCase();
        if ((openCounts.get(closeName) || 0) > 0) {
          // The scan is bounded by MAX_SVG_DEPTH, and only runs when the name really is open.
          let idx = -1;
          for (let k = stack.length - 1; k >= 0; k -= 1) {
            if (stack[k].lower === closeName) {
              idx = k;
              break;
            }
          }
          if (idx !== -1) {
            while (stack.length > idx) popOne();
          }
        }
      }
      i = end + 1;
      continue;
    }

    // Only a letter can start a tag; checking first keeps `< < < ...` linear.
    if (!/[a-zA-Z]/.test(src[lt + 1] || "")) {
      out += "&lt;";
      i = lt + 1;
      continue;
    }
    const end = findTagEnd(src, lt + 1);
    if (end === -1) break;
    const rawInside = src.slice(lt + 1, end);
    const nameMatch = rawInside.match(/^([a-zA-Z][a-zA-Z0-9:_-]*)/);
    const rawTag = nameMatch[1];
    const tagName = rawTag.toLowerCase();
    const selfClose = rawInside.trimEnd().endsWith("/");
    const attrPart = rawInside.slice(nameMatch[0].length, selfClose ? rawInside.lastIndexOf("/") : undefined);

    if (SVG_DROP_WITH_BODY.has(tagName)) {
      if (!selfClose) {
        const closing = findClosingTag(src, end + 1, tagName.replace(/[^a-z0-9]/g, ""));
        i = closing ? closing.end : src.length;
      } else {
        i = end + 1;
      }
      continue;
    }

    if (tagName === "style") {
      // In SVG, <style/> is empty; otherwise sanitize the CSS body up to </style>.
      if (selfClose) {
        i = end + 1;
        continue;
      }
      const closing = findClosingTag(src, end + 1, "style");
      const cssBody = closing ? src.slice(end + 1, closing.start) : src.slice(end + 1);
      // SVG <style> text is XML / foreign-content text: the browser decodes character references (and unwraps
      // CDATA) before CSS sees it. Decode the same way first, so sanitizeCss checks what the browser will parse,
      // then emit no `&` and no `<` at all, so there is nothing left to decode (also right when the <style> sits
      // in an HTML integration point such as <desc>, where it is RAWTEXT).
      const safeCss = sanitizeCss(decodeSvgStyleText(cssBody), currentName, {
        resolveCidUrl,
        sitePath,
        urlMode,
        resolveAssetUrl,
      })
        .replace(/&/g, "\\26 ")
        .replace(/</g, "\\3c ");
      out += `<style>${safeCss}</style>`;
      i = closing ? closing.end : src.length;
      continue;
    }

    if (!SVG_ALLOWED_TAGS.has(tagName) || (!selfClose && stack.length >= MAX_SVG_DEPTH)) {
      // Unknown or HTML tag (meta, link, form, iframe, img, div, ...), or nesting deeper than MAX_SVG_DEPTH:
      // drop the tag, keep sanitizing its children.
      i = end + 1;
      continue;
    }

    const parsed = parseAttrs(attrPart);
    const cleaned = [];
    const seen = new Set();
    let isExternalLink = false;
    let relIdx = -1;
    for (const attr of parsed) {
      const an = attr.name;
      if (seen.has(an)) continue; // first attribute wins (HTML rule); duplicates are invalid XML anyway
      seen.add(an);
      if (!SVG_ALLOWED_ATTRS.has(an) && !an.startsWith("aria-") && !/^data-[a-z0-9_.-]+$/.test(an)) continue;
      const outName = attr.rawName || an;
      if (an === "xmlns") {
        if (attr.value.trim() === SVG_NS) cleaned.push({ name: outName, value: SVG_NS, hasValue: true });
        continue;
      }
      if (an === "xmlns:xlink") {
        if (attr.value.trim() === XLINK_NS) cleaned.push({ name: outName, value: XLINK_NS, hasValue: true });
        continue;
      }
      if (an === "style") {
        cleaned.push({
          name: "style",
          value: sanitizeCss(attr.value, currentName, { resolveCidUrl, sitePath, urlMode, resolveAssetUrl }),
          hasValue: true,
        });
        continue;
      }
      if (an === "href" || an === "xlink:href") {
        const v = attr.value.trim();
        if (tagName === "a") {
          const safe = rewriteHref(attr.value, currentName, { resolveCidUrl, sitePath, urlMode, gatewayDomain });
          if (safe) {
            if (safe.startsWith("https://")) isExternalLink = true;
            cleaned.push({ name: outName, value: safe, hasValue: true });
          }
        } else if (tagName === "image") {
          const safe = rewriteLocalAssetUrl(attr.value, currentName, {
            allowDataImage: true,
            resolveCidUrl,
            sitePath,
            urlMode,
            resolveAssetUrl,
          });
          if (safe && !safe.startsWith("#")) cleaned.push({ name: outName, value: safe, hasValue: true });
        } else if (/^#[a-zA-Z0-9_.:-]+$/.test(v)) {
          cleaned.push({ name: outName, value: v, hasValue: true });
        }
        continue;
      }
      if (attr.hasValue && !svgAttrUrlsAreFragments(attr.value)) continue;
      if (tagName === "a" && an === "rel") {
        relIdx = cleaned.length;
      }
      cleaned.push({ name: outName, value: attr.value, hasValue: attr.hasValue });
    }

    if (tagName === "a" && isExternalLink) {
      const existingTokens = relIdx >= 0 ? cleaned[relIdx].value.split(/\s+/).filter(Boolean) : [];
      const merged = Array.from(new Set([...existingTokens, "noopener", "noreferrer"])).join(" ");
      if (relIdx >= 0) {
        cleaned[relIdx] = { name: "rel", value: merged, hasValue: true };
      } else {
        cleaned.push({ name: "rel", value: merged, hasValue: true });
      }
    }

    out += `<${rawTag}${serializeAttrs(cleaned)}${selfClose ? "/" : ""}>`;
    if (!selfClose) {
      stack.push({ lower: tagName, raw: rawTag });
      openCounts.set(tagName, (openCounts.get(tagName) || 0) + 1);
    }
    i = end + 1;
  }

  while (stack.length > 0) popOne();
  return out;
}

export function shortHash(hash) {
  const clean = String(hash || "").trim().toLowerCase();
  return clean.length > 12 ? clean.slice(0, 12) : clean;
}

function appendAbuseParams(abuseUrl, name, shortRoot) {
  const base = String(abuseUrl || "").trim();
  if (!base) return "";
  const sep = base.includes("?") ? "&" : "?";
  const parts = [];
  if (name) parts.push(`name=${encodeURIComponent(name)}`);
  if (shortRoot) parts.push(`root=${encodeURIComponent(shortRoot)}`);
  return parts.length > 0 ? `${base}${sep}${parts.join("&")}` : base;
}

// Every banner element carries `all:initial !important` plus its own explicit look as inline !important styles:
// inline !important outranks every stylesheet rule a page can write (any selector, any layer), so page CSS cannot
// restyle, shrink, recolor or move it. Pseudo-elements, ancestors (<html>/<body>) and the top layer are covered by
// `buildProtectStyle()`, user `z-index` values are clamped below the banner by `sanitizeCss`, and top-layer
// attributes (popover, command, ...) are stripped, so nothing can paint above it.
// Text size: rem, so it follows the reader's default text size setting (not only zoom), clamped so a page that
// sets a tiny or huge root font-size (`html{font-size:1px}`) cannot shrink the banner below 12px or blow it up.
export const BAR_FONT_SIZE = "clamp(12px,0.75rem,32px)";
const BAR_FONT = `font:${BAR_FONT_SIZE}/1.4 monospace!important;`;
const BAR_BASE =
  "all:initial!important;direction:ltr!important;unicode-bidi:isolate!important;visibility:visible!important;" +
  "opacity:1!important;box-sizing:border-box!important;";
// The box look shared by the fixed banner and its in-flow spacer (same padding, wrap, gap and font, so both are
// the same height at any width, zoom or text size).
const BAR_BOX =
  `display:flex!important;flex-wrap:wrap!important;width:100%!important;min-height:34px!important;margin:0!important;` +
  "padding:8px 14px!important;background:#11161f!important;color:#e6edf3!important;" +
  "border-bottom:1px solid #2b3442!important;justify-content:space-between!important;align-items:center!important;" +
  `gap:4px 12px!important;${BAR_FONT}`;
const BAR_STYLE =
  BAR_BASE +
  `position:fixed!important;top:0!important;left:0!important;right:0!important;z-index:${BANNER_Z_INDEX}!important;` +
  `pointer-events:auto!important;${BAR_BOX}`;
// The spacer is an invisible copy of the banner's text in the page flow, so it is always as tall as the banner,
// even when the banner wraps onto more lines (a narrow window, zoom, larger text). aria-hidden and
// visibility:hidden keep it out of the accessibility tree and the Tab order.
const BAR_SPACER_STYLE =
  `${BAR_BASE}position:static!important;pointer-events:none!important;${BAR_BOX}visibility:hidden!important;` +
  "max-width:100vw!important;";
const BAR_TEXT_STYLE = `${BAR_BASE}display:inline!important;color:#e6edf3!important;background:#11161f!important;${BAR_FONT}`;
const BAR_LINKS_STYLE = `${BAR_BASE}display:flex!important;gap:12px!important;align-items:center!important;background:#11161f!important;${BAR_FONT}`;
// Focus ring: `all:initial` inline resets `outline`, and no stylesheet rule can beat inline !important, so the
// outline is set inline with its width from a custom property (which `all` does not reset). The protect layer
// sets that property to 0px, and to 3px on :focus-visible, with !important in the gateway's first layer, so page
// CSS can neither hide the ring nor draw one when the link is not focused.
export const BAR_RING_VAR = "--lnsgw-ring";
export const BAR_RING_COLOR = "#fde68a";
const barLinkStyle = (color) =>
  `${BAR_BASE}display:inline!important;color:${color}!important;background:#11161f!important;` +
  `text-decoration:underline!important;text-underline-offset:2px!important;` +
  `outline:var(${BAR_RING_VAR},0px) solid ${BAR_RING_COLOR}!important;outline-offset:2px!important;border-radius:2px!important;` +
  `cursor:pointer!important;pointer-events:auto!important;${BAR_FONT}`;
const barSpacerTextStyle = (color) =>
  `${BAR_BASE}display:inline!important;color:${color}!important;visibility:hidden!important;${BAR_FONT}`;

/**
 * The gateway's own first stylesheet: one cascade layer declared before any page CSS. For !important declarations
 * the earliest layer wins over every later layer and all unlayered CSS (any specificity), so pages cannot undo it.
 * It blocks the ways a page could hide the banner without hiding itself: transforms/filters/clips/masks/zoom or
 * `content:` on <html>/<body>, rendering <head> or html::before/::after over the page, `display:none` on <body>
 * with a picture painted on <html>, and pseudo-elements (::before/::after/::first-line/::first-letter) on the banner.
 */
export function buildProtectStyle() {
  const imp = (decls) => decls.map((d) => `${d}!important`).join(";");
  const root = imp([
    "transform:none", "translate:none", "rotate:none", "scale:none", "offset-path:none", "perspective:none",
    "filter:none", "backdrop-filter:none", "clip-path:none", "mask:none", "-webkit-mask:none",
    "contain:none", "container-type:normal", "content-visibility:visible", "will-change:auto", "zoom:normal",
    "content:normal",
  ]);
  const bar = "#lns-gateway-bar";
  const pseudo = (p) => `${bar}${p},${bar} *${p}`;
  return (
    `<style id="${PROTECT_LAYER}">@layer ${PROTECT_LAYER}{` +
    `html,body{${root}}` +
    `html{${imp(["display:block", "position:static", "background-image:none", "border-image:none"])}}` +
    `head{display:none!important}` +
    `html::before,html::after{content:none!important;display:none!important}` +
    `${pseudo("::before")},${pseudo("::after")}{content:none!important;display:none!important}` +
    `${pseudo("::first-line")},${pseudo("::first-letter")}{all:unset!important}` +
    `${bar} a{${BAR_RING_VAR}:0px!important}${bar} a:focus-visible{${BAR_RING_VAR}:3px!important}` +
    `}</style>`
  );
}

export function buildHeaderBar({ name, hash, source, verified = true, urlMode = "path", abuseUrl = "" }) {
  const fromLabel = source === "cid" ? "CID" : "chain";
  const safeName = escapeHtml(name);
  const safeHash = escapeHtml(hash);
  const short = shortHash(hash);
  const safeShort = escapeHtml(short);
  const verifiedFlag = verified ? "true" : "false";

  let label;
  let links;
  let spacerWords;
  if (urlMode === "subdomain") {
    label = verified
      ? `User site: lns://${safeName} · verified ${safeShort} · from ${fromLabel}`
      : `User site: lns://${safeName} · unverified assets (root ${safeShort}) · from ${fromLabel}`;
    const reportHref = appendAbuseParams(abuseUrl, name, short);
    const reportLink = reportHref
      ? `<a href="${escapeAttr(reportHref)}" rel="noopener noreferrer" style="${barLinkStyle("#fca5a5")}">Report abuse</a>`
      : "";
    links = `<a href="lns://${safeName}" style="${barLinkStyle("#93c5fd")}">Open in LNS Browser</a>${reportLink}`;
    spacerWords = [["Open in LNS Browser", "#93c5fd"], ...(reportLink ? [["Report abuse", "#fca5a5"]] : [])];
  } else {
    label = verified
      ? `lns://${safeName} · verified ${safeShort} · from ${fromLabel}`
      : `lns://${safeName} · unverified assets (root ${safeShort}) · from ${fromLabel}`;
    links = `<a href="/lns/index.json" style="${barLinkStyle("#93c5fd")}">index</a>`;
    spacerWords = [["index", "#93c5fd"]];
  }
  // The spacer repeats the same words as plain hidden text (no links), so it wraps exactly like the banner.
  const spacerLinks = spacerWords.map(([text, color]) => `<span style="${barSpacerTextStyle(color)}">${text}</span>`).join("");
  return (
    // role="region" + aria-label: a named landmark that does not add a second "banner" to a page with its own header
    `<div id="lns-gateway-bar" role="region" aria-label="LNS gateway" data-lns-name="${safeName}" data-lns-source="${fromLabel}" data-lns-sha256="${safeHash}" data-lns-verified="${verifiedFlag}" ` +
    `style="${BAR_STYLE}">` +
    `<span title="SHA-256: ${safeHash}" style="${BAR_TEXT_STYLE}">${label}</span>` +
    `<span style="${BAR_LINKS_STYLE}">${links}</span>` +
    `</div>` +
    `<div aria-hidden="true" style="${BAR_SPACER_STYLE}">` +
    `<span style="${barSpacerTextStyle("#e6edf3")}">${label}</span>` +
    `<span style="${BAR_LINKS_STYLE}visibility:hidden!important;">${spacerLinks}</span>` +
    `</div>`
  );
}

/**
 * Validates `<iframe src="REL">` for a same-site PDF and resolves it to a normalized decoded site path
 * (e.g. `"/farewell.pdf"`), or returns `null` if rejected.
 * Rules: non-empty, no control chars, no backslash, no query (`?`) or fragment (`#`), no scheme (`:`),
 * no `//`, no `..` (raw or percent-decoded), ends in `.pdf` (case-insensitive).
 */
function parseSafePdfIframePath(rawSrc, sitePath = "/") {
  const trimmed = String(rawSrc ?? "").trim();
  if (!trimmed) return null;
  if (IFRAME_CTRL_RE.test(trimmed)) return null;
  if (trimmed.includes("\\") || trimmed.includes("?") || trimmed.includes("#")) return null;
  if (trimmed.includes("//") || trimmed.includes("..") || trimmed.includes(":")) return null;
  if (!/\.pdf$/i.test(trimmed)) return null;

  const isRootRel = trimmed.startsWith("/");
  const rawSegs = (isRootRel ? trimmed.slice(1) : trimmed).split("/");
  const decodedSegs = [];
  for (const seg of rawSegs) {
    if (!seg) return null;
    let decoded;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return null;
    }
    if (
      !decoded ||
      decoded === ".." ||
      decoded.includes("..") ||
      decoded.includes("/") ||
      decoded.includes("\\") ||
      decoded.includes("?") ||
      decoded.includes("#") ||
      IFRAME_CTRL_RE.test(decoded)
    ) {
      return null;
    }
    decodedSegs.push(decoded);
  }
  if (decodedSegs.length === 0) return null;
  const decodedRel = (isRootRel ? "/" : "") + decodedSegs.join("/");
  let resolved;
  try {
    resolved = resolveSiteRelative(decodedRel, sitePath);
  } catch {
    return null;
  }
  if (!resolved || !resolved.startsWith("/") || resolved.includes("..") || resolved.includes("//")) return null;
  if (!/\.pdf$/i.test(resolved)) return null;
  return resolved;
}

/**
 * Extracts candidate same-site `.pdf` paths from `<iframe src="...">` tags in raw HTML so the live gateway
 * can prefetch any uncached `lns-links/1` subfolders before running `sanitizeHtmlWithMeta`.
 */
export function extractCandidatePdfIframePaths(rawHtml, sitePath = "/", maxCandidates = 16) {
  const src = String(rawHtml ?? "");
  if (!/<iframe(?=[\s/>])/i.test(src)) return [];
  const out = [];
  const seen = new Set();
  let i = 0;
  while (i < src.length && out.length < maxCandidates) {
    const lt = src.indexOf("<", i);
    if (lt === -1) break;
    if (src.startsWith("<!--", lt)) {
      const endC = src.indexOf("-->", lt + 4);
      i = endC === -1 ? src.length : endC + 3;
      continue;
    }
    if (!/[a-zA-Z]/.test(src[lt + 1] || "")) {
      i = lt + 1;
      continue;
    }
    const end = findTagEnd(src, lt + 1);
    if (end === -1) break;
    const rawInside = src.slice(lt + 1, end);
    const nameMatch = rawInside.match(/^([a-zA-Z][a-zA-Z0-9:-]*)/);
    const tagName = nameMatch[1].toLowerCase();
    const selfClose = rawInside.trimEnd().endsWith("/");
    if (tagName === "iframe") {
      const attrPart = rawInside.slice(nameMatch[0].length, selfClose ? rawInside.lastIndexOf("/") : undefined);
      const attrs = parseAttrs(attrPart);
      const resolved = parseSafePdfIframePath(getAttrValue(attrs, "src"), sitePath);
      if (resolved && !seen.has(resolved)) {
        seen.add(resolved);
        out.push(resolved);
      }
      const closing = selfClose ? null : findClosingTag(src, end + 1, "iframe");
      i = selfClose ? end + 1 : closing ? closing.end : src.length;
      continue;
    }
    if (DROP_WITH_BODY.has(tagName) || tagName === "style" || tagName === "title") {
      const closing = selfClose ? null : findClosingTag(src, end + 1, tagName);
      i = selfClose ? end + 1 : closing ? closing.end : src.length;
      continue;
    }
    i = end + 1;
  }
  return out;
}

function sanitizeHtmlBody(
  rawHtml,
  currentName,
  {
    resolveCidUrl = null,
    sitePath = "/",
    urlMode = "path",
    gatewayDomain = "",
    resolveAssetUrl = null,
    hasSiteFile = null,
  } = {},
) {
  const src = String(rawHtml ?? "");
  // The page's own <html>/<head>/<body> tags are never emitted: sanitizeHtml writes the document skeleton itself and
  // puts the banner first in its <body>, so no page element can be open around the banner (an in-body `<body>` or
  // `<head>` tag nested in `<div style=display:none>` would otherwise carry the banner into that div).
  // Head-only elements (<title>, <meta>, <link>, <style>) seen before any other content go to `head`, as a browser
  // would place them; everything else goes to `out` (the body).
  let out = "";
  let head = "";
  let inHead = true;
  let htmlAttrs = null;
  let bodyAttrs = null;
  let pdfIframeCount = 0;
  let i = 0;
  const emitHeadable = (s) => {
    if (inHead) head += s;
    else out += s;
  };
  const emitText = (s) => {
    if (!s) return;
    // HTML whitespace only (not NBSP / BOM, which a browser treats as text that starts the body).
    if (inHead && !/[^\t\n\f\r ]/.test(s)) head += s;
    else {
      inHead = false;
      out += s;
    }
  };
  const emitBody = (s) => {
    inHead = false;
    out += s;
  };

  while (i < src.length) {
    const lt = src.indexOf("<", i);
    if (lt === -1) {
      emitText(src.slice(i));
      break;
    }
    emitText(src.slice(i, lt));

    // Strip HTML comments to prevent parser differentials
    if (src.startsWith("<!--", lt)) {
      const end = src.indexOf("-->", lt + 4);
      i = end === -1 ? src.length : end + 3;
      continue;
    }

    // Strip processing instructions
    if (src.startsWith("<?", lt)) {
      const end = src.indexOf(">", lt + 2);
      i = end === -1 ? src.length : end + 1;
      continue;
    }

    // Doctypes and other declarations: dropped (sanitizeHtml always writes `<!doctype html>` itself).
    if (src.startsWith("<!", lt)) {
      i = skipBangDeclaration(src, lt);
      continue;
    }

    // Closing tag
    if (src[lt + 1] === "/") {
      const end = src.indexOf(">", lt + 2);
      if (end === -1) break;
      const closeMatch = src.slice(lt + 2, end).trim().match(/^([a-zA-Z][a-zA-Z0-9:-]*)/);
      if (closeMatch) {
        const closeName = closeMatch[1].toLowerCase();
        if (
          !DROP_WITH_BODY.has(closeName) &&
          !DROP_VOID.has(closeName) &&
          !ROOT_TAGS.has(closeName) &&
          closeName !== "style" &&
          closeName !== "plaintext"
        ) {
          emitBody(`</${closeName}>`);
        }
      }
      i = end + 1;
      continue;
    }

    // Only a letter can start a tag; checking before scanning for '>' keeps `< < < ... >` linear.
    if (!/[a-zA-Z]/.test(src[lt + 1] || "")) {
      emitBody("&lt;");
      i = lt + 1;
      continue;
    }
    const end = findTagEnd(src, lt + 1);
    if (end === -1) {
      emitBody(escapeHtml(src.slice(lt)));
      break;
    }

    const rawInside = src.slice(lt + 1, end);
    const nameMatch = rawInside.match(/^([a-zA-Z][a-zA-Z0-9:-]*)/);

    const tagName = nameMatch[1].toLowerCase();
    const selfClose = rawInside.trimEnd().endsWith("/");
    const attrPart = rawInside.slice(nameMatch[0].length, selfClose ? rawInside.lastIndexOf("/") : undefined);

    if (tagName === "plaintext") {
      i = src.length;
      continue;
    }

    if (tagName === "iframe") {
      const closing = selfClose ? null : findClosingTag(src, end + 1, "iframe");
      i = selfClose ? end + 1 : closing ? closing.end : src.length;
      if (pdfIframeCount >= MAX_PDF_IFRAMES || typeof hasSiteFile !== "function") {
        continue;
      }
      const iframeAttrs = parseAttrs(attrPart);
      const dedup = [];
      const seenIframe = new Set();
      for (const attr of iframeAttrs) {
        if (seenIframe.has(attr.name)) continue;
        seenIframe.add(attr.name);
        dedup.push(attr);
      }
      const rawSrc = getAttrValue(dedup, "src");
      const resolvedPdf = parseSafePdfIframePath(rawSrc, sitePath);
      if (!resolvedPdf || !hasSiteFile(resolvedPdf)) {
        continue;
      }
      const canonicalPdf = canonicalizePathString(resolvedPdf);
      const outSrc =
        (urlMode === "subdomain"
          ? canonicalPdf
          : currentName
            ? `/lns/${currentName}${canonicalPdf}`
            : canonicalPdf) + "?lns-view=inline";
      const cleanIframe = [];
      for (const attr of dedup) {
        if (!ALLOWED_IFRAME_ATTRS.has(attr.name)) continue;
        if (attr.name === "src") {
          cleanIframe.push({ name: "src", value: outSrc, hasValue: true });
        } else {
          cleanIframe.push(attr);
        }
      }
      pdfIframeCount += 1;
      emitBody(`<iframe${serializeAttrs(cleanIframe)}></iframe>`);
      continue;
    }

    if (DROP_WITH_BODY.has(tagName)) {
      if (!selfClose) {
        const closing = findClosingTag(src, end + 1, tagName);
        i = closing ? closing.end : src.length;
      } else {
        i = end + 1;
      }
      continue;
    }

    if (DROP_VOID.has(tagName)) {
      i = end + 1;
      continue;
    }

    // HTML ignores the self-closing slash on <title/> and <style/>: they still open RCDATA / RAWTEXT, so they
    // must be handled as open tags (else the banner after them would be swallowed as title text / raw CSS).
    if (tagName === "title") {
      const closing = findClosingTag(src, end + 1, "title");
      const titleBody = closing ? src.slice(end + 1, closing.start) : src.slice(end + 1);
      emitHeadable(`<title>${escapeTitleText(titleBody)}</title>`);
      i = closing ? closing.end : src.length;
      continue;
    }

    if (tagName === "style") {
      const closing = findClosingTag(src, end + 1, "style");
      const cssBody = closing ? src.slice(end + 1, closing.start) : src.slice(end + 1);
      const attrs = parseAttrs(attrPart).filter((a) => !isForbiddenAttr(a.name) && a.name !== "style");
      const safeCss = sanitizeCss(cssBody, currentName, {
        resolveCidUrl,
        sitePath,
        urlMode,
        resolveAssetUrl,
      }).replace(/</g, "\\3c ");
      emitHeadable(`<style${serializeAttrs(attrs)}>${safeCss}</style>`);
      i = closing ? closing.end : src.length;
      continue;
    }

    if (tagName === "svg") {
      if (selfClose) {
        emitBody(sanitizeSvg(src.slice(lt, end + 1), currentName, {
          resolveCidUrl,
          sitePath,
          urlMode,
          gatewayDomain,
          resolveAssetUrl,
        }));
        i = end + 1;
      } else {
        const closing = findMatchingSvgEnd(src, end + 1);
        const svgEnd = closing ? closing.end : src.length;
        emitBody(sanitizeSvg(src.slice(lt, svgEnd), currentName, {
          resolveCidUrl,
          sitePath,
          urlMode,
          gatewayDomain,
          resolveAssetUrl,
        }));
        i = svgEnd;
      }
      continue;
    }

    const attrs = parseAttrs(attrPart);

    if (tagName === "meta") {
      const hasHttpEquiv = attrs.some((a) => a.name === "http-equiv");
      const allNamesAllowed = attrs
        .filter((a) => a.name === "name")
        .every((a) => {
          const mn = a.value.trim().toLowerCase();
          return !mn || ALLOWED_META_NAMES.has(mn) || mn.startsWith("twitter:");
        });
      const dedup = [];
      const seenMeta = new Set();
      for (const a of attrs) {
        if (seenMeta.has(a.name)) continue;
        seenMeta.add(a.name);
        dedup.push(a);
      }
      const metaName = getAttrValue(dedup, "name").trim().toLowerCase();
      const keep =
        !hasHttpEquiv &&
        allNamesAllowed &&
        (seenMeta.has("charset") ||
          Boolean(metaName) ||
          seenMeta.has("property") ||
          seenMeta.has("itemprop"));
      if (keep) {
        const cleanMeta = dedup.filter((a) => ALLOWED_META_ATTRS.has(a.name));
        emitHeadable(`<meta${serializeAttrs(cleanMeta)}>`);
      }
      i = end + 1;
      continue;
    }

    if (tagName === "link") {
      const relTokens = getAttrValue(attrs, "rel")
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean);
      const relAllowed =
        relTokens.length > 0 &&
        relTokens.every((t) => ALLOWED_LINK_REL_TOKENS.has(t)) &&
        (relTokens.includes("stylesheet") || relTokens.includes("icon"));
      const rawHref = getAttrValue(attrs, "href");
      const safeHref = relAllowed
        ? rewriteLocalAssetUrl(rawHref, currentName, {
            allowDataImage: relTokens.includes("icon"),
            resolveCidUrl,
            sitePath,
            urlMode,
            resolveAssetUrl,
          })
        : null;
      if (!safeHref) {
        i = end + 1;
        continue;
      }
      const cleanLink = [];
      for (const attr of attrs) {
        if (isForbiddenAttr(attr.name) || attr.name === "style" || attr.name === "integrity") continue;
        if (attr.name === "href") {
          cleanLink.push({ name: "href", value: safeHref, hasValue: true });
        } else {
          cleanLink.push(attr);
        }
      }
      emitHeadable(`<link${serializeAttrs(cleanLink)}>`);
      i = end + 1;
      continue;
    }

    if (tagName === "img" || tagName === "source" || tagName === "track") {
      inHead = false;
      const allowDataImage = tagName === "img" || tagName === "source";
      let dropTag = false;
      let hasValidMedia = false;
      const cleanMedia = [];
      for (const attr of attrs) {
        if (isForbiddenAttr(attr.name) || attr.name === "ping") continue;
        if (attr.name === "style") {
          cleanMedia.push({
            name: "style",
            value: sanitizeCss(attr.value, currentName, { resolveCidUrl, sitePath, urlMode, resolveAssetUrl }),
            hasValue: true,
          });
          continue;
        }
        if (attr.name === "src") {
          const safe = rewriteLocalAssetUrl(attr.value, currentName, {
            allowDataImage,
            resolveCidUrl,
            sitePath,
            urlMode,
            resolveAssetUrl,
          });
          if (!safe) {
            dropTag = true;
            break;
          }
          hasValidMedia = true;
          cleanMedia.push({ name: "src", value: safe, hasValue: true });
          continue;
        }
        if (attr.name === "srcset") {
          const safeSet = rewriteSrcset(attr.value, currentName, allowDataImage, resolveCidUrl, sitePath, {
            urlMode,
            resolveAssetUrl,
          });
          if (safeSet) {
            hasValidMedia = true;
            cleanMedia.push({ name: "srcset", value: safeSet, hasValue: true });
          }
          continue;
        }
        cleanMedia.push(attr);
      }
      if (!dropTag && hasValidMedia) {
        emitBody(`<${tagName}${serializeAttrs(cleanMedia)}${selfClose ? "/" : ""}>`);
      }
      i = end + 1;
      continue;
    }

    if (tagName === "a" || tagName === "area") {
      let isExternal = false;
      const cleanAnchor = [];
      let relIdx = -1;
      for (const attr of attrs) {
        if (isForbiddenAttr(attr.name) || attr.name === "ping") continue;
        if (attr.name === "style") {
          cleanAnchor.push({
            name: "style",
            value: sanitizeCss(attr.value, currentName, { resolveCidUrl, sitePath, urlMode, resolveAssetUrl }),
            hasValue: true,
          });
          continue;
        }
        if (attr.name === "href") {
          const safe = rewriteHref(attr.value, currentName, {
            resolveCidUrl,
            sitePath,
            urlMode,
            gatewayDomain,
          });
          if (safe) {
            if (safe.startsWith("https://")) isExternal = true;
            cleanAnchor.push({ name: "href", value: safe, hasValue: true });
          }
          continue;
        }
        if (attr.name === "rel") {
          relIdx = cleanAnchor.length;
        }
        cleanAnchor.push(attr);
      }
      if (isExternal) {
        const existingTokens = relIdx >= 0 ? cleanAnchor[relIdx].value.split(/\s+/).filter(Boolean) : [];
        const merged = Array.from(new Set([...existingTokens, "noopener", "noreferrer"])).join(" ");
        if (relIdx >= 0) {
          cleanAnchor[relIdx] = { name: "rel", value: merged, hasValue: true };
        } else {
          cleanAnchor.push({ name: "rel", value: merged, hasValue: true });
        }
      }
      emitBody(`<${tagName}${serializeAttrs(cleanAnchor)}${selfClose ? "/" : ""}>`);
      i = end + 1;
      continue;
    }

    // General tag sanitization
    const cleanGeneral = [];
    const isRootTag = tagName === "html" || tagName === "body";
    if (tagName === "head" || (tagName === "html" && htmlAttrs) || (tagName === "body" && bodyAttrs)) {
      // <head> carries nothing useful; repeated <html>/<body> tags only add attributes in a browser: drop them.
      i = end + 1;
      continue;
    }
    for (const attr of attrs) {
      // `inert` / `hidden` on <html>/<body> would disable or hide the banner along with the page.
      if (isRootTag && (attr.name === "inert" || attr.name === "hidden")) continue;
      if (
        isForbiddenAttr(attr.name) ||
        attr.name === "srcdoc" ||
        attr.name === "ping" ||
        attr.name === "formaction" ||
        attr.name === "action"
      ) {
        continue;
      }
      if (attr.name === "style") {
        let css = sanitizeCss(attr.value, currentName, { resolveCidUrl, sitePath, urlMode, resolveAssetUrl });
        // Inline !important on <html>/<body> would outrank the gateway's protection layer; plain values cannot.
        if (isRootTag) css = css.replace(/!/g, "");
        cleanGeneral.push({ name: "style", value: css, hasValue: true });
        continue;
      }
      if (attr.name === "src" || attr.name === "poster" || attr.name === "data" || attr.name === "background") {
        const safe = rewriteLocalAssetUrl(attr.value, currentName, {
          allowDataImage: attr.name === "poster" || attr.name === "background",
          resolveCidUrl,
          sitePath,
          urlMode,
          resolveAssetUrl,
        });
        if (safe) cleanGeneral.push({ name: attr.name, value: safe, hasValue: true });
        continue;
      }
      if (attr.name === "href" || attr.name === "xlink:href") {
        const safe = rewriteLocalAssetUrl(attr.value, currentName, {
          allowDataImage: false,
          resolveCidUrl,
          sitePath,
          urlMode,
          resolveAssetUrl,
        });
        if (safe) cleanGeneral.push({ name: attr.name, value: safe, hasValue: true });
        continue;
      }
      cleanGeneral.push(attr);
    }

    if (tagName === "html") {
      htmlAttrs = cleanGeneral;
    } else if (tagName === "body") {
      bodyAttrs = cleanGeneral;
      inHead = false;
    } else {
      emitBody(`<${tagName}${serializeAttrs(cleanGeneral)}${selfClose ? "/" : ""}>`);
    }
    i = end + 1;
  }

  return { head, body: out, htmlAttrs: htmlAttrs || [], bodyAttrs: bodyAttrs || [], pdfIframeCount };
}

/**
 * Sanitizes an HTML document and returns `{ html, pdfHost, pdfIframeCount }`.
 * When one or more verified same-site `.pdf` `<iframe>` elements survive (up to `MAX_PDF_IFRAMES`),
 * `pdfHost` is `true` and the `<meta http-equiv="Content-Security-Policy">` uses `GATEWAY_PDF_HOST_CSP`
 * (`frame-src 'self'`). All other pages use `GATEWAY_CSP` verbatim.
 */
export function sanitizeHtmlWithMeta(
  rawHtml,
  {
    name,
    hash,
    source,
    resolveCidUrl = null,
    sitePath = "/",
    verified = true,
    urlMode = "path",
    gatewayDomain = "",
    resolveAssetUrl = null,
    hasSiteFile = null,
    abuseUrl = "",
  },
) {
  const parsed = sanitizeHtmlBody(rawHtml, name, {
    resolveCidUrl,
    sitePath,
    urlMode,
    gatewayDomain,
    resolveAssetUrl,
    hasSiteFile,
  });
  const pdfHost = parsed.pdfIframeCount > 0;
  const metaCsp = pdfHost ? GATEWAY_PDF_HOST_CSP : GATEWAY_CSP;
  const metaBlock =
    `<meta http-equiv="Content-Security-Policy" content="${escapeAttr(metaCsp)}">` +
    `<meta name="referrer" content="no-referrer">` +
    `<meta name="viewport" content="width=device-width, initial-scale=1">`;
  const bar = buildHeaderBar({ name, hash, source, verified, urlMode, abuseUrl });
  const protect = buildProtectStyle();

  // One gateway-made skeleton for every page: the protection layer is the first stylesheet, the CSP comes before
  // any page markup, and the banner is the first child of <body>, so no page element can ever enclose it.
  const html =
    `<!doctype html><html${serializeAttrs(parsed.htmlAttrs)}><head>${protect}<meta charset="utf-8">${metaBlock}` +
    `${parsed.head}</head><body${serializeAttrs(parsed.bodyAttrs)}>${bar}\n${parsed.body}</body></html>`;
  return { html, pdfHost, pdfIframeCount: parsed.pdfIframeCount };
}

/**
 * Sanitizes an HTML document for static serving (`/lns/<name>/` in `"path"` mode or
 * `https://<name>.<gatewayDomain>/` in `"subdomain"` mode),
 * and wraps it in a gateway-made skeleton: protection layer, strict CSP + no-referrer meta tags and the page's own
 * head items in `<head>`, then the verification header bar as the first child of `<body>`.
 */
export function sanitizeHtml(rawHtml, options) {
  return sanitizeHtmlWithMeta(rawHtml, options).html;
}

/**
 * Generates a static zero-JS per-site `404.html` ("No such page" card) with one link back to `/lns/<name>/`.
 */
export function buildNotFoundHtml({ name, singlePage = false }) {
  const safeName = escapeHtml(name);
  const metaBlock =
    `<meta http-equiv="Content-Security-Policy" content="${escapeAttr(GATEWAY_CSP)}">` +
    `<meta name="referrer" content="no-referrer">`;
  const detail = singlePage
    ? `This LNS name (<code>lns://${safeName}</code>) is a single-page site.`
    : `That path does not exist on <code>lns://${safeName}</code>.`;
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8">${metaBlock}` +
    `<title>No such page — lns://${safeName}</title>` +
    `<style>` +
    `body{margin:0;padding:48px 20px;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#f8fafc;color:#0f172a}` +
    `.card{max-width:520px;margin:0 auto;padding:28px;background:#ffffff;border:1px solid #cbd5e1;border-radius:12px}` +
    `h1{margin:0 0 12px;font-size:22px}p{margin:0 0 16px;color:#334155}` +
    `code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#f1f5f9;padding:2px 6px;border-radius:4px}` +
    `a{display:inline-block;padding:8px 14px;background:#0055ff;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:600}` +
    `</style></head><body>` +
    `<main class="card" role="main"><h1>No such page</h1>` +
    `<p>${detail}</p>` +
    `<p><a href="/lns/${safeName}/">Back to lns://${safeName}/</a></p>` +
    `</main></body></html>\n`
  );
}
