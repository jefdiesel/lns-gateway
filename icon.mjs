// Site icon / avatar validation, HTML favicon injection, and LNS script-stripping helpers.
// Zero npm dependencies; Node 24 built-ins only.

import { lstat, readdir, readFile, stat, writeFile } from "node:fs/promises";
import { extname, isAbsolute, join, relative, resolve } from "node:path";

import { sha256Hex } from "./derive.mjs";
import { cmpCodePoint } from "./links.mjs";

export const MAX_AVATAR_BYTES = 12 * 1024; // 12 KiB record limit
export const MAX_AVATAR_DIM = 256; // 256x256 px max

const HTML_COMMENT_OR_SCRIPT_RE =
  /<!--[\s\S]*?-->|<script\b(?:"[^"]*"|'[^']*'|[^>"'])*>[\s\S]*?<\/script\s*>|<script\b(?:"[^"]*"|'[^']*'|[^>"'])*>/gi;

function toPosix(p) {
  return String(p || "").replace(/\\/g, "/");
}

function isInsideDir(parentAbs, childAbs) {
  const rel = relative(parentAbs, childAbs);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

function formatSizeKb(byteLen) {
  const kib = byteLen / 1024;
  if (byteLen % 1024 === 0) return `${kib} KB`;
  if (byteLen < 13 * 1024) return `${kib.toFixed(1)} KB (${byteLen} bytes)`;
  return `${Math.round(kib)} KB`;
}

function escapeAttr(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function parsePngDimensions(bytes) {
  if (bytes.length < 24) return null;
  // IHDR chunk length >= 13 and type == "IHDR"
  const chunkLen =
    ((bytes[8] << 24) | (bytes[9] << 16) | (bytes[10] << 8) | bytes[11]) >>> 0;
  if (chunkLen < 13) return null;
  if (bytes[12] !== 0x49 || bytes[13] !== 0x48 || bytes[14] !== 0x44 || bytes[15] !== 0x52) {
    return null;
  }
  const width =
    ((bytes[16] << 24) | (bytes[17] << 16) | (bytes[18] << 8) | bytes[19]) >>> 0;
  const height =
    ((bytes[20] << 24) | (bytes[21] << 16) | (bytes[22] << 8) | bytes[23]) >>> 0;
  if (width === 0 || height === 0) return null;
  return { width, height };
}

function parseGifDimensions(bytes) {
  if (bytes.length < 10) return null;
  const width = bytes[6] | (bytes[7] << 8);
  const height = bytes[8] | (bytes[9] << 8);
  if (width === 0 || height === 0) return null;
  return { width, height };
}

function parseJpegDimensions(bytes) {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  let offset = 2;
  while (offset < bytes.length) {
    if (bytes[offset] !== 0xff) return null;
    while (offset < bytes.length && bytes[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= bytes.length) return null;
    const marker = bytes[offset];
    offset += 1;

    // Standalone markers with no payload length
    if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      continue;
    }
    // EOI or SOS reached without encountering a Start-Of-Frame marker
    if (marker === 0xd9 || marker === 0xda) {
      return null;
    }

    if (offset + 2 > bytes.length) return null;
    const segLen = (bytes[offset] << 8) | bytes[offset + 1];
    if (segLen < 2 || offset + segLen > bytes.length) return null;

    const isSof =
      marker >= 0xc0 &&
      marker <= 0xcf &&
      marker !== 0xc4 &&
      marker !== 0xc8 &&
      marker !== 0xcc;
    if (isSof) {
      if (segLen < 7) return null;
      const height = (bytes[offset + 3] << 8) | bytes[offset + 4];
      const width = (bytes[offset + 5] << 8) | bytes[offset + 6];
      if (width === 0 || height === 0) return null;
      return { width, height };
    }
    offset += segLen;
  }
  return null;
}

function parseWebpDimensions(bytes) {
  if (bytes.length < 16) return null;
  // RIFF .... WEBP
  if (
    bytes[0] !== 0x52 ||
    bytes[1] !== 0x49 ||
    bytes[2] !== 0x46 ||
    bytes[3] !== 0x46 ||
    bytes[8] !== 0x57 ||
    bytes[9] !== 0x45 ||
    bytes[10] !== 0x42 ||
    bytes[11] !== 0x50
  ) {
    return null;
  }
  const chunk = String.fromCharCode(bytes[12], bytes[13], bytes[14], bytes[15]);
  if (chunk === "VP8 ") {
    if (bytes.length < 30) return null;
    // Keyframe bit must be 0 and start code must be 9D 01 2A
    if ((bytes[20] & 1) !== 0) return null;
    if (bytes[23] !== 0x9d || bytes[24] !== 0x01 || bytes[25] !== 0x2a) return null;
    const width = (bytes[26] | (bytes[27] << 8)) & 0x3fff;
    const height = (bytes[28] | (bytes[29] << 8)) & 0x3fff;
    if (width === 0 || height === 0) return null;
    return { width, height };
  }
  if (chunk === "VP8L") {
    if (bytes.length < 25) return null;
    if (bytes[20] !== 0x2f) return null;
    const bits =
      (bytes[21] | (bytes[22] << 8) | (bytes[23] << 16) | (bytes[24] << 24)) >>> 0;
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >>> 14) & 0x3fff) + 1;
    return { width, height };
  }
  if (chunk === "VP8X") {
    if (bytes.length < 30) return null;
    const width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
    const height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
    return { width, height };
  }
  return null;
}

function looksLikeSvgBytes(bytes) {
  const head = new TextDecoder("utf-8", { fatal: false })
    .decode(bytes.subarray(0, 512))
    .replace(/^\ufeff/, "")
    .trimStart();
  if (/^<svg[\s>]/i.test(head)) return true;
  if (/^(?:<\?xml\b|<!doctype\s+svg\b|<!--)/i.test(head) && /<svg[\s>]/i.test(head)) {
    return true;
  }
  return false;
}

function looksLikeIcoBytes(bytes) {
  return (
    bytes.length >= 4 &&
    bytes[0] === 0x00 &&
    bytes[1] === 0x00 &&
    (bytes[2] === 0x01 || bytes[2] === 0x02) &&
    bytes[3] === 0x00
  );
}

/**
 * Validates raw icon bytes against LNS avatar rules:
 * - Must be PNG, JPEG, GIF, or WebP (`.ico` and `.svg` are explicitly refused)
 * - At most 12 KiB (12,288 bytes)
 * - At most 256x256 pixels (read directly from the binary header)
 */
export function inspectIconBytes(rawBytes, label = "icon") {
  const name = String(label || "icon");
  const ext = extname(name).toLowerCase();
  if (ext === ".svg" || ext === ".svgz") {
    return {
      ok: false,
      code: "refused-svg",
      reason: `${name} is an SVG; .svg icons are refused because SVG can carry script: use a 64x64 PNG`,
    };
  }
  if (ext === ".ico" || ext === ".cur") {
    return {
      ok: false,
      code: "refused-ico",
      reason: `${name} is an ICO file; .ico icons are refused: use a 64x64 PNG`,
    };
  }

  const bytes = rawBytes instanceof Uint8Array ? rawBytes : Buffer.from(rawBytes || []);
  if (bytes.length === 0) {
    return {
      ok: false,
      code: "empty",
      reason: `${name} is empty: use a 64x64 PNG`,
    };
  }

  if (looksLikeSvgBytes(bytes)) {
    return {
      ok: false,
      code: "refused-svg",
      reason: `${name} is an SVG; .svg icons are refused because SVG can carry script: use a 64x64 PNG`,
    };
  }
  if (looksLikeIcoBytes(bytes)) {
    return {
      ok: false,
      code: "refused-ico",
      reason: `${name} is an ICO file; .ico icons are refused: use a 64x64 PNG`,
    };
  }

  let format = null;
  let mime = null;
  let dims = null;

  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    format = "png";
    mime = "image/png";
    dims = parsePngDimensions(bytes);
  } else if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    format = "jpeg";
    mime = "image/jpeg";
    dims = parseJpegDimensions(bytes);
  } else if (
    bytes.length >= 6 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    format = "gif";
    mime = "image/gif";
    dims = parseGifDimensions(bytes);
  } else if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    format = "webp";
    mime = "image/webp";
    dims = parseWebpDimensions(bytes);
  } else {
    return {
      ok: false,
      code: "unsupported-format",
      reason: `${name} is not a PNG, JPEG, GIF, or WebP image: use a 64x64 PNG`,
    };
  }

  if (!dims) {
    return {
      ok: false,
      code: "invalid-header",
      format,
      mime,
      size: bytes.length,
      reason: `${name} has an invalid or truncated ${format.toUpperCase()} header: use a 64x64 PNG`,
    };
  }

  if (bytes.length > MAX_AVATAR_BYTES) {
    return {
      ok: false,
      code: "too-large",
      format,
      mime,
      width: dims.width,
      height: dims.height,
      size: bytes.length,
      reason: `${name} is ${formatSizeKb(bytes.length)}; the avatar limit is 12 KB: use a 64x64 PNG`,
    };
  }

  if (dims.width > MAX_AVATAR_DIM || dims.height > MAX_AVATAR_DIM) {
    return {
      ok: false,
      code: "too-wide",
      format,
      mime,
      width: dims.width,
      height: dims.height,
      size: bytes.length,
      reason: `${name} is ${dims.width}x${dims.height}; the avatar limit is ${MAX_AVATAR_DIM}x${MAX_AVATAR_DIM}: use a 64x64 PNG`,
    };
  }

  const b64 = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  return {
    ok: true,
    code: "ok",
    format,
    mime,
    width: dims.width,
    height: dims.height,
    size: bytes.length,
    sha256: sha256Hex(bytes),
    dataUrl: `data:${mime};base64,${b64}`,
    reason: null,
  };
}

function parseHtmlTagAttrs(tagText) {
  const attrs = {};
  const m = String(tagText || "").match(/^<[a-zA-Z][a-zA-Z0-9:-]*\s*([\s\S]*?)\/?>$/);
  if (!m) return attrs;
  const body = m[1];
  const attrRe = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let match;
  while ((match = attrRe.exec(body)) !== null) {
    const key = match[1].toLowerCase();
    const val = match[2] ?? match[3] ?? match[4] ?? "";
    attrs[key] = val;
  }
  return attrs;
}

/**
 * Extracts `href` values from all `<link rel="...icon...">` tags outside HTML comments.
 * Matches `rel="icon"` and `rel="shortcut icon"`, ignoring `rel="apple-touch-icon"`.
 */
export function extractLinkIconHrefs(html) {
  const withoutComments = String(html || "").replace(/<!--[\s\S]*?-->/g, "");
  const hrefs = [];
  const linkRe = /<link\b(?:"[^"]*"|'[^']*'|[^>"'])*>/gi;
  let m;
  while ((m = linkRe.exec(withoutComments)) !== null) {
    const attrs = parseHtmlTagAttrs(m[0]);
    if (typeof attrs.rel !== "string") continue;
    const relTokens = attrs.rel.toLowerCase().trim().split(/\s+/);
    if (relTokens.includes("icon")) {
      hrefs.push(typeof attrs.href === "string" ? attrs.href.trim() : "");
    }
  }
  return hrefs;
}

export function htmlHasIconLink(html) {
  return extractLinkIconHrefs(html).length > 0;
}

function findTagMatchOutsideComments(text, tagPatternSource) {
  const re = new RegExp(`<!--[\\s\\S]*?-->|${tagPatternSource}`, "gi");
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[0].startsWith("<!--")) continue;
    return { index: m.index, length: m[0].length, match: m[0] };
  }
  return null;
}

/**
 * Adds `<link rel="icon" href="...">` to an HTML document if it has none of its own.
 */
export function injectFaviconLink(html, href) {
  const text = String(html || "");
  if (htmlHasIconLink(text)) {
    return { changed: false, html: text };
  }
  const tag = `<link rel="icon" href="${escapeAttr(href)}">`;

  const headClose = findTagMatchOutsideComments(text, "<\\/head\\s*>");
  if (headClose) {
    return {
      changed: true,
      html: text.slice(0, headClose.index) + tag + "\n" + text.slice(headClose.index),
    };
  }
  const headOpen = findTagMatchOutsideComments(text, `<head\\b(?:"[^"]*"|'[^']*'|[^>"'])*>`);
  if (headOpen) {
    const pos = headOpen.index + headOpen.length;
    return {
      changed: true,
      html: text.slice(0, pos) + "\n" + tag + text.slice(pos),
    };
  }
  const htmlOpen = findTagMatchOutsideComments(text, `<html\\b(?:"[^"]*"|'[^']*'|[^>"'])*>`);
  if (htmlOpen) {
    const pos = htmlOpen.index + htmlOpen.length;
    return {
      changed: true,
      html: text.slice(0, pos) + `<head>${tag}</head>` + text.slice(pos),
    };
  }
  return {
    changed: true,
    html: `${tag}\n${text}`,
  };
}

/**
 * Returns true if the HTML document contains any `<script>` element outside HTML comments.
 */
export function htmlHasScriptTag(html) {
  const withoutComments = String(html || "").replace(/<!--[\s\S]*?-->/g, "");
  return /<script\b/i.test(withoutComments);
}

/**
 * Removes all `<script>` elements outside HTML comments for the LNS-only tree when
 * `lns.excludeScripts` is enabled.
 */
export function stripScriptTags(html) {
  return String(html || "").replace(HTML_COMMENT_OR_SCRIPT_RE, (match) =>
    match.startsWith("<!--") ? match : "",
  );
}

async function statRegularFile(absPath) {
  try {
    const st = await lstat(absPath);
    if (st.isSymbolicLink()) return { exists: true, isFile: false, isSymlink: true };
    return { exists: true, isFile: st.isFile(), isSymlink: false };
  } catch (err) {
    if (err.code === "ENOENT") return { exists: false, isFile: false, isSymlink: false };
    throw err;
  }
}

async function locateIconCandidate(rawRef, { folderAbs, repoDir, allowRepoFallback = false }) {
  const trimmed = String(rawRef || "").trim();
  const clean = trimmed.split(/[?#]/)[0].trim();
  if (!clean) {
    return { ok: false, reason: "icon path is empty" };
  }
  if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(clean)) {
    return { ok: false, reason: `${clean} is not a local image file` };
  }

  const normalized = toPosix(clean).replace(/^\.\//, "");
  const inFolderRel = normalized.replace(/^\/+/, "");
  const folderCandidate = resolve(folderAbs, inFolderRel);
  const folderSafe = isInsideDir(folderAbs, folderCandidate);

  if (folderSafe) {
    const st = await statRegularFile(folderCandidate);
    if (st.isSymlink) {
      return { ok: false, reason: `${clean} is a symlink (replace with a regular image file)` };
    }
    if (st.isFile) {
      const siteHref = "/" + toPosix(relative(folderAbs, folderCandidate));
      const avatarArg = isInsideDir(repoDir, folderCandidate)
        ? toPosix(relative(repoDir, folderCandidate))
        : folderCandidate;
      return { ok: true, absPath: folderCandidate, siteHref, avatarArg, label: clean };
    }
  }

  if (allowRepoFallback) {
    const repoCandidate = resolve(repoDir, normalized.replace(/^\/+/, ""));
    if (isInsideDir(repoDir, repoCandidate)) {
      const st = await statRegularFile(repoCandidate);
      if (st.isSymlink) {
        return { ok: false, reason: `${clean} is a symlink (replace with a regular image file)` };
      }
      if (st.isFile) {
        const siteHref = isInsideDir(folderAbs, repoCandidate)
          ? "/" + toPosix(relative(folderAbs, repoCandidate))
          : null;
        const avatarArg = toPosix(relative(repoDir, repoCandidate));
        return { ok: true, absPath: repoCandidate, siteHref, avatarArg, label: clean };
      }
    }
  }

  return { ok: false, reason: `${clean} was not found` };
}

/**
 * Resolves and validates the site's icon for both https favicon injection and LNS `--avatar`:
 * - When `configuredIcon` is set in `lns.json`: validates strictly; any failure returns
 *   `{ ok: false, blocking: true, reason }` so publish stops before anything is sent.
 * - When `configuredIcon` is NOT set and `!noAvatar`: falls back to `<link rel="icon">` in root
 *   `index.html`, then `favicon.png` at root; if unusable, returns `{ ok: true, avatarArg: null, warning }`
 *   so publish continues without an avatar and explains why.
 * - When `noAvatar` is true: disables `--avatar` (preserving any existing on-chain avatar).
 */
export async function resolveSiteIcon({
  folderAbs,
  repoDir,
  configuredIcon = null,
  noAvatar = false,
}) {
  if (configuredIcon) {
    // Reject .svg/.ico by extension immediately even before checking disk, if needed,
    // or locate file first so missing-file errors are clear unless extension itself is refused.
    const ext = extname(configuredIcon.split(/[?#]/)[0]).toLowerCase();
    const located = await locateIconCandidate(configuredIcon, {
      folderAbs,
      repoDir,
      allowRepoFallback: true,
    });
    if (!located.ok) {
      if (ext === ".svg" || ext === ".svgz") {
        return {
          ok: false,
          blocking: true,
          source: "config",
          code: "refused-svg",
          reason: `${configuredIcon} is an SVG; .svg icons are refused because SVG can carry script: use a 64x64 PNG`,
        };
      }
      if (ext === ".ico" || ext === ".cur") {
        return {
          ok: false,
          blocking: true,
          source: "config",
          code: "refused-ico",
          reason: `${configuredIcon} is an ICO file; .ico icons are refused: use a 64x64 PNG`,
        };
      }
      return {
        ok: false,
        blocking: true,
        source: "config",
        code: "not-found",
        reason: `Configured icon ${located.reason}: provide a PNG, JPEG, GIF, or WebP up to 12 KB and 256x256`,
      };
    }

    const bytes = await readFile(located.absPath);
    const inspected = inspectIconBytes(bytes, configuredIcon);
    if (!inspected.ok) {
      return {
        ok: false,
        blocking: true,
        source: "config",
        code: inspected.code,
        reason: inspected.reason,
      };
    }

    return {
      ok: true,
      blocking: false,
      source: "config",
      absPath: located.absPath,
      siteHref: located.siteHref,
      injectFavicon: Boolean(located.siteHref),
      avatarArg: noAvatar ? null : located.avatarArg,
      avatarDisabled: Boolean(noAvatar),
      format: inspected.format,
      mime: inspected.mime,
      width: inspected.width,
      height: inspected.height,
      size: inspected.size,
      sha256: inspected.sha256,
      dataUrl: noAvatar ? null : inspected.dataUrl,
      warning: null,
    };
  }

  if (noAvatar) {
    return {
      ok: true,
      blocking: false,
      source: "disabled",
      absPath: null,
      siteHref: null,
      injectFavicon: false,
      avatarArg: null,
      avatarDisabled: true,
      format: null,
      mime: null,
      width: null,
      height: null,
      size: null,
      sha256: null,
      dataUrl: null,
      warning: null,
    };
  }

  // Fallback 1: `<link rel="icon">` in root index.html
  const rootIndexPath = join(folderAbs, "index.html");
  const rootIndexStat = await statRegularFile(rootIndexPath);
  if (rootIndexStat.isFile) {
    const html = await readFile(rootIndexPath, "utf-8");
    const hrefs = extractLinkIconHrefs(html);
    if (hrefs.length > 0) {
      let firstReason = null;
      for (const href of hrefs) {
        if (!href) {
          firstReason = firstReason || '<link rel="icon"> in index.html has an empty href';
          continue;
        }
        const located = await locateIconCandidate(href, {
          folderAbs,
          repoDir,
          allowRepoFallback: false,
        });
        if (!located.ok) {
          firstReason = firstReason || `${located.reason} (from <link rel="icon"> in index.html)`;
          continue;
        }
        const bytes = await readFile(located.absPath);
        const inspected = inspectIconBytes(bytes, href);
        if (inspected.ok) {
          return {
            ok: true,
            blocking: false,
            source: "index-link",
            absPath: located.absPath,
            siteHref: located.siteHref,
            injectFavicon: false,
            avatarArg: located.avatarArg,
            avatarDisabled: false,
            format: inspected.format,
            mime: inspected.mime,
            width: inspected.width,
            height: inspected.height,
            size: inspected.size,
            sha256: inspected.sha256,
            dataUrl: inspected.dataUrl,
            warning: null,
          };
        }
        firstReason = firstReason || inspected.reason;
      }
      return {
        ok: true,
        blocking: false,
        source: "fallback-unusable",
        absPath: null,
        siteHref: null,
        injectFavicon: false,
        avatarArg: null,
        avatarDisabled: false,
        format: null,
        mime: null,
        width: null,
        height: null,
        size: null,
        sha256: null,
        dataUrl: null,
        warning: `Publishing without an avatar: ${firstReason}`,
      };
    }
  }

  // Fallback 2: `favicon.png` at the site root
  const rootFaviconPath = join(folderAbs, "favicon.png");
  const rootFaviconStat = await statRegularFile(rootFaviconPath);
  if (rootFaviconStat.isFile) {
    const bytes = await readFile(rootFaviconPath);
    const inspected = inspectIconBytes(bytes, "favicon.png");
    if (inspected.ok) {
      const avatarArg = isInsideDir(repoDir, rootFaviconPath)
        ? toPosix(relative(repoDir, rootFaviconPath))
        : rootFaviconPath;
      return {
        ok: true,
        blocking: false,
        source: "favicon-png",
        absPath: rootFaviconPath,
        siteHref: "/favicon.png",
        injectFavicon: false,
        avatarArg,
        avatarDisabled: false,
        format: inspected.format,
        mime: inspected.mime,
        width: inspected.width,
        height: inspected.height,
        size: inspected.size,
        sha256: inspected.sha256,
        dataUrl: inspected.dataUrl,
        warning: null,
      };
    }
    return {
      ok: true,
      blocking: false,
      source: "fallback-unusable",
      absPath: null,
      siteHref: null,
      injectFavicon: false,
      avatarArg: null,
      avatarDisabled: false,
      format: null,
      mime: null,
      width: null,
      height: null,
      size: null,
      sha256: null,
      dataUrl: null,
      warning: `Publishing without an avatar: ${inspected.reason}`,
    };
  }

  return {
    ok: true,
    blocking: false,
    source: "none",
    absPath: null,
    siteHref: null,
    injectFavicon: false,
    avatarArg: null,
    avatarDisabled: false,
    format: null,
    mime: null,
    width: null,
    height: null,
    size: null,
    sha256: null,
    dataUrl: null,
    warning: null,
  };
}

/**
 * Adds `<link rel="icon" href="...">` to every non-excluded HTML page in `folderAbs`
 * that does not already have an icon link of its own.
 * Never modifies files when `dryRun: true`.
 */
export async function applyFaviconToSiteFolder(
  folderAbs,
  href,
  { isExcluded = null, dryRun = false } = {},
) {
  const updatedFiles = [];
  const skippedFiles = [];

  async function walk(relPath) {
    const absDir = relPath ? join(folderAbs, relPath) : folderAbs;
    const entries = await readdir(absDir, { withFileTypes: true });
    entries.sort((a, b) => cmpCodePoint(a.name, b.name));

    for (const entry of entries) {
      if (entry.name.startsWith(".")) continue;
      if (entry.isSymbolicLink()) continue;
      const childRel = relPath ? `${relPath}/${entry.name}` : entry.name;
      const isDir = entry.isDirectory();
      if (isExcluded && isExcluded(childRel, entry.name, isDir)) continue;

      if (isDir) {
        await walk(childRel);
      } else if (entry.isFile()) {
        const ext = extname(entry.name).toLowerCase();
        if (ext !== ".html" && ext !== ".htm") continue;
        const absFile = join(absDir, entry.name);
        const raw = await readFile(absFile, "utf-8");
        const res = injectFaviconLink(raw, href);
        if (res.changed) {
          if (!dryRun) {
            await writeFile(absFile, res.html, "utf-8");
          }
          updatedFiles.push("/" + childRel);
        } else {
          skippedFiles.push("/" + childRel);
        }
      }
    }
  }

  // Ensure folder exists
  const st = await stat(folderAbs);
  if (st.isDirectory()) {
    await walk("");
  }

  return {
    href,
    dryRun,
    updatedFiles,
    skippedFiles,
  };
}
