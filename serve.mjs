#!/usr/bin/env node
// Live HTTPS subdomain gateway origin server (`https://<name>.<GATEWAY_DOMAIN>`).
// Zero npm dependencies, Node 24+ built-ins only.
//
// Enforces:
// - Host -> bare LNS label validation (rejects apex, reserved labels, Punycode xn--*, multi-level)
// - Hot-reloaded blocklist (451 Unavailable For Legal Reasons, by name before Argon2id and by SHA-256)
// - Flood survival (known-names index bypassing Argon2id, bounded negative LRU, Argon2id semaphore + queue, token bucket)
// - Default-on with owner `gateway=off` opt-out; `X-Robots-Tag: noindex, nofollow` unless `gateway.index=on`
// - Cryptographic SHA-256 verification of every root, folder list, and file blob before sending a byte
// - Full HTML/CSS/SVG sanitization (LNS static profile parity) and strict headers (CSP + sandbox, nosniff, no Set-Cookie ever)
// - Size caps (`GATEWAY_MAX_INLINE` / `GATEWAY_MAX_DOWNLOAD`), cache headers, and tiny (< 1 KB) error/busy pages

import { createHash, timingSafeEqual } from "node:crypto";
import { realpathSync } from "node:fs";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { homedir } from "node:os";
import http from "node:http";
import { basename, extname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { Blocklist } from "./blocklist.mjs";
import {
  assertSupportedNode,
  configureDeriveCache,
  deriveName,
  encodePathSegment,
  isValidName,
  normalizeSitePath,
  resolveNameWithDerived,
  resolveOnChainPageWithDerived,
  sha256Hex,
} from "./derive.mjs";
import { FloodBusyError, FloodGuard, LruCache, SingleFlight } from "./flood.mjs";
import { loadGatewayConfig } from "./gateway-config.mjs";
import { fetchLezChunkFile, lezChunkCidFromHash, lezChunkHashFromCid } from "./lezchunk.mjs";
import {
  isBinaryDownloadPath,
  isLinksContentType,
  isLinksListText,
  MAX_LINKS_DEPTH,
  MAX_ONCHAIN_LINKS_BYTES,
  parseLinksList,
  resolveLinksSync,
  resolveLinksTree,
} from "./links.mjs";
import { purgeGatewayHost } from "./purge.mjs";
import { parseGatewayHost } from "./reserved.mjs";
import {
  escapeHtml,
  extractCandidatePdfIframePaths,
  GATEWAY_HTTP_CSP,
  GATEWAY_PDF_HOST_HTTP_CSP,
  REFUSED_ACTIVE_EXTENSIONS,
  REFUSED_ACTIVE_MIMES,
  sanitizeCss,
  sanitizeHtmlWithMeta,
  SANITIZER_REVISION,
  sanitizeSvg,
} from "./sanitize.mjs";
import {
  bareMimeType,
  mimeForPath,
  sniffContentType,
  StorageClient,
  tryParseManifest,
} from "./storage.mjs";

export const MAX_ONCHAIN_PAGE_BYTES = 80 * 1024;
export const MAX_LINKS_OR_MANIFEST_BYTES = 2 * 1024 * 1024;
export const PERMISSIONS_POLICY =
  "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";
export const ASSET_HTTP_CSP = "default-src 'none'; frame-ancestors 'none'; sandbox";
export const SVG_HTTP_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; frame-ancestors 'none'; sandbox";
export const PDF_INLINE_HTTP_CSP = "default-src 'none'; frame-ancestors 'self'";

export const CACHE_CONTROL_IMMUTABLE = "public, max-age=31536000, immutable";
export const CACHE_CONTROL_SHORT = "public, max-age=60, s-maxage=120, stale-while-revalidate=300, stale-if-error=86400";
// Short: a name that gets a site (or a file on LEZ) shows within seconds, while a flood still hits the CDN.
export const CACHE_CONTROL_NOT_FOUND = "public, max-age=10, s-maxage=10";
export const CACHE_CONTROL_BLOCKED = "public, max-age=300, s-maxage=3600";
export const CACHE_CONTROL_NO_STORE = "no-store";

const SHA256_RE = /^[0-9a-f]{64}$/i;
// Lowercase hex only: every other spelling of the same asset would be a separate (uncached) CDN key.
const IMM_PATH_RE = /^\/_imm\/([0-9a-f]{64})\/([^/]+)$/;
const CTRL_RE = /[\x00-\x1f\x7f-\x9f]/;
const MAX_IMM_ENTRIES_PER_SITE = 20_000;
// `GET /.lns/raw/<cid>`: the unmodified stored bytes of one blob in the name's current tree (RAW-ROUTE in GATEWAY.md).
const RAW_PREFIX = "/.lns/";
const RAW_PATH_RE = /^\/\.lns\/raw\/([A-Za-z0-9]{8,128})$/;
export const RAW_HTTP_CSP = "sandbox; default-src 'none'";
const MAX_RAW_INDEX_ENTRIES = 20_000;
const MAX_RAW_INDEX_FOLDERS = 2_000;
const MAX_RAW_SERVED_PER_SITE = 20_000;

/**
 * The only Content-Types the gateway ever sends for site files, chosen by file extension alone (never by a manifest
 * entry, a Storage header or sniffing). HTML, CSS and SVG always go through the sanitizers. Anything else, including
 * every XML/XHTML/PDF-ish type a browser might render or run, is sent as an `application/octet-stream` attachment.
 */
const SERVED_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".avif": "image/avif",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/plain; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  // Scripts never run on gateway pages (script-src 'none'); serve their source as text so they are no script gadget.
  ".js": "text/plain; charset=utf-8",
  ".mjs": "text/plain; charset=utf-8",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".otf": "font/otf",
  ".mp3": "audio/mpeg",
  ".ogg": "audio/ogg",
  ".wav": "audio/wav",
  ".mp4": "video/mp4",
  ".webm": "video/webm",
  // WebVTT captions for <track>: plain text, never rendered as a document (nosniff), CORS like other media.
  ".vtt": "text/vtt; charset=utf-8",
});

// Only subresource asset types needed by sandboxed pages (CSS, images, fonts, media) get `ACAO: *`.
const CORS_ASSET_EXTENSIONS = new Set([
  ".css",
  ".svg",
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".avif",
  ".ico",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".mp3",
  ".ogg",
  ".wav",
  ".mp4",
  ".webm",
  ".vtt",
]);

// Audio/video files may be as large as the download cap (they are streamed with Range), not the inline cap.
const MEDIA_EXTENSIONS = new Set([".mp4", ".webm", ".mp3", ".ogg", ".wav"]);

/** True for audio/video site paths (.mp4/.webm/.mp3/.ogg/.wav). */
export function isMediaPath(sitePath) {
  const clean = String(sitePath || "").split(/[?#]/)[0];
  return MEDIA_EXTENSIONS.has(extname(clean).toLowerCase());
}

/** Size cap for a site path: the download cap for binary downloads and media, the inline cap for everything else. */
export function maxBytesForSitePath(sitePath, { maxInlineBytes, maxDownloadBytes }) {
  return isBinaryDownloadPath(sitePath) || isMediaPath(sitePath) ? maxDownloadBytes : maxInlineBytes;
}

/**
 * Parses a Range header against a body of `size` bytes (RFC 9110 §14).
 * Returns null when the header should be ignored (absent, another unit, or several ranges: the whole body is sent),
 * `{ unsatisfiable: true }` for a malformed or out-of-range `bytes=` range (416), else `{ start, end }` (inclusive).
 */
export function parseByteRange(header, size) {
  if (header === undefined || header === null) return null;
  const m = /^\s*bytes\s*=\s*(.*?)\s*$/i.exec(String(header));
  if (!m) return null;
  const spec = m[1];
  if (spec.includes(",")) return null;
  const r = /^(\d*)\s*-\s*(\d*)$/.exec(spec);
  if (!r || (r[1] === "" && r[2] === "")) return { unsatisfiable: true };
  if (r[1] === "") {
    const suffix = Number(r[2]);
    if (!(suffix > 0) || size <= 0) return { unsatisfiable: true };
    return { start: Math.max(0, size - suffix), end: size - 1 };
  }
  const start = Number(r[1]);
  if (!Number.isSafeInteger(start) || start >= size) return { unsatisfiable: true };
  if (r[2] === "") return { start, end: size - 1 };
  const last = Number(r[2]);
  if (last < start) return { unsatisfiable: true };
  return { start, end: Math.min(last, size - 1) };
}

/**
 * Sends already-verified bytes, honouring a single byte Range (206 / 416) and If-Range (strong ETag only).
 * Callers must have checked the WHOLE body against its pinned SHA-256 first; ranges are cut from that verified copy.
 */
function sendBytesWithRanges(req, res, bytes, etag) {
  const body = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  const size = body.length;
  res.setHeader("Accept-Ranges", "bytes");
  let range = parseByteRange(req.headers?.range, size);
  const ifRange = req.headers?.["if-range"];
  if (range && ifRange !== undefined && (String(ifRange).trim() !== etag || String(etag).startsWith("W/"))) range = null;
  if (range && range.unsatisfiable) {
    res.statusCode = 416;
    res.setHeader("Cache-Control", CACHE_CONTROL_NO_STORE);
    res.setHeader("Content-Range", `bytes */${size}`);
    res.setHeader("Content-Length", "0");
    res.end();
    return;
  }
  let out = body;
  if (range) {
    out = body.subarray(range.start, range.end + 1);
    res.statusCode = 206;
    res.setHeader("Content-Range", `bytes ${range.start}-${range.end}/${size}`);
  } else {
    res.statusCode = 200;
  }
  res.setHeader("Content-Length", String(out.length));
  if (req.method === "HEAD") res.end();
  else res.end(out);
}

/** Content-Type, sanitizer kind, download flag, and CORS flag for a site path, from its extension only. */
export function servedTypeForPath(sitePath) {
  const ext = extname(String(sitePath || "")).toLowerCase();
  const known = Object.prototype.hasOwnProperty.call(SERVED_TYPES, ext) ? SERVED_TYPES[ext] : null;
  const contentType = known || "application/octet-stream";
  let kind = "binary";
  if (ext === ".html" || ext === ".htm") kind = "html";
  else if (ext === ".css") kind = "css";
  else if (ext === ".svg") kind = "svg";
  const isScriptSource = ext === ".js" || ext === ".mjs";
  return {
    contentType,
    kind,
    download: !known || isScriptSource || isBinaryDownloadPath(sitePath),
    allowCors: CORS_ASSET_EXTENSIONS.has(ext),
  };
}

/** True when the raw request path (no query) is in canonical form: no `.`/`..`/empty segments, no %2F, exact encoding. */
export function isCanonicalRequestPath(rawPath) {
  const p = String(rawPath || "");
  if (!p.startsWith("/")) return false;
  const segs = p.split("/");
  for (let k = 1; k < segs.length; k += 1) {
    const seg = segs[k];
    if (seg === "") {
      if (k === segs.length - 1) continue; // trailing slash
      return false;
    }
    let decoded;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return false;
    }
    if (decoded === "." || decoded === ".." || decoded.includes("/")) return false;
    if (encodePathSegment(decoded) !== seg) return false;
  }
  return true;
}

/**
 * Bounded concurrency for Logos Storage downloads: at most `maxGlobal` at once and `maxPerSite` per site, with small
 * wait queues. A request that cannot even queue gets a 503 instead of piling more work onto the Storage node.
 *
 * Fairness: one site may hold at most a quarter of the slots by default (2 of 8) and 1/16 of the queue (16 of 256),
 * so a few hostile sites cannot occupy everything, and the queue drains round-robin: a freed slot goes to the
 * waiting site that least recently started a download, never back to the head of one site's backlog.
 */
export class DownloadLimiter {
  constructor({ maxGlobal = 8, maxPerSite = 2, queueGlobal = 256, queuePerSite = 16 } = {}) {
    this.maxGlobal = maxGlobal;
    this.maxPerSite = maxPerSite;
    this.queueGlobal = queueGlobal;
    this.queuePerSite = queuePerSite;
    this.active = 0;
    this.queued = 0;
    this._activeBySite = new Map();
    this._queues = new Map(); // site -> FIFO of waiting items
    this._lastStart = new Map(); // site -> sequence number of its most recent start (only for busy sites)
    this._seq = 0;
  }

  _canRun(site) {
    return this.active < this.maxGlobal && (this._activeBySite.get(site) || 0) < this.maxPerSite;
  }

  _take(site) {
    this.active += 1;
    this._activeBySite.set(site, (this._activeBySite.get(site) || 0) + 1);
    this._seq += 1;
    this._lastStart.set(site, this._seq);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active -= 1;
      const left = (this._activeBySite.get(site) || 1) - 1;
      if (left <= 0) this._activeBySite.delete(site);
      else this._activeBySite.set(site, left);
      this._forgetIfIdle(site);
      this._drain();
    };
  }

  _forgetIfIdle(site) {
    if (!this._activeBySite.has(site) && !this._queues.has(site)) this._lastStart.delete(site);
  }

  _drain() {
    while (this.active < this.maxGlobal && this.queued > 0) {
      // Pick the runnable waiting site that least recently started a download (ties: the one queued first).
      let best = null;
      let bestStart = Infinity;
      for (const site of this._queues.keys()) {
        if (!this._canRun(site)) continue;
        const started = this._lastStart.get(site) ?? 0;
        if (started < bestStart) {
          best = site;
          bestStart = started;
        }
      }
      if (best === null) return;
      const item = this._removeQueued(best, 0);
      item.cleanup();
      item.resolve(this._take(best));
    }
  }

  _removeQueued(site, index) {
    const q = this._queues.get(site);
    const [item] = q.splice(index, 1);
    if (q.length === 0) this._queues.delete(site);
    this.queued -= 1;
    return item;
  }

  /** Resolves to a `release()` function, or throws a 503 GatewayError when both the slots and the queue are full. */
  acquire(site, signal = null) {
    if (signal?.aborted) return Promise.reject(signal.reason);
    if (this.queued === 0 && this._canRun(site)) return Promise.resolve(this._take(site));
    const siteQueue = this._queues.get(site);
    if (this.queued >= this.queueGlobal || (siteQueue ? siteQueue.length : 0) >= this.queuePerSite) {
      // Something may be runnable right now even though others wait (e.g. their sites are at the per-site cap).
      if (this._canRun(site)) return Promise.resolve(this._take(site));
      return Promise.reject(
        new GatewayError(503, "Gateway busy", "Too many files are being fetched right now. Please retry shortly.", {
          code: "GATEWAY_STORAGE_BUSY",
          cacheControl: CACHE_CONTROL_NO_STORE,
          retryAfter: 2,
        }),
      );
    }
    const promise = new Promise((resolve, reject) => {
      const item = { site, resolve, reject, cleanup: () => {} };
      if (signal) {
        const onAbort = () => {
          const q = this._queues.get(site);
          const idx = q ? q.indexOf(item) : -1;
          if (idx !== -1) {
            this._removeQueued(site, idx);
            this._forgetIfIdle(site);
          }
          reject(signal.reason);
        };
        signal.addEventListener("abort", onAbort, { once: true });
        item.cleanup = () => signal.removeEventListener("abort", onAbort);
      }
      if (siteQueue) siteQueue.push(item);
      else this._queues.set(site, [item]);
      this.queued += 1;
    });
    // Another site may be waiting only on the per-site cap; this one could still run at once.
    this._drain();
    return promise;
  }
}

class ClientGoneError extends Error {
  constructor() {
    super("client disconnected");
    this.name = "AbortError";
    this.clientGone = true;
  }
}

class GatewayError extends Error {
  constructor(status, title, message, { code = "GATEWAY_ERROR", cacheControl = CACHE_CONTROL_NO_STORE, retryAfter = null } = {}) {
    super(message);
    this.status = status;
    this.title = title;
    this.code = code;
    this.cacheControl = cacheControl;
    this.retryAfter = retryAfter;
  }
}

/**
 * Byte-bounded (and optionally entry-bounded) LRU cache used for blobs, parsed folder lists, and sanitized renders.
 */
export class ByteBoundedLruCache {
  constructor({ maxBytes = 64 * 1024 * 1024, maxEntries = Infinity, sizeOf = (v) => v?.bytes?.length ?? 0 } = {}) {
    this.maxBytes = Math.max(0, Number(maxBytes) || 0);
    this.maxEntries = maxEntries === Infinity ? Infinity : Math.max(1, Number(maxEntries) || 1);
    this.sizeOf = typeof sizeOf === "function" ? sizeOf : () => 0;
    this.totalBytes = 0;
    this.hits = 0;
    this.misses = 0;
    this._map = new Map();
  }

  get size() {
    return this._map.size;
  }

  get(key) {
    const entry = this._map.get(key);
    if (!entry) {
      this.misses += 1;
      return undefined;
    }
    this.hits += 1;
    this._map.delete(key);
    this._map.set(key, entry);
    return entry.value;
  }

  set(key, value) {
    if (this.maxBytes <= 0 || value === undefined || value === null) return;
    const size = Math.max(0, Number(this.sizeOf(value)) || 0);
    if (size > this.maxBytes) return;
    const existing = this._map.get(key);
    if (existing) {
      this.totalBytes -= existing.size;
      this._map.delete(key);
    }
    while ((this.totalBytes + size > this.maxBytes || this._map.size >= this.maxEntries) && this._map.size > 0) {
      const oldestKey = this._map.keys().next().value;
      const oldest = this._map.get(oldestKey);
      this._map.delete(oldestKey);
      this.totalBytes -= oldest.size;
    }
    this._map.set(key, { value, size });
    this.totalBytes += size;
  }

  delete(key) {
    const existing = this._map.get(key);
    if (!existing) return false;
    this.totalBytes -= existing.size;
    return this._map.delete(key);
  }

  deleteByPrefix(prefix) {
    for (const key of Array.from(this._map.keys())) {
      if (typeof key === "string" && key.startsWith(prefix)) {
        this.delete(key);
      }
    }
  }

  clear() {
    this._map.clear();
    this.totalBytes = 0;
  }
}

function estimateFolderRecordBytes(rec) {
  const raw = Number.isInteger(rec?.byteLength) && rec.byteLength > 0 ? rec.byteLength : 0;
  const count = Array.isArray(rec?.list?.entries) ? rec.list.entries.length : 0;
  // Account for both raw text size and parsed V8 entry/map overhead (~256 B per entry).
  return Math.max(raw, count * 256, 256);
}

function isLoopbackHostHeader(hostHeader) {
  const raw = Array.isArray(hostHeader) ? hostHeader[0] : hostHeader;
  const s = String(raw ?? "").trim().toLowerCase();
  if (!s) return false;
  return /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/.test(s);
}

function isLoopbackRemoteAddress(addr) {
  // Fail closed: no known peer address (no socket, or a socket that already went away) is not loopback.
  if (!addr) return false;
  const s = String(addr).trim().toLowerCase();
  return s === "127.0.0.1" || s === "::1" || s === "::ffff:127.0.0.1";
}

function tokensEqual(a, b) {
  const ha = createHash("sha256").update(String(a)).digest();
  const hb = createHash("sha256").update(String(b)).digest();
  return timingSafeEqual(ha, hb);
}

async function readRequestBodyCapped(req, maxBytes = 4096) {
  if (typeof req.body === "string") {
    const buf = Buffer.from(req.body, "utf-8");
    if (buf.length > maxBytes) throw new Error("request body too large");
    return buf;
  }
  if (Buffer.isBuffer(req.body) || req.body instanceof Uint8Array) {
    if (req.body.length > maxBytes) throw new Error("request body too large");
    return Buffer.from(req.body);
  }
  if (typeof req[Symbol.asyncIterator] === "function") {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += b.length;
      if (total > maxBytes) throw new Error("request body too large");
      chunks.push(b);
    }
    return Buffer.concat(chunks);
  }
  return Buffer.alloc(0);
}

function escapeAttr(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function appendNameToAbuseUrl(abuseUrl, name) {
  const base = String(abuseUrl || "").trim();
  if (!base) return "";
  if (!name) return base;
  const sep = base.includes("?") ? "&" : "?";
  return `${base}${sep}name=${encodeURIComponent(name)}`;
}

/**
 * Builds a tiny (< 1 KB) HTML error, busy, or removed page with the configured abuse report link.
 */
export function buildStatusPage({ status, title, message, abuseUrl, name = "" }) {
  const safeTitle = escapeHtml(title);
  const safeMessage = escapeHtml(message);
  const reportHref = appendNameToAbuseUrl(abuseUrl, name);
  const reportPart = reportHref
    ? `<p><a href="${escapeAttr(reportHref)}" rel="noopener noreferrer">Report abuse</a></p>`
    : "";
  return (
    `<!doctype html><meta charset="utf-8"><title>${status} ${safeTitle}</title>` +
    `<style>body{font:15px/1.4 sans-serif;max-width:480px;margin:48px auto;padding:0 16px}</style>` +
    `<h1>${safeTitle}</h1><p>${safeMessage}</p>${reportPart}`
  );
}

// The same bytes for every name: the page never shows or depends on the name asked for.
export const NO_SITE_PAGE_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>No site here · LNS web</title>
<style>
:root{--bg:#fbfaf7;--surface:#fff;--ink:#1c2230;--muted:#5a6373;--line:#e2ded5;--soft:#f3f1ec;--accent:#1d5bbf;--code-bg:#eeebe4}
@media (prefers-color-scheme:dark){:root{--bg:#13151a;--surface:#191c22;--ink:#e4e7ec;--muted:#9aa3b1;--line:#2b3039;--soft:#1b1f26;--accent:#84b2ff;--code-bg:#222731}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:640px;margin:0 auto;padding:56px 20px 64px}
.code{font:600 13px/1 ui-monospace,"SF Mono",Menlo,Consolas,monospace;letter-spacing:.08em;color:var(--muted);text-transform:uppercase}
h1{font-size:30px;line-height:1.25;margin:10px 0 12px}
h2{font-size:19px;margin:36px 0 10px}
p,li{color:var(--ink)}
.lead{font-size:18px;color:var(--muted);margin:0 0 24px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:18px 0}
ul,ol{padding-left:22px;margin:8px 0}
li{margin:6px 0}
a{color:var(--accent);text-underline-offset:3px}
a:focus-visible{outline:3px solid var(--accent);outline-offset:2px;border-radius:3px}
code{font:14px ui-monospace,"SF Mono",Menlo,Consolas,monospace;background:var(--code-bg);padding:1px 5px;border-radius:4px}
.btns{display:flex;flex-wrap:wrap;gap:10px;margin:20px 0 4px}
.btn{display:inline-block;padding:10px 16px;border-radius:8px;border:1px solid var(--line);background:var(--soft);text-decoration:none;font-weight:600;min-height:44px}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--bg)}
footer{margin-top:40px;color:var(--muted);font-size:14px;border-top:1px solid var(--line);padding-top:16px}
</style></head>
<body><main>
<p class="code">404 · No site</p>
<h1>There's no site here</h1>
<p class="lead">Nothing is published at this address on LNS web.</p>

<div class="card">
<h2 style="margin-top:0">Looking for a page that's not here?</h2>
<ul>
<li>Check the address for a typo. Names are lower case.</li>
<li>The site may not be published yet, or its owner may have taken it down or turned the HTTPS gateway off.</li>
<li>If someone sent you this link, ask them for the right one.</li>
</ul>
</div>

<h2>What is LNS web?</h2>
<p>LNS names are names on the Logos network, like <code>alice</code>. A name's holder can publish a small website for it. You open it in the Names Browser as <code>lns://alice</code>, or in any web browser at <code>alice.lnsweb.online</code>. The files live in Logos Storage, and the name record on chain says which files belong to the site, so the Names Browser can check every file before showing it.</p>
<div class="btns">
<a class="btn primary" href="https://nameswallet.app/">Get a name</a>
<a class="btn" href="https://web.lnsweb.online/">Read how LNS web works</a>
<a class="btn" href="https://web.lnsweb.online/publishing/">Publish a site</a>
</div>

<h2>You hold this name and published a site?</h2>
<ol>
<li><strong>Give it a few minutes.</strong> This gateway remembers a "no site" answer for up to 5 minutes. Reload after that.</li>
<li><strong>Check the publish finished.</strong> If any step of <code>lns publish</code> failed, its message says how to finish. Running it again is always safe: unchanged files are reused, not uploaded again.</li>
<li><strong>Check the gateway isn't turned off.</strong> If your profile has <code>gateway=off</code>, this gateway shows this page on purpose. Remove that entry from your profile.</li>
<li><strong>Open it in the Names Browser</strong> as <code>lns://&lt;name&gt;</code>. If it loads there but not here, the gateway hasn't caught up yet, or the gateway can't serve one of its files.</li>
</ol>
<p>Step by step: <a href="https://web.lnsweb.online/publishing/">Publishing (§9)</a> and <a href="https://web.lnsweb.online/gateway/">the HTTPS gateway (§8)</a>.</p>

<footer>This page looks the same for every name, so it never tells anyone whether a name exists or what its holder chose. <a href="https://web.lnsweb.online/privacy/">Why</a>.</footer>
</main></body></html>
`;

const NO_SITE_PAGE_BYTES = Buffer.from(NO_SITE_PAGE_HTML, "utf-8");

// One identical reply for "not registered", "registered but no site" and "gateway=off", so the
// gateway never reveals whether an LNS name exists or what its holder chose (Jef, 2026-11-27:
// "if you go to lns://jef and there's no webpage then nothing should show"). Styled 404 that
// explains LNS web and helps holders who just published (Jef, 2026-11-28).
function sendNoSitePage(req, res) {
  applySecurityHeaders(res, { allowIndex: false, csp: GATEWAY_HTTP_CSP, allowCors: false });
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", CACHE_CONTROL_NOT_FOUND);
  res.setHeader("Content-Length", String(NO_SITE_PAGE_BYTES.length));
  res.statusCode = 404;
  if (req.method === "HEAD") {
    res.end();
  } else {
    res.end(NO_SITE_PAGE_BYTES);
  }
}

function applySecurityHeaders(
  res,
  { allowIndex = false, csp = GATEWAY_HTTP_CSP, allowCors = false, frameOptions = "DENY" } = {},
) {
  res.setHeader("Content-Security-Policy", csp);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", frameOptions);
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Permissions-Policy", PERMISSIONS_POLICY);
  if (!allowIndex) {
    res.setHeader("X-Robots-Tag", "noindex, nofollow");
  }
  if (allowCors) {
    res.setHeader("Access-Control-Allow-Origin", "*");
  }
}

function sendStatusPage(req, res, { status, title, message, cacheControl, retryAfter = null, abuseUrl, name = "", allowHeader = null }) {
  applySecurityHeaders(res, { allowIndex: false, csp: GATEWAY_HTTP_CSP, allowCors: false });
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", cacheControl);
  if (retryAfter !== null && retryAfter !== undefined) {
    res.setHeader("Retry-After", String(retryAfter));
  }
  if (allowHeader) {
    res.setHeader("Allow", allowHeader);
  }
  const body = Buffer.from(buildStatusPage({ status, title, message, abuseUrl, name }), "utf-8");
  res.setHeader("Content-Length", String(body.length));
  res.statusCode = status;
  if (req.method === "HEAD") {
    res.end();
  } else {
    res.end(body);
  }
}

function isTimeoutError(err) {
  if (!err) return false;
  if (err.name === "TimeoutError" || err.name === "AbortError") return true;
  return /timed?\s*out|aborted|timeout/i.test(String(err.message || ""));
}

function isSizeLimitError(err) {
  return Boolean(err && /exceeds limit/i.test(String(err.message || "")));
}

function assertNotRefusedActiveAsset(sitePath, contentType) {
  const ext = extname(String(sitePath || "")).toLowerCase();
  const bare = bareMimeType(contentType);
  if (REFUSED_ACTIVE_EXTENSIONS.has(ext) || REFUSED_ACTIVE_MIMES.has(bare)) {
    throw new GatewayError(
      415,
      "Unsupported file type",
      "Active XML and compressed SVG files are not served by this gateway.",
      { code: "GATEWAY_REFUSED_TYPE", cacheControl: CACHE_CONTROL_NOT_FOUND },
    );
  }
}

function wrapPlainTextAsHtml(name, text) {
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>lns://${escapeHtml(name)}</title>` +
    `<style>body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;margin:0;padding:24px;background:#fff;color:#111}pre{white-space:pre-wrap;word-break:break-word}</style>` +
    `</head><body><pre>${escapeHtml(text)}</pre></body></html>`
  );
}

function safeDispositionFilename(sitePath) {
  const base = basename(String(sitePath || "download"));
  const clean = base.replace(/[^\x20-\x7e]|["\\;]/g, "_").trim();
  return clean || "download";
}

function safeLezDispositionFilename(rawFilename, fallbackExt) {
  const fallback = `file${fallbackExt || ".bin"}`;
  const raw = String(rawFilename || "").trim();
  if (!raw) return fallback;
  const base = basename(raw.replace(/\\/g, "/"));
  if (!base || base === "." || base === ".." || base.startsWith(".")) return fallback;
  const clean = base.replace(/[^\x20-\x7e]|["\\;/]/g, "_").trim();
  if (!clean || clean === "." || clean === ".." || clean.startsWith(".")) return fallback;
  if (fallbackExt === ".pdf" && !/\.pdf$/i.test(clean)) {
    return `${clean}.pdf`;
  }
  return clean;
}

// A host page's PDF frame asks for `<file>.pdf?lns-view=inline` (the sanitizer writes that src). That URL always
// answers inline and the plain `.pdf` URL always answers as an attachment, so each URL has exactly one answer and
// a CDN cache (which ignores `Vary`) can never hand one variant to the other request.
export const PDF_INLINE_QUERY = "lns-view=inline";
function isInlinePdfRequest(req) {
  const raw = String(req?.url || "").split("#")[0];
  const q = raw.indexOf("?");
  return q !== -1 && raw.slice(q + 1) === PDF_INLINE_QUERY;
}

function safeDecodeRequestPath(rawUrl) {
  const raw = String(rawUrl || "/");
  const withoutFrag = raw.split("#")[0];
  const pathOnly = withoutFrag.split("?")[0] || "/";
  let decoded;
  try {
    decoded = decodeURIComponent(pathOnly);
  } catch {
    return null;
  }
  if (CTRL_RE.test(decoded)) return null;
  if (!decoded.startsWith("/")) decoded = `/${decoded}`;
  return decoded;
}

function ifNoneMatchMatches(reqHeader, etag) {
  if (!reqHeader || !etag) return false;
  const raw = String(reqHeader).trim();
  if (raw === "*") return true;
  return raw
    .split(",")
    .map((part) => part.trim().replace(/^W\//, ""))
    .includes(etag);
}

/**
 * Creates the live subdomain gateway request handler (zero network when fake fetchImpl/storage are injected).
 */
export function createGatewayHandler({
  env = process.env,
  configOverrides = {},
  fetchImpl = fetch,
  storage = null,
  deriveFn = null,
  now = () => Date.now(),
  blocklistRecheckMs = 1000,
  blocklistEnoentGraceMs = 10_000,
  blocklistLogError = undefined,
  floodLogError = undefined,
  adminToken = undefined,
  nodeVersion = process.versions.node,
  cryptoMod = undefined,
} = {}) {
  const config = loadGatewayConfig(env, configOverrides);

  if (!deriveFn) {
    if (cryptoMod === undefined) {
      assertSupportedNode(nodeVersion);
    } else {
      assertSupportedNode(nodeVersion, cryptoMod);
    }
  }

  configureDeriveCache({ maxEntries: config.deriveCacheMax });

  const storageClient =
    storage ||
    new StorageClient(config.storageApi, {
      fetchImpl,
      timeoutMs: config.storageNetworkTimeoutMs,
      localTimeoutMs: config.storageLocalTimeoutMs,
      networkTimeoutMs: config.storageNetworkTimeoutMs,
      localFirst: true,
    });

  const flood = new FloodGuard({
    argon2Concurrency: config.argon2Concurrency,
    argon2QueueMax: config.argon2QueueMax,
    unknownRpcRate: config.unknownRpcRate,
    unknownRpcBurst: config.unknownRpcBurst,
    negativeCacheMax: config.negativeCacheMax,
    negativeCacheTtlMs: config.negativeCacheTtlMs,
    knownNamesPath: config.knownNamesPath,
    now,
    ...(floodLogError ? { logError: floodLogError } : {}),
  });

  const siteCache = new LruCache(4096);
  const folderCache = new ByteBoundedLruCache({
    maxBytes: config.folderCacheMaxBytes,
    maxEntries: config.folderCacheMax,
    sizeOf: estimateFolderRecordBytes,
  });
  const blobCache = new ByteBoundedLruCache({
    maxBytes: config.blobCacheMaxBytes,
    sizeOf: (entry) => Math.max(entry?.bytes?.length ?? 0, 256),
  });
  // Entry-capped, and every entry counts at least 256 bytes: Map/key overhead is real even for an empty render, and
  // a site can expose any number of distinct paths to one empty file.
  const renderCache = new ByteBoundedLruCache({
    maxBytes: config.renderCacheMaxBytes,
    maxEntries: config.renderCacheMaxEntries,
    sizeOf: (entry) => Math.max(entry?.bytes?.length ?? entry?.length ?? 0, 256),
  });
  const pendingPurges = new Set();

  function deleteRenderCacheForSite(siteName) {
    renderCache.deleteByPrefix(`html:${siteName}:`);
    renderCache.deleteByPrefix(`css:${siteName}:`);
    renderCache.deleteByPrefix(`svg:${siteName}:`);
  }

  /** Makes a cached site re-resolve on its next request, but keeps its `/_imm/` entries so they get the grace window. */
  function expireSiteEntry(entry) {
    if (!entry) return;
    entry.fetchedAt = -Infinity;
    // An on-chain page root has its own TTL; a CID root is re-checked against the fresh record anyway.
    if (entry.rootState && entry.rootState.source === "chain") entry.rootState.fetchedAt = -Infinity;
  }

  /**
   * Drops cached state for one site (or all sites with no name). `soft: true` (the publish / `POST /_admin/invalidate`
   * path) only expires the cached record so old `/_imm/` assets keep their grace window; the default hard clear is
   * for takedowns, which must forget everything at once.
   */
  function clearSiteCache(siteName = null, { soft = false } = {}) {
    if (typeof siteName === "string" && siteName.trim()) {
      const clean = siteName.trim().toLowerCase();
      if (soft) expireSiteEntry(siteCache.peek(clean));
      else siteCache.delete(clean);
      flood.negativeCache.delete(clean);
      deleteRenderCacheForSite(clean);
      return;
    }
    if (soft) {
      for (const entry of siteCache.values()) expireSiteEntry(entry);
    } else {
      siteCache.clear();
    }
    renderCache.clear();
    // Names registered since they were looked up must not keep answering a cached 404.
    flood.negativeCache.clear();
  }

  function trackPurge(promise) {
    pendingPurges.add(promise);
    promise.finally(() => pendingPurges.delete(promise));
    return promise;
  }

  function handleBlocklistChange({ addedNames = [], addedHashes = [] } = {}) {
    const blockedNameSet = new Set(addedNames);
    const blockedHashSet = new Set(addedHashes);
    if (blockedNameSet.size === 0 && blockedHashSet.size === 0) return;

    const purgeMap = new Map();
    const addPurgePath = (hostName, p) => {
      let set = purgeMap.get(hostName);
      if (!set) {
        set = new Set();
        purgeMap.set(hostName, set);
      }
      set.add(p);
    };

    for (const h of blockedHashSet) {
      blobCache.delete(h);
      folderCache.delete(h);
    }
    if (blockedHashSet.size > 0) {
      renderCache.clear();
    }

    for (const siteEntry of siteCache.values()) {
      const sName = siteEntry.name;
      const rootSha = siteEntry.rootState?.rootSha256 || "";
      const siteBlocked = blockedNameSet.has(sName) || (rootSha && blockedHashSet.has(rootSha));
      if (siteBlocked) {
        addPurgePath(sName, "/");
        if (siteEntry.rawServed) {
          for (const cid of siteEntry.rawServed.keys()) addPurgePath(sName, `/.lns/raw/${cid}`);
        }
        if (siteEntry.immEntries) {
          for (const [sha, info] of siteEntry.immEntries.entries()) {
            addPurgePath(sName, `/_imm/${sha}/${encodePathSegment(basename(info.sitePath))}`);
            if (info.sitePath) addPurgePath(sName, info.sitePath);
          }
        }
        clearSiteCache(sName);
        continue;
      }
      if (blockedHashSet.size > 0 && siteEntry.rawServed) {
        for (const [cid, info] of siteEntry.rawServed.entries()) {
          const hitFolder = Array.isArray(info.folderSha256s) && info.folderSha256s.some((fs) => blockedHashSet.has(fs));
          if (blockedHashSet.has(info.sha256) || hitFolder) addPurgePath(sName, `/.lns/raw/${cid}`);
        }
      }
      if (blockedHashSet.size > 0 && siteEntry.immEntries) {
        for (const [sha, info] of siteEntry.immEntries.entries()) {
          const hitFolder =
            Array.isArray(info.folderSha256s) && info.folderSha256s.some((fs) => blockedHashSet.has(fs));
          if (blockedHashSet.has(sha) || hitFolder) {
            addPurgePath(sName, `/_imm/${sha}/${encodePathSegment(basename(info.sitePath))}`);
            if (info.sitePath) addPurgePath(sName, info.sitePath);
          }
        }
      }
    }

    for (const sName of blockedNameSet) {
      addPurgePath(sName, "/");
      clearSiteCache(sName);
    }

    if (config.cfZoneId && config.cfTokenFile && purgeMap.size > 0) {
      for (const [sName, pathSet] of purgeMap.entries()) {
        const p = purgeGatewayHost(sName, {
          paths: Array.from(pathSet),
          zoneId: config.cfZoneId,
          tokenFile: config.cfTokenFile,
          domain: config.domain,
          originUrl: "",
          adminTokenFile: "",
          fetchImpl,
        })
          .then((res) => {
            if (!res.ok && !res.skipped) {
              console.error(`blocklist Cloudflare purge failed for ${sName}: ${res.error}`);
            }
            return res;
          })
          .catch((err) => {
            console.error(`blocklist Cloudflare purge error for ${sName}: ${err?.message || err}`);
          });
        trackPurge(p);
      }
    }
  }

  const blocklist = new Blocklist(config.blocklistPath, {
    recheckIntervalMs: blocklistRecheckMs,
    enoentGraceMs: blocklistEnoentGraceMs,
    now,
    ...(blocklistLogError ? { logError: blocklistLogError } : {}),
    onChange: handleBlocklistChange,
  });

  let loadedAdminToken = typeof adminToken === "string" ? adminToken.trim() : "";
  async function loadAdminToken() {
    if (typeof adminToken === "string") {
      loadedAdminToken = adminToken.trim();
      return;
    }
    if (!config.adminTokenFile) {
      loadedAdminToken = "";
      return;
    }
    try {
      loadedAdminToken = (await readFile(config.adminTokenFile, "utf-8")).trim();
    } catch (err) {
      console.error(
        `Could not read GATEWAY_ADMIN_TOKEN_FILE (${config.adminTokenFile}): ${err?.code || err?.message || err}`,
      );
      loadedAdminToken = "";
    }
  }

  const rootSingleFlight = new SingleFlight();
  // `/.lez/<cid>`: files stored in LEZ transactions (lez-chunk), verified, kept by CID (content-addressed,
  // so a kept copy is always right). Small: 64 files.
  // Files may be up to 128 MiB now, so the cache is bounded by bytes (512 MiB), not only by count.
  const lezFileCache = new ByteBoundedLruCache({ maxBytes: 512 * 1024 * 1024, maxEntries: 64, sizeOf: (v) => v?.bytes?.length ?? 0 });
  const lezFileSingleFlight = new SingleFlight();

  /** Serves the file a lez-chunk CID names, verified, with its own type (lezchunk.mjs checks every byte). */
  async function serveLezFile(req, res, name, cid, cacheControl = CACHE_CONTROL_IMMUTABLE) {
    let file = lezFileCache.get(cid);
    if (!file) {
      file = await lezFileSingleFlight.run(`lezfile:${cid}`, async () => {
        try {
          return await fetchLezChunkFile(config.sequencer, cid, { fetchImpl });
        } catch (err) {
          throw new GatewayError(502, "File failed its check on LEZ", `This file on LEZ failed its check: ${err && err.message ? err.message : err}`);
        }
      });
      lezFileCache.set(cid, file);
    }
    if (blocklist.isHashBlocked(file.fileSha256).blocked) {
      throw new GatewayError(451, "Removed", "This file has been removed from this gateway.", { code: "GATEWAY_BLOCKED", cacheControl: CACHE_CONTROL_BLOCKED });
    }
    const EXT = { "image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif", "image/webp": ".webp", "image/svg+xml": ".svg", "text/html": ".html", "text/plain": ".txt", "text/css": ".css", "application/pdf": ".pdf", "audio/mpeg": ".mp3", "video/mp4": ".mp4", "application/json": ".json" };
    const bare = String(file.mime || "").split(";")[0].trim().toLowerCase();
    const fromName = (String(file.filename || "").match(/\.[A-Za-z0-9]{1,8}$/) || [""])[0].toLowerCase();
    const ext = EXT[bare] || fromName || ".bin";
    sendContentResponse(req, res, {
      name,
      rootSha256: file.fileSha256,
      fileSha256: file.fileSha256,
      source: "lez-chunk",
      sitePath: "/file" + ext,
      dispositionFilename: safeLezDispositionFilename(file.filename, ext),
      // A PDF answers inline only to `?lns-view=inline` (the PDF page's frame); the plain URL stays a download.
      allowInlinePdf: bare === "application/pdf",
      rawBytes: file.bytes,
      allowIndex: false,
      cacheControl,
      etag: `"${file.fileSha256}"`,
    });
  }

  /** Pixel size of a PNG/JPEG/GIF/WebP (for the share card), or null. */
  function imageSize(b) {
    try {
      if (b.length > 24 && b.readUInt32BE(0) === 0x89504e47) return [b.readUInt32BE(16), b.readUInt32BE(20)];
      if (b.length > 10 && b.toString("latin1", 0, 3) === "GIF") return [b.readUInt16LE(6), b.readUInt16LE(8)];
      if (b.length > 30 && b.toString("latin1", 0, 4) === "RIFF" && b.toString("latin1", 8, 12) === "WEBP") {
        const kind = b.toString("latin1", 12, 16);
        if (kind === "VP8X") return [1 + b.readUIntLE(24, 3), 1 + b.readUIntLE(27, 3)];
        if (kind === "VP8 ") return [b.readUInt16LE(26) & 0x3fff, b.readUInt16LE(28) & 0x3fff];
        if (kind === "VP8L") { const v = b.readUInt32LE(21); return [1 + (v & 0x3fff), 1 + ((v >> 14) & 0x3fff)]; }
      }
      if (b.length > 4 && b[0] === 0xff && b[1] === 0xd8) {
        let i = 2;
        while (i + 9 < b.length) {
          if (b[i] !== 0xff) { i++; continue; }
          const m = b[i + 1];
          if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return [b.readUInt16BE(i + 7), b.readUInt16BE(i + 5)];
          i += 2 + b.readUInt16BE(i + 2);
        }
      }
    } catch {
      return null;
    }
    return null;
  }

  // Share-card images: link-preview bots (X, iMessage, Discord…) give up on big images, so a card
  // gets a JPEG of at most 1200 px made once per CID (macOS `sips`) and kept on disk by CID.
  const CARD_DIR = process.env.GATEWAY_CARD_DIR || resolve(homedir(), "lns-gateway-app/var/cards");
  const cardSingleFlight = new SingleFlight();
  async function lezCardJpeg(cid, file) {
    const out = resolve(CARD_DIR, `${cid}.jpg`);
    try {
      return await readFile(out);
    } catch {
      // not made yet
    }
    return cardSingleFlight.run(`card:${cid}`, async () => {
      await mkdir(CARD_DIR, { recursive: true });
      const src = resolve(CARD_DIR, `${cid}.src`);
      const tmp = resolve(CARD_DIR, `${cid}.tmp.jpg`);
      await writeFile(src, file.bytes);
      await new Promise((ok, fail) =>
        execFile("/usr/bin/sips", ["-Z", "1200", "-s", "format", "jpeg", "-s", "formatOptions", "82", src, "--out", tmp], { timeout: 30000 }, (err) =>
          err ? fail(err) : ok(),
        ),
      );
      await rename(tmp, out);
      return readFile(out);
    });
  }

  /** A name whose file on LEZ is an image: a page showing only the artwork, with a share card
   *  (Open Graph / X large image) that is the artwork itself. The image is /.lez/<cid> on this host. */
  async function serveLezImagePage(req, res, name, cid, file) {
    const host = `${name}.${config.domain}`;
    let card = null;
    try {
      card = await lezCardJpeg(cid, file);
    } catch {
      card = null;
    }
    const imageUrl = card ? `https://${host}/.lez/${cid}/card.jpg` : `https://${host}/.lez/${cid}`;
    const type = card ? "image/jpeg" : String(file.mime || "").split(";")[0].trim().toLowerCase();
    const size = imageSize(card || file.bytes);
    const pageSize = imageSize(file.bytes);
    const e = escapeHtml;
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${e(name)}</title>
<meta property="og:type" content="website">
<meta property="og:title" content="${e(name)}">
<meta property="og:url" content="https://${e(host)}/">
<meta property="og:image" content="${e(imageUrl)}">
<meta property="og:image:secure_url" content="${e(imageUrl)}">
<meta property="og:image:type" content="${e(type)}">
${size ? `<meta property="og:image:width" content="${size[0]}">\n<meta property="og:image:height" content="${size[1]}">\n` : ""}<meta property="og:image:alt" content="${e(name)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${e(name)}">
<meta name="twitter:image" content="${e(imageUrl)}">
<meta name="twitter:image:alt" content="${e(name)}">
<style>html,body{margin:0;height:100%;background:#111}body{display:flex;align-items:center;justify-content:center}img{max-width:100vw;max-height:100vh;object-fit:contain;display:block}</style>
</head><body><img src="/.lez/${e(cid)}" alt="${e(name)}"${pageSize ? ` width="${pageSize[0]}" height="${pageSize[1]}"` : ""}></body></html>
`;
    const body = Buffer.from(html, "utf-8");
    applySecurityHeaders(res, { allowIndex: false, csp: GATEWAY_HTTP_CSP, allowCors: false });
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", CACHE_CONTROL_SHORT);
    res.setHeader("Content-Length", String(body.length));
    res.writeHead(200);
    res.end(req.method === "HEAD" ? undefined : body);
  }

  /** A name whose file on LEZ is a PDF: a page that frames it, so the browser's own PDF viewer shows it.
   *  The frame asks for /.lez/<cid>?lns-view=inline, the one URL that answers inline (frame-ancestors 'self');
   *  the plain /.lez/<cid> stays a download. The page itself has no scripts (GATEWAY_PDF_HOST_HTTP_CSP). */
  function serveLezPdfPage(req, res, name, cid, file) {
    const host = `${name}.${config.domain}`;
    const e = escapeHtml;
    const title = String(file.filename || "").replace(/\.pdf$/i, "") || name;
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${e(name)}</title>
<meta property="og:type" content="website">
<meta property="og:title" content="${e(name)}">
<meta property="og:url" content="https://${e(host)}/">
<style>html,body{margin:0;height:100%;background:#2b2b2b}iframe{display:block;border:0;width:100vw;height:100vh}</style>
</head><body><iframe class="lns-pdf" src="/.lez/${e(cid)}?${PDF_INLINE_QUERY}" title="${e(title)}"></iframe></body></html>
`;
    const body = Buffer.from(html, "utf-8");
    applySecurityHeaders(res, { allowIndex: false, csp: GATEWAY_PDF_HOST_HTTP_CSP, allowCors: false });
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", CACHE_CONTROL_SHORT);
    res.setHeader("Content-Length", String(body.length));
    res.writeHead(200);
    res.end(req.method === "HEAD" ? undefined : body);
  }

  /** A name whose file on LEZ is a video or audio file: a page with the browser's own player.
   *  The bare file is served under the asset CSP (default-src 'none'), which stops the browser's
   *  built-in player from loading it, so the name's root gets this page instead (media-src 'self').
   *  The file itself stays at /.lez/<cid> on this host. */
  function serveLezMediaPage(req, res, name, cid, bareType) {
    const host = `${name}.${config.domain}`;
    const e = escapeHtml;
    const isVideo = bareType.startsWith("video/");
    const fileUrl = `https://${host}/.lez/${cid}`;
    const tag = isVideo
      ? `<video controls playsinline preload="metadata" src="/.lez/${e(cid)}"></video>`
      : `<audio controls preload="metadata" src="/.lez/${e(cid)}"></audio>`;
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${e(name)}</title>
<meta property="og:type" content="${isVideo ? "video.other" : "music.song"}">
<meta property="og:title" content="${e(name)}">
<meta property="og:url" content="https://${e(host)}/">
<meta property="${isVideo ? "og:video" : "og:audio"}" content="${e(fileUrl)}">
<meta property="${isVideo ? "og:video:type" : "og:audio:type"}" content="${e(bareType)}">
<style>html,body{margin:0;height:100%;background:#111}body{display:flex;align-items:center;justify-content:center}video{max-width:100vw;max-height:100vh;display:block}audio{width:min(640px,90vw)}</style>
</head><body>${tag}</body></html>
`;
    const body = Buffer.from(html, "utf-8");
    applySecurityHeaders(res, { allowIndex: false, csp: GATEWAY_HTTP_CSP, allowCors: false });
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", CACHE_CONTROL_SHORT);
    res.setHeader("Content-Length", String(body.length));
    res.writeHead(200);
    res.end(req.method === "HEAD" ? undefined : body);
  }

  /** The lez-chunk CID a name points at: its `cid` record if that is a lez-chunk CID, else an older
   *  `chunk` record (64 hex, the manifest transaction hash), else null. */
  function lezCidOfRecord(record) {
    if (record && record.cid && lezChunkHashFromCid(record.cid)) return record.cid;
    const chunk = String((record && record.texts && record.texts.chunk) || "").trim().toLowerCase();
    return /^[0-9a-f]{64}$/.test(chunk) ? lezChunkCidFromHash(chunk) : null;
  }

  const limiter = new DownloadLimiter({
    maxGlobal: config.storageConcurrency,
    maxPerSite: config.storageConcurrencyPerSite,
    queueGlobal: config.storageQueueMax,
    queuePerSite: config.storageQueuePerSite,
  });
  // CIDs whose Storage fetch timed out recently get an immediate 504 instead of another 10 s wait on the node.
  const storageCooldown = new LruCache(10_000);
  // One shared download per (cid, sha256, cap); it is aborted once every request waiting on it has gone away.
  const inflightBlobs = new Map();

  let initPromise = null;
  function ensureInitialized() {
    if (!initPromise) {
      initPromise = Promise.all([flood.init(), blocklist.reload(), loadAdminToken()]);
    }
    return initPromise;
  }

  const effectiveDeriveFn =
    deriveFn ||
    ((name) => deriveName(name, { bypassCache: false }));

  function tooLargeError(maxBytes) {
    return new GatewayError(
      413,
      "File too large",
      `This file exceeds the gateway size limit (${maxBytes} bytes). Open it in LNS Browser instead.`,
      { cacheControl: CACHE_CONTROL_NOT_FOUND },
    );
  }

  /** Waits for a shared download, leaving early (without failing other waiters) if this request's signal aborts. */
  function waitForShared(entry, signal) {
    entry.waiters += 1;
    return new Promise((resolve, reject) => {
      let done = false;
      const leave = () => {
        entry.waiters -= 1;
        if (entry.waiters <= 0 && !entry.settled) entry.controller.abort(new ClientGoneError());
      };
      const onAbort = () => {
        if (done) return;
        done = true;
        leave();
        reject(signal.reason ?? new ClientGoneError());
      };
      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }
      entry.promise.then(
        (value) => {
          if (done) return;
          done = true;
          signal?.removeEventListener("abort", onAbort);
          entry.waiters -= 1;
          resolve(value);
        },
        (err) => {
          if (done) return;
          done = true;
          signal?.removeEventListener("abort", onAbort);
          entry.waiters -= 1;
          reject(err);
        },
      );
    });
  }

  async function downloadVerified(cid, expSha, { maxBytes, expectedSize, signal }) {
    let blob;
    // A CID is a CID: a lez-chunk one (a ChunkTech file, often inside a ChunkTech folder site) is read from
    // LEZ transactions and checked there (pieces, Merkle root, SHA-256), then held to the same pinned SHA-256.
    if (lezChunkHashFromCid(cid)) {
      let file;
      try {
        file = await fetchLezChunkFile(config.sequencer, cid, { signal, fetchImpl });
      } catch (err) {
        if (signal.aborted) throw signal.reason ?? err;
        throw new GatewayError(502, "File failed its check on LEZ", `A file of this site on LEZ failed its check: ${err && err.message ? err.message : err}`, {
          cacheControl: CACHE_CONTROL_NO_STORE,
        });
      }
      if (file.fileSha256 !== expSha) {
        throw new GatewayError(502, "Integrity check failed", "The file on LEZ does not match the SHA-256 its folder list pins.");
      }
      if (file.bytes.length > maxBytes) throw tooLargeError(maxBytes);
      if (expectedSize !== null && expectedSize !== undefined && file.bytes.length !== expectedSize) {
        throw new GatewayError(502, "Integrity mismatch", "Content size did not match pinned size.");
      }
      blob = { bytes: file.bytes, verified: true, sha256: expSha, contentType: file.mime };
      blobCache.set(expSha, blob);
      return blob;
    }
    try {
      blob = await storageClient.download(cid, {
        expectedSha256: expSha,
        expectedSize,
        maxBytes,
        localFirst: true,
        signal,
      });
    } catch (err) {
      if (signal.aborted) throw signal.reason ?? err;
      if (isSizeLimitError(err)) throw tooLargeError(maxBytes);
      if (isTimeoutError(err)) {
        if (config.storageCooldownMs > 0) storageCooldown.set(cid, true, config.storageCooldownMs, now());
        throw new GatewayError(
          504,
          "Gateway timeout",
          "Logos Storage timed out fetching this content. Please retry shortly or open it in LNS Browser.",
          { cacheControl: CACHE_CONTROL_NO_STORE },
        );
      }
      throw new GatewayError(
        502,
        "Content verification failed",
        "Could not fetch or verify content against its pinned SHA-256 hash.",
        { cacheControl: CACHE_CONTROL_NO_STORE },
      );
    }

    if (!blob || !blob.verified || blob.sha256 !== expSha) {
      throw new GatewayError(502, "Integrity check failed", "Content SHA-256 did not match its pinned hash.");
    }
    if (blob.bytes.length > maxBytes) throw tooLargeError(maxBytes);
    blobCache.set(expSha, blob);
    return blob;
  }

  async function fetchVerifiedBlob(cid, expectedSha256, { maxBytes, expectedSize = null, site = "", signal = null }) {
    const expSha = typeof expectedSha256 === "string" ? expectedSha256.trim().toLowerCase() : "";
    if (!SHA256_RE.test(expSha)) {
      throw new GatewayError(502, "Unverified content", "Content entry is missing a valid pinned SHA-256 hash.");
    }

    const blocked = blocklist.isHashBlocked(expSha);
    if (blocked.blocked) {
      throw new GatewayError(451, "Site removed", "This content has been removed from this gateway.", {
        code: "GATEWAY_BLOCKED",
        cacheControl: CACHE_CONTROL_BLOCKED,
      });
    }

    const cached = blobCache.get(expSha);
    if (cached) {
      if (cached.bytes.length > maxBytes) throw tooLargeError(maxBytes);
      if (expectedSize !== null && cached.bytes.length !== expectedSize) {
        throw new GatewayError(502, "Integrity mismatch", "Cached content size did not match pinned size.");
      }
      return cached;
    }

    if (!lezChunkHashFromCid(cid) && (!storageClient || !storageClient.configured)) {
      throw new GatewayError(502, "Storage unavailable", "Logos Storage is not configured on this gateway.");
    }

    if (config.storageCooldownMs > 0 && storageCooldown.get(cid, now())) {
      throw new GatewayError(
        504,
        "Gateway timeout",
        "Logos Storage recently timed out fetching this content. Please retry shortly or open it in LNS Browser.",
        { cacheControl: CACHE_CONTROL_NO_STORE, retryAfter: Math.max(1, Math.ceil(config.storageCooldownMs / 1000)) },
      );
    }

    const key = `${cid}:${expSha}:${maxBytes}`;
    let entry = inflightBlobs.get(key);
    if (!entry) {
      const controller = new AbortController();
      const created = { controller, waiters: 0, settled: false, promise: null };
      created.promise = (async () => {
        const release = await limiter.acquire(site, controller.signal);
        try {
          // No expectedSize here: the download is shared by every site that pins this CID + SHA-256, so one
          // site's (possibly bogus) manifest size must not fail it for the others. Each caller checks its own below.
          return await downloadVerified(cid, expSha, { maxBytes, expectedSize: null, signal: controller.signal });
        } finally {
          release();
        }
      })();
      created.promise
        .catch(() => {})
        .finally(() => {
          created.settled = true;
          if (inflightBlobs.get(key) === created) inflightBlobs.delete(key);
        });
      inflightBlobs.set(key, created);
      entry = created;
    }
    const blob = await waitForShared(entry, signal);
    if (expectedSize !== null && blob.bytes.length !== expectedSize) {
      throw new GatewayError(502, "Integrity mismatch", "Content size did not match pinned size.");
    }
    return blob;
  }

  function registerImmEntry(siteEntry, sha256, info) {
    if (!sha256 || !SHA256_RE.test(sha256)) return;
    const key = sha256.toLowerCase();
    if (!siteEntry.immEntries) siteEntry.immEntries = new Map();
    if (!siteEntry.immEntries.has(key) && siteEntry.immEntries.size >= MAX_IMM_ENTRIES_PER_SITE) {
      const oldest = siteEntry.immEntries.keys().next().value;
      siteEntry.immEntries.delete(oldest);
    }
    siteEntry.immEntries.set(key, {
      ...info,
      sha256: key,
      expiresAt: Infinity,
    });
  }

  function registerFolderImmEntries(siteEntry, dirPath, entries, folderSha256s = []) {
    if (!Array.isArray(entries)) return;
    const prefix = !dirPath || dirPath === "/" ? "" : dirPath.replace(/\/+$/, "");
    const folderChain = Array.isArray(folderSha256s) ? folderSha256s.slice() : [];
    for (const entry of entries) {
      if (!entry || entry.kind !== "file" || !entry.sha256 || !SHA256_RE.test(entry.sha256)) continue;
      const sitePath = `${prefix}/${entry.name}`;
      registerImmEntry(siteEntry, entry.sha256, {
        cid: entry.cid,
        sitePath,
        folderSha256s: folderChain,
      });
    }
  }

  function rotateImmEntriesForNewRoot(siteEntry, nowMs) {
    if (!siteEntry.immEntries) {
      siteEntry.immEntries = new Map();
      return;
    }
    const graceUntil = nowMs + config.graceWindowMs;
    for (const [k, v] of siteEntry.immEntries.entries()) {
      if (v.expiresAt === Infinity) {
        v.expiresAt = graceUntil;
      } else if (nowMs >= v.expiresAt) {
        siteEntry.immEntries.delete(k);
      }
    }
  }

  async function resolveSiteEntry(name) {
    const nowMs = now();
    const cached = siteCache.get(name, nowMs);
    if (cached && nowMs - cached.fetchedAt < config.nameCacheTtlMs) {
      return cached;
    }

    try {
      const resolved = await flood.resolveName(name, {
        deriveFn: effectiveDeriveFn,
        lookupOnChainFn: (derived) =>
          resolveNameWithDerived(config.sequencer, config.registry, name, derived, {
            now: now(),
            fetchImpl,
            timeoutMs: config.rpcTimeoutMs,
          }),
      });

      if (!resolved.found || !resolved.record) {
        siteCache.delete(name);
        return null;
      }

      const prev = cached || null;
      const entry = {
        name,
        record: resolved.record,
        derived: resolved.derived,
        fetchedAt: now(),
        rootState: prev ? prev.rootState : null,
        immEntries: prev && prev.immEntries ? prev.immEntries : new Map(),
        rawServed: prev && prev.rawServed ? prev.rawServed : new Map(),
      };
      siteCache.set(name, entry);
      return entry;
    } catch (err) {
      if (err instanceof FloodBusyError) {
        throw err;
      }
      // Stale-if-error when LEZ is temporarily unavailable
      if (cached && nowMs - cached.fetchedAt < config.nameCacheStaleMs) {
        return cached;
      }
      if (isTimeoutError(err)) {
        throw new GatewayError(504, "Chain timeout", "LNS sequencer timed out resolving this name.");
      }
      throw new GatewayError(502, "Chain lookup failed", "Could not resolve this LNS name right now.");
    }
  }

  async function loadSiteRoot(siteEntry, signal = null) {
    const { name, record, derived } = siteEntry;

    // A lez-chunk CID: the file lives in LEZ transactions, not in Logos Storage. The CID itself is the
    // check (sha256 of the manifest transaction), so no cid.sha256 pin is needed; every piece, the
    // Merkle root and the file's SHA-256 are verified in lezchunk.mjs before anything is served.
    if (record.cid && lezChunkHashFromCid(record.cid)) {
      if (siteEntry.rootState && siteEntry.rootState.rootCid === record.cid) {
        return siteEntry.rootState;
      }
      // Runs without this request's signal: the work is shared by every waiting visitor and bounded
      // by lezchunk.mjs's per-call timeout.
      return rootSingleFlight.run(`lez:${name}:${record.cid}`, async () => {
        if (siteEntry.rootState && siteEntry.rootState.rootCid === record.cid) {
          return siteEntry.rootState;
        }
        let file;
        try {
          file = await fetchLezChunkFile(config.sequencer, record.cid, { fetchImpl });
        } catch (err) {
          throw new GatewayError(502, "File failed its check on LEZ", `This site's file on LEZ failed its check: ${err && err.message ? err.message : err}`);
        }
        if (blocklist.isHashBlocked(file.fileSha256).blocked) {
          throw new GatewayError(451, "Site removed", "This site has been removed from this gateway.", {
            code: "GATEWAY_BLOCKED",
            cacheControl: CACHE_CONTROL_BLOCKED,
          });
        }
        // A ChunkTech folder site (ChunkTech 0.3.0): the root is a `# lns-links/1` list whose entries
        // are lez-chunk (or Storage) CIDs with pinned SHA-256s, the same shape as a Storage site.
        const rootText = new TextDecoder("utf-8", { fatal: false }).decode(file.bytes);
        if (isLinksListText(rootText)) {
          const parsed = parseLinksList(rootText);
          if (!parsed.ok) {
            throw new GatewayError(502, "Invalid site list", "Root lns-links/1 list is malformed.");
          }
          rotateImmEntriesForNewRoot(siteEntry, now());
          const state = { kind: "links", source: "lez-chunk", rootCid: record.cid, rootSha256: file.fileSha256, rootList: parsed };
          registerFolderImmEntries(siteEntry, "/", parsed.entries);
          siteEntry.rootState = state;
          return state;
        }
        const sniffed = sniffContentType(file.bytes, file.mime);
        assertNotRefusedActiveAsset("/index.html", sniffed);
        const bare = bareMimeType(sniffed);
        if (bare !== "text/html" && bare !== "text/plain") {
          throw new GatewayError(415, "Unsupported root type", "A file on LEZ shown as a site must be HTML or plain text.", {
            cacheControl: CACHE_CONTROL_NOT_FOUND,
          });
        }
        const state = { kind: "single", source: "lez-chunk", rootCid: record.cid, rootSha256: file.fileSha256, bytes: file.bytes, contentType: sniffed };
        siteEntry.rootState = state;
        return state;
      });
    }

    if (record.cid) {
      if (!record.cidSha256 || !SHA256_RE.test(record.cidSha256)) {
        throw new GatewayError(
          502,
          "Unverified site root",
          "This LNS site does not pin a valid cid.sha256 hash on chain.",
        );
      }
      const rootSha = record.cidSha256.toLowerCase();
      const blocked = blocklist.isHashBlocked(rootSha);
      if (blocked.blocked) {
        throw new GatewayError(451, "Site removed", "This site has been removed from this gateway.", {
          code: "GATEWAY_BLOCKED",
          cacheControl: CACHE_CONTROL_BLOCKED,
        });
      }

      if (siteEntry.rootState && siteEntry.rootState.rootSha256 === rootSha && siteEntry.rootState.rootCid === record.cid) {
        return siteEntry.rootState;
      }

      // The root download runs outside the single-flight, with this request's signal: fetchVerifiedBlob already
      // shares one download between concurrent requests and aborts it only when every waiting request has gone
      // (deadline or disconnect). Inside the single-flight there is no await, so one visitor leaving cannot fail
      // the others.
      const isStructured = record.cidType === "links" || record.cidType === "manifest";
      const rootMaxBytes = isStructured
        ? Math.min(config.maxInlineBytes, MAX_LINKS_OR_MANIFEST_BYTES)
        : config.maxInlineBytes;
      const rootBlob = await fetchVerifiedBlob(record.cid, rootSha, { maxBytes: rootMaxBytes, site: name, signal });

      return rootSingleFlight.run(`cid:${name}:${record.cid}:${rootSha}`, async () => {
        if (siteEntry.rootState && siteEntry.rootState.rootSha256 === rootSha && siteEntry.rootState.rootCid === record.cid) {
          return siteEntry.rootState;
        }
        const rootText = new TextDecoder("utf-8", { fatal: false }).decode(rootBlob.bytes);

        rotateImmEntriesForNewRoot(siteEntry, now());

        let state;
        if (record.cidType === "links" || isLinksListText(rootText)) {
          const parsed = parseLinksList(rootText);
          if (!parsed.ok) {
            throw new GatewayError(502, "Invalid site list", "Root lns-links/1 list is malformed.");
          }
          state = {
            kind: "links",
            source: "cid",
            rootCid: record.cid,
            rootSha256: rootSha,
            rootList: parsed,
          };
          registerFolderImmEntries(siteEntry, "/", parsed.entries);
        } else {
          const manifest = tryParseManifest(rootBlob.bytes);
          if (manifest) {
            state = {
              kind: "manifest",
              source: "cid",
              rootCid: record.cid,
              rootSha256: rootSha,
              manifest,
              cidToPath: new Map(),
            };
            for (const [sitePath, entry] of Object.entries(manifest.files)) {
              if (!state.cidToPath.has(entry.cid)) {
                state.cidToPath.set(entry.cid, sitePath);
              }
              if (entry.sha256) {
                registerImmEntry(siteEntry, entry.sha256, {
                  cid: entry.cid,
                  sitePath,
                  size: entry.size,
                });
              }
            }
          } else {
            if (record.cidType === "manifest") {
              throw new GatewayError(502, "Invalid site manifest", "Root CID is not a valid lns-site-manifest.");
            }
            const sniffed = sniffContentType(rootBlob.bytes, rootBlob.contentType);
            assertNotRefusedActiveAsset("/index.html", sniffed);
            const bare = bareMimeType(sniffed);
            if (bare !== "text/html" && bare !== "text/plain") {
              throw new GatewayError(415, "Unsupported root type", "Single-file CID root must be HTML or plain text.", {
                cacheControl: CACHE_CONTROL_NOT_FOUND,
              });
            }
            state = {
              kind: "single",
              source: "cid",
              rootCid: record.cid,
              rootSha256: rootSha,
              bytes: rootBlob.bytes,
              contentType: sniffed,
            };
          }
        }

        siteEntry.rootState = state;
        return state;
      });
    }

    // Fallback: on-chain SetPage
    if (
      siteEntry.rootState &&
      siteEntry.rootState.source === "chain" &&
      now() - (siteEntry.rootState.fetchedAt || 0) < config.nameCacheTtlMs
    ) {
      if (blocklist.isHashBlocked(siteEntry.rootState.rootSha256).blocked) {
        throw new GatewayError(451, "Site removed", "This site has been removed from this gateway.", {
          code: "GATEWAY_BLOCKED",
          cacheControl: CACHE_CONTROL_BLOCKED,
        });
      }
      return siteEntry.rootState;
    }

    return rootSingleFlight.run(`chain:${name}`, async () => {
      let page;
      try {
        page = await resolveOnChainPageWithDerived(config.sequencer, config.registry, name, derived, {
          now: now(),
          fetchImpl,
          timeoutMs: config.rpcTimeoutMs,
        });
      } catch (err) {
        if (siteEntry.rootState && siteEntry.rootState.source === "chain") {
          if (blocklist.isHashBlocked(siteEntry.rootState.rootSha256).blocked) {
            throw new GatewayError(451, "Site removed", "This site has been removed from this gateway.", {
              code: "GATEWAY_BLOCKED",
              cacheControl: CACHE_CONTROL_BLOCKED,
            });
          }
          return siteEntry.rootState;
        }
        if (isTimeoutError(err)) {
          throw new GatewayError(504, "Chain timeout", "LNS sequencer timed out reading this on-chain page.");
        }
        throw new GatewayError(502, "Chain lookup failed", "Could not read this on-chain page.");
      }

      if (!page || !page.body || page.body.length === 0) {
        return null;
      }
      if (page.body.length > MAX_ONCHAIN_PAGE_BYTES) {
        throw new GatewayError(413, "Page too large", "On-chain page exceeds maximum allowed size.", {
          cacheControl: CACHE_CONTROL_NOT_FOUND,
        });
      }

      const rootSha = sha256Hex(page.body);
      const blocked = blocklist.isHashBlocked(rootSha);
      if (blocked.blocked) {
        throw new GatewayError(451, "Site removed", "This site has been removed from this gateway.", {
          code: "GATEWAY_BLOCKED",
          cacheControl: CACHE_CONTROL_BLOCKED,
        });
      }

      if (siteEntry.rootState && siteEntry.rootState.rootSha256 === rootSha && siteEntry.rootState.source === "chain") {
        siteEntry.rootState.fetchedAt = now();
        return siteEntry.rootState;
      }

      rotateImmEntriesForNewRoot(siteEntry, now());

      const ct = String(page.contentType || "text/html").toLowerCase();
      const decodedBody = new TextDecoder("utf-8", { fatal: false }).decode(page.body);

      let state;
      if (isLinksContentType(ct) || isLinksListText(decodedBody)) {
        if (page.body.length >= MAX_ONCHAIN_LINKS_BYTES) {
          throw new GatewayError(502, "Invalid on-chain links list", "On-chain lns-links/1 root list exceeds 10 KiB.");
        }
        const parsed = parseLinksList(decodedBody);
        if (!parsed.ok) {
          throw new GatewayError(502, "Invalid on-chain links list", "On-chain lns-links/1 root list is malformed.");
        }
        state = {
          kind: "links",
          source: "chain",
          rootCid: null,
          rootSha256: rootSha,
          rootList: parsed,
          fetchedAt: now(),
        };
        registerFolderImmEntries(siteEntry, "/", parsed.entries);
      } else {
        assertNotRefusedActiveAsset("/index.html", ct);
        const bare = bareMimeType(ct);
        if (bare !== "text/html" && bare !== "text/plain") {
          throw new GatewayError(415, "Unsupported page type", "On-chain page must be HTML or plain text.", {
            cacheControl: CACHE_CONTROL_NOT_FOUND,
          });
        }
        state = {
          kind: "single",
          source: "chain",
          rootCid: null,
          rootSha256: rootSha,
          bytes: page.body,
          contentType: ct,
          fetchedAt: now(),
        };
      }

      siteEntry.rootState = state;
      return state;
    });
  }

  const rawIndexSingleFlight = new SingleFlight();

  /**
   * Every CID of the site's CURRENT tree (root, folder lists, files) with its pinned SHA-256, the size cap that
   * applies to it, and the folder hashes above it, for `GET /.lns/raw/<cid>`. Built from `rootState` only (never from
   * `immEntries`, which keeps an old root's assets for the grace window), memoized on that `rootState`.
   * A subtree that is blocked, unpinned or malformed is left out; a subtree that could not be fetched right now marks
   * the index incomplete, which is kept only briefly and turns a miss into a retryable 502 instead of a 404.
   */
  async function getRawIndex(siteEntry, rootState, signal) {
    const nowMs = now();
    const memo = rootState.rawIndex;
    if (memo && (memo.complete || nowMs < memo.retryAfter)) return memo;
    // Shared by every request for this root and not tied to any one of them (one visitor leaving must not fail the
    // others); each request still stops waiting at its own deadline or disconnect.
    const shared = rawIndexSingleFlight.run(`raw:${siteEntry.name}:${rootState.rootSha256}`, async () => {
      const again = rootState.rawIndex;
      if (again && (again.complete || now() < again.retryAfter)) return again;
      const index = await buildRawIndex(siteEntry.name, rootState);
      rootState.rawIndex = index;
      return index;
    });
    if (!signal) return shared;
    if (signal.aborted) throw signal.reason ?? new ClientGoneError();
    return new Promise((resolve, reject) => {
      const onAbort = () => reject(signal.reason ?? new ClientGoneError());
      signal.addEventListener("abort", onAbort, { once: true });
      shared.then(
        (v) => {
          signal.removeEventListener("abort", onAbort);
          resolve(v);
        },
        (e) => {
          signal.removeEventListener("abort", onAbort);
          reject(e);
        },
      );
    });
  }

  async function buildRawIndex(name, rootState) {
    const listMax = Math.min(config.maxInlineBytes, MAX_LINKS_OR_MANIFEST_BYTES);
    const entries = new Map();
    let complete = true;
    const add = (cid, sha256, info) => {
      const sha = typeof sha256 === "string" ? sha256.trim().toLowerCase() : "";
      if (!cid || !SHA256_RE.test(sha) || entries.has(cid) || entries.size >= MAX_RAW_INDEX_ENTRIES) return false;
      entries.set(cid, { sha256: sha, ...info });
      return true;
    };
    const fileMax = (sitePath) => maxBytesForSitePath(sitePath, config);

    if (rootState.kind === "single") {
      if (rootState.source === "cid") add(rootState.rootCid, rootState.rootSha256, { maxBytes: config.maxInlineBytes, folderSha256s: [] });
    } else if (rootState.kind === "manifest") {
      add(rootState.rootCid, rootState.rootSha256, { maxBytes: listMax, folderSha256s: [] });
      for (const [sitePath, entry] of Object.entries(rootState.manifest.files)) {
        add(entry.cid, entry.sha256, { maxBytes: fileMax(sitePath), size: entry.size ?? null, folderSha256s: [] });
      }
    } else if (rootState.kind === "links") {
      if (rootState.source === "cid") add(rootState.rootCid, rootState.rootSha256, { maxBytes: listMax, folderSha256s: [] });
      const seenFolders = new Set();
      let folders = 0;
      // Breadth-first over folder lists; `queue` holds [list, dirPrefix, folderSha256s above its entries].
      const queue = [[rootState.rootList, "", [], 0]];
      while (queue.length > 0) {
        const [list, prefix, chain, depth] = queue.shift();
        for (const e of list.entries || []) {
          if (!e || !e.cid) continue;
          const sha = typeof e.sha256 === "string" ? e.sha256.trim().toLowerCase() : "";
          if (!SHA256_RE.test(sha)) continue; // unpinned: never served raw
          const sitePath = `${prefix}/${e.name}`;
          if (e.kind !== "dir") {
            add(e.cid, sha, { maxBytes: fileMax(sitePath), folderSha256s: chain });
            continue;
          }
          add(e.cid, sha, { maxBytes: listMax, folderSha256s: chain });
          if (blocklist.isHashBlocked(sha).blocked) continue; // taken down: nothing below it
          if (seenFolders.has(sha) || depth + 1 > MAX_LINKS_DEPTH || folders >= MAX_RAW_INDEX_FOLDERS) continue;
          seenFolders.add(sha);
          folders += 1;
          let sub = folderCache.get(sha);
          if (!sub) {
            let blob;
            try {
              blob = await fetchVerifiedBlob(e.cid, sha, { maxBytes: listMax, site: name });
            } catch (err) {
              if (err instanceof GatewayError && (err.status === 451 || err.status === 413)) continue;
              complete = false; // Storage could not give it right now: try again later
              continue;
            }
            let parsed = null;
            try {
              parsed = parseLinksList(new TextDecoder("utf-8", { fatal: true }).decode(blob.bytes));
            } catch {
              parsed = null;
            }
            if (!parsed || !parsed.ok) continue; // malformed list: its own bytes stay listed, nothing below it
            sub = { list: parsed, sha256: blob.sha256, byteLength: blob.bytes.length };
            folderCache.set(sha, sub);
          }
          queue.push([sub.list, sitePath, [...chain, sha], depth + 1]);
        }
      }
    }
    return { entries, complete, retryAfter: complete ? Infinity : now() + 30_000 };
  }

  function rememberRawServed(siteEntry, cid, info) {
    if (!siteEntry.rawServed) siteEntry.rawServed = new Map();
    const served = siteEntry.rawServed;
    if (!served.has(cid) && served.size >= MAX_RAW_SERVED_PER_SITE) served.delete(served.keys().next().value);
    served.set(cid, { sha256: info.sha256, folderSha256s: info.folderSha256s || [] });
  }

  function makeSubresourceResolvers(siteEntry, rootState, currentFolderEntries = null, currentCanonicalDir = "/") {
    const cidToImmOrPath = new Map();
    if (rootState.kind === "manifest") {
      for (const [sitePath, entry] of Object.entries(rootState.manifest.files)) {
        if (entry.sha256) {
          cidToImmOrPath.set(entry.cid, sitePath);
        }
      }
    } else if (rootState.kind === "links") {
      // Register files from root folder and current folder for listed cid:// resolution
      const addEntries = (dir, entries) => {
        if (!Array.isArray(entries)) return;
        const prefix = !dir || dir === "/" ? "" : dir.replace(/\/+$/, "");
        for (const e of entries) {
          if (e && e.kind === "file" && e.sha256 && SHA256_RE.test(e.sha256)) {
            const p = `${prefix}/${e.name}`;
            if (!cidToImmOrPath.has(e.cid)) cidToImmOrPath.set(e.cid, p);
          }
        }
      };
      addEntries("/", rootState.rootList?.entries);
      addEntries(currentCanonicalDir, currentFolderEntries);
    }

    const resolveAssetUrl = (cleanSitePath) => {
      if (rootState.kind === "manifest") {
        const entry = rootState.manifest.files[cleanSitePath];
        if (entry && entry.sha256) {
          const fname = basename(cleanSitePath);
          return `/_imm/${entry.sha256.toLowerCase()}/${encodePathSegment(fname)}`;
        }
        return null;
      }
      if (rootState.kind === "links") {
        // Synchronous lookup through rootList + already-cached verified folders (zero extra Storage calls)
        const traversedShas = [];
        const res = resolveLinksSync(
          rootState.rootList,
          cleanSitePath,
          (dirCid, dirSha) => {
            const exp = typeof dirSha === "string" ? dirSha.trim().toLowerCase() : "";
            if (!SHA256_RE.test(exp)) return { ok: false, error: "unpinned" };
            if (blocklist.isHashBlocked(exp).blocked) return { ok: false, error: "blocked" };
            const hit = folderCache.get(exp);
            if (!hit) return { ok: false, error: "uncached" };
            traversedShas.push(exp);
            return { ok: true, list: hit.list, sha256: hit.sha256 };
          },
        );
        if (res.ok && res.foldersVerified && res.entry && res.entry.sha256 && SHA256_RE.test(res.entry.sha256)) {
          registerImmEntry(siteEntry, res.entry.sha256, {
            cid: res.entry.cid,
            sitePath: res.resolvedPath,
            folderSha256s: traversedShas,
          });
          return `/_imm/${res.entry.sha256.toLowerCase()}/${encodePathSegment(res.entry.name)}`;
        }
        return null;
      }
      return null;
    };

    // Only resolve cid:// URLs that exist in the site's verified tree; drop unlisted cid://
    const resolveCidUrl = (cid) => {
      const mappedPath = cidToImmOrPath.get(cid);
      return mappedPath || null;
    };

    // True only when cleanSitePath resolves via the site's verified manifest or links tree to a non-blocked file.
    const hasSiteFile = (cleanSitePath) => {
      if (typeof cleanSitePath !== "string" || !cleanSitePath.startsWith("/")) return false;
      if (rootState.kind === "manifest") {
        if (!Object.prototype.hasOwnProperty.call(rootState.manifest.files, cleanSitePath)) return false;
        const entry = rootState.manifest.files[cleanSitePath];
        if (!entry || !entry.sha256 || !SHA256_RE.test(entry.sha256)) return false;
        if (blocklist.isHashBlocked(entry.sha256.toLowerCase()).blocked) return false;
        return true;
      }
      if (rootState.kind === "links") {
        const res = resolveLinksSync(
          rootState.rootList,
          cleanSitePath,
          (_dirCid, dirSha) => {
            const exp = typeof dirSha === "string" ? dirSha.trim().toLowerCase() : "";
            if (!SHA256_RE.test(exp)) return { ok: false, error: "unpinned" };
            if (blocklist.isHashBlocked(exp).blocked) return { ok: false, error: "blocked" };
            const hit = folderCache.get(exp);
            if (!hit) return { ok: false, error: "uncached" };
            return { ok: true, list: hit.list, sha256: hit.sha256 };
          },
        );
        return Boolean(
          res.ok &&
            res.foldersVerified &&
            res.resolvedPath === cleanSitePath &&
            res.entry &&
            res.entry.kind === "file" &&
            res.entry.sha256 &&
            SHA256_RE.test(res.entry.sha256) &&
            !blocklist.isHashBlocked(res.entry.sha256.toLowerCase()).blocked,
        );
      }
      return false;
    };

    return { resolveAssetUrl, resolveCidUrl, hasSiteFile };
  }

  function sendContentResponse(
    req,
    res,
    {
      name,
      rootSha256,
      fileSha256,
      source,
      sitePath,
      rawBytes,
      allowIndex,
      cacheControl,
      etag,
      forceHtml = false,
      allowInlinePdf = false,
      dispositionFilename = null,
      resolveCidUrl = null,
      resolveAssetUrl = null,
      hasSiteFile = null,
    },
  ) {
    assertNotRefusedActiveAsset(sitePath);
    // Content-Type comes ONLY from the extension allowlist (never manifest / Storage / sniffing).
    const served = forceHtml
      ? { contentType: "text/html; charset=utf-8", kind: "html", download: false, allowCors: false }
      : servedTypeForPath(sitePath);
    const kind = served.kind;
    const isSitePdf = allowInlinePdf && !forceHtml && extname(String(sitePath || "")).toLowerCase() === ".pdf";
    const isInlinePdf = isSitePdf && isInlinePdfRequest(req);
    let isDownload = served.download;
    let outContentType = served.contentType;
    let csp = ASSET_HTTP_CSP;
    let frameOptions = "DENY";
    let allowCors = served.allowCors;

    if (kind === "html") {
      outContentType = "text/html; charset=utf-8";
      csp = GATEWAY_HTTP_CSP;
      allowCors = false;
    } else if (kind === "css") {
      outContentType = "text/css; charset=utf-8";
      csp = ASSET_HTTP_CSP;
      allowCors = true;
    } else if (kind === "svg") {
      outContentType = "image/svg+xml; charset=utf-8";
      csp = SVG_HTTP_CSP;
      allowCors = true;
    } else if (isInlinePdf) {
      outContentType = "application/pdf";
      csp = PDF_INLINE_HTTP_CSP;
      frameOptions = "SAMEORIGIN";
      isDownload = false;
      allowCors = false;
    }

    // Sanitized output changes when the sanitizer does, even for the same source bytes: tag the ETag with the
    // sanitizer revision so CDN / browser revalidation after a gateway upgrade gets the new body, not a 304.
    if (kind === "html" || kind === "css" || kind === "svg") {
      etag = /"$/.test(etag) ? `${etag.slice(0, -1)}-${SANITIZER_REVISION}"` : `${etag}-${SANITIZER_REVISION}`;
    } else if (isInlinePdf) {
      etag = /"$/.test(etag) ? `${etag.slice(0, -1)}-inline"` : `${etag}-inline`;
    }

    let outBytes;
    if (kind === "html") {
      const renderKey = `html:${name}:${rootSha256}:${fileSha256}:${source}:${forceHtml ? 1 : 0}:${sitePath}`;
      let cachedRender = renderCache.get(renderKey);
      if (!cachedRender) {
        const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
        const sanitized = sanitizeHtmlWithMeta(text, {
          name,
          hash: rootSha256,
          source,
          sitePath,
          verified: true,
          urlMode: "subdomain",
          gatewayDomain: config.domain,
          abuseUrl: config.abuseUrl,
          resolveCidUrl,
          resolveAssetUrl,
          hasSiteFile,
        });
        cachedRender = { bytes: Buffer.from(sanitized.html, "utf-8"), pdfHost: sanitized.pdfHost };
        renderCache.set(renderKey, cachedRender);
      }
      outBytes = cachedRender.bytes;
      if (cachedRender.pdfHost) {
        csp = GATEWAY_PDF_HOST_HTTP_CSP;
      }
    }

    applySecurityHeaders(res, { allowIndex, csp, allowCors, frameOptions });
    res.setHeader("Cache-Control", cacheControl);
    res.setHeader("ETag", etag);

    if (ifNoneMatchMatches(req.headers["if-none-match"], etag)) {
      res.statusCode = 304;
      res.end();
      return;
    }

    if (kind === "css" || kind === "svg") {
      const renderKey = `${kind}:${name}:${rootSha256}:${fileSha256}:${sitePath}`;
      const cachedRender = renderCache.get(renderKey);
      if (cachedRender) {
        outBytes = Buffer.isBuffer(cachedRender) ? cachedRender : cachedRender.bytes;
      } else {
        const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
        const safeText =
          kind === "css"
            ? sanitizeCss(text, name, {
                sitePath,
                urlMode: "subdomain",
                resolveCidUrl,
                resolveAssetUrl,
              })
            : sanitizeSvg(text, name, {
                sitePath,
                urlMode: "subdomain",
                gatewayDomain: config.domain,
                resolveCidUrl,
                resolveAssetUrl,
              });
        outBytes = Buffer.from(safeText, "utf-8");
        renderCache.set(renderKey, outBytes);
      }
    } else if (kind !== "html") {
      outBytes = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes);
    }

    res.setHeader("Content-Type", outContentType);
    const filename = dispositionFilename || safeDispositionFilename(sitePath);
    if (isInlinePdf) {
      res.setHeader("Content-Disposition", `inline; filename="${filename}"`);
    } else if (isDownload) {
      res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    }
    if (kind !== "html" && kind !== "css" && kind !== "svg") {
      // Unmodified, already hash-verified bytes: byte ranges (media seeking) are cut from this verified copy.
      sendBytesWithRanges(req, res, outBytes, etag);
      return;
    }
    res.setHeader("Content-Length", String(outBytes.length));
    res.statusCode = 200;
    if (req.method === "HEAD") {
      res.end();
    } else {
      res.end(outBytes);
    }
  }

  async function handleRequest(req, res) {
    let parsedHostName = "";
    // Per-request abort: fires when the client goes away or the overall request deadline passes, and cancels any
    // Storage download this request is the last one waiting for.
    const reqController = new AbortController();
    const reqSignal = reqController.signal;
    const deadline = setTimeout(() => {
      reqController.abort(
        new GatewayError(504, "Gateway timeout", "This request took too long. Please retry shortly or open it in LNS Browser.", {
          cacheControl: CACHE_CONTROL_NO_STORE,
        }),
      );
    }, config.requestTimeoutMs);
    deadline.unref?.();
    const onClose = () => {
      if (!res.writableFinished) reqController.abort(new ClientGoneError());
    };
    if (typeof res.on === "function") res.on("close", onClose);
    try {
      await handleRequestInner(req, res, reqSignal, (n) => {
        parsedHostName = n;
      });
    } catch (err) {
      if (err instanceof ClientGoneError || reqSignal.reason instanceof ClientGoneError) {
        try {
          res.destroy?.();
        } catch {}
        return;
      }
      sendErrorResponse(req, res, err, parsedHostName);
    } finally {
      clearTimeout(deadline);
      if (typeof res.off === "function") res.off("close", onClose);
    }
  }

  async function handleRequestInner(req, res, reqSignal, setHostName) {
    {
      // Read the peer address before any await: it can turn undefined once the client disconnects.
      const remoteAddress = req.socket?.remoteAddress;
      await ensureInitialized();

      const rawPathOnly = String(req.url || "/").split("#")[0].split("?")[0] || "/";

      // Loopback-only authenticated cache invalidation hook (`POST /_admin/invalidate`) for `lns publish`
      // so origin `siteCache` is cleared BEFORE Cloudflare is purged. Disabled unless admin token is configured.
      if (
        req.method === "POST" &&
        rawPathOnly === "/_admin/invalidate" &&
        loadedAdminToken &&
        isLoopbackHostHeader(req.headers.host) &&
        isLoopbackRemoteAddress(remoteAddress)
      ) {
        const auth = String(req.headers.authorization || "");
        const m = /^Bearer\s+(\S+)$/i.exec(auth.trim());
        if (!m || !tokensEqual(m[1], loadedAdminToken)) {
          sendStatusPage(req, res, {
            status: 403,
            title: "Forbidden",
            message: "Invalid admin token.",
            cacheControl: CACHE_CONTROL_NO_STORE,
            abuseUrl: config.abuseUrl,
          });
          return;
        }
        let body;
        try {
          const raw = await readRequestBodyCapped(req, 4096);
          body = JSON.parse(raw.toString("utf-8") || "{}");
        } catch {
          sendStatusPage(req, res, {
            status: 400,
            title: "Bad request",
            message: "Invalid invalidation payload.",
            cacheControl: CACHE_CONTROL_NO_STORE,
            abuseUrl: config.abuseUrl,
          });
          return;
        }
        const target = typeof body?.name === "string" ? body.name.trim().toLowerCase() : "";
        if (target === "*") {
          clearSiteCache(null, { soft: true });
        } else if (isValidName(target)) {
          clearSiteCache(target, { soft: true });
        } else {
          sendStatusPage(req, res, {
            status: 400,
            title: "Bad request",
            message: "Invalid LNS name.",
            cacheControl: CACHE_CONTROL_NO_STORE,
            abuseUrl: config.abuseUrl,
          });
          return;
        }
        applySecurityHeaders(res, { allowIndex: false, csp: ASSET_HTTP_CSP, allowCors: false });
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.setHeader("Cache-Control", CACHE_CONTROL_NO_STORE);
        const out = Buffer.from(JSON.stringify({ ok: true, invalidated: target }), "utf-8");
        res.setHeader("Content-Length", String(out.length));
        res.statusCode = 200;
        res.end(out);
        return;
      }

      if (req.method !== "GET" && req.method !== "HEAD") {
        sendStatusPage(req, res, {
          status: 405,
          title: "Method not allowed",
          message: "Only GET and HEAD requests are supported.",
          cacheControl: CACHE_CONTROL_NO_STORE,
          abuseUrl: config.abuseUrl,
          allowHeader: "GET, HEAD",
        });
        return;
      }

      const hostInfo = parseGatewayHost(req.headers.host, config.domain);
      if (!hostInfo.ok) {
        sendStatusPage(req, res, {
          status: 404,
          title: "Not found",
          message: "No LNS site is served at this host.",
          cacheControl: CACHE_CONTROL_NOT_FOUND,
          abuseUrl: config.abuseUrl,
        });
        return;
      }

      const name = hostInfo.name;
      setHostName(name);

      // One URL per file: non-canonical spellings (%62rowser, %2F, lowercase hex, dot segments, //) are 404s,
      // so they cannot be used to bust the CDN cache and pull the same bytes from origin again and again.
      const reqPath = isCanonicalRequestPath(rawPathOnly) ? safeDecodeRequestPath(req.url) : null;
      if (reqPath === null) {
        sendStatusPage(req, res, {
          status: 404,
          title: "Invalid path",
          message: "The requested path is invalid.",
          cacheControl: CACHE_CONTROL_NOT_FOUND,
          abuseUrl: config.abuseUrl,
          name,
        });
        return;
      }

      // Blocklist check by name BEFORE Argon2id or LEZ lookup (for subnames, also block if parent is blocked)
      await blocklist.maybeReload();
      if (
        blocklist.isNameBlocked(name).blocked ||
        (hostInfo.parent && blocklist.isNameBlocked(hostInfo.parent).blocked)
      ) {
        sendStatusPage(req, res, {
          status: 451,
          title: "Site removed",
          message: `lns://${name} has been removed from this gateway.`,
          cacheControl: CACHE_CONTROL_BLOCKED,
          abuseUrl: config.abuseUrl,
          name,
        });
        return;
      }

      // `/.lez/<cid>`: a file stored in LEZ transactions (lez-chunk CID), shown with its type on any name's
      // host, whatever that name points at. Fetched from LEZ and fully verified (lezchunk.mjs) before a byte
      // is served; the response is immutable (the CID fixes the bytes), so the CDN keeps it.
      if (reqPath === "/robots.txt") {
        applySecurityHeaders(res, { allowIndex: false, csp: GATEWAY_HTTP_CSP, allowCors: false });
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.setHeader("Cache-Control", CACHE_CONTROL_SHORT);
        res.writeHead(200);
        res.end(req.method === "HEAD" ? undefined : "User-agent: *\nAllow: /\n");
        return;
      }
      const cardMatch = /^\/\.lez\/([^/]+)\/card\.jpg$/.exec(reqPath);
      if (cardMatch) {
        const cid = decodeURIComponent(cardMatch[1]);
        if (!lezChunkHashFromCid(cid)) {
          sendNoSitePage(req, res);
          return;
        }
        let file = lezFileCache.get(cid);
        if (!file) {
          file = await lezFileSingleFlight.run(`lezfile:${cid}`, () => fetchLezChunkFile(config.sequencer, cid, { fetchImpl }));
          lezFileCache.set(cid, file);
        }
        const jpeg = await lezCardJpeg(cid, file);
        applySecurityHeaders(res, { allowIndex: false, csp: ASSET_HTTP_CSP, allowCors: true });
        res.setHeader("Content-Type", "image/jpeg");
        res.setHeader("Cache-Control", CACHE_CONTROL_IMMUTABLE);
        res.setHeader("Content-Length", String(jpeg.length));
        res.writeHead(200);
        res.end(req.method === "HEAD" ? undefined : jpeg);
        return;
      }
      if (reqPath.startsWith("/.lez/")) {
        const cid = decodeURIComponent(reqPath.slice("/.lez/".length).replace(/\/+$/, ""));
        if (!lezChunkHashFromCid(cid)) {
          sendNoSitePage(req, res);
          return;
        }
        await serveLezFile(req, res, name, cid);
        return;
      }

      // `/.lns/` is the gateway's own namespace: only `/.lns/raw/<cid>` exists there; anything else is the
      // same no-site page, without a chain lookup.
      const rawMatch = reqPath.startsWith(RAW_PREFIX) ? RAW_PATH_RE.exec(reqPath) : null;
      if (reqPath.startsWith(RAW_PREFIX) && !rawMatch) {
        sendNoSitePage(req, res);
        return;
      }

      const siteEntry = await resolveSiteEntry(name);
      if (!siteEntry) {
        sendNoSitePage(req, res);
        return;
      }

      const texts = siteEntry.record.texts || {};
      if (String(texts.gateway || "").trim().toLowerCase() === "off") {
        sendNoSitePage(req, res);
        return;
      }

      // A name whose file lives on LEZ (lez-chunk): a page goes through the normal site path below (its
      // record is given the CID); any other file (an image, a PDF…) is served itself at the root.
      const lezCid = lezCidOfRecord(siteEntry.record);
      if (lezCid) {
        if (siteEntry.record.cid !== lezCid) siteEntry.record = { ...siteEntry.record, cid: lezCid };
        const cleanRoot = normalizeSitePath(reqPath);
        if (cleanRoot === "/" || cleanRoot === "/index.html") {
          const peek = lezFileCache.get(lezCid) || (await lezFileSingleFlight.run(`lezfile:${lezCid}`, async () => {
            try {
              return await fetchLezChunkFile(config.sequencer, lezCid, { fetchImpl });
            } catch (err) {
              throw new GatewayError(502, "File failed its check on LEZ", `This file on LEZ failed its check: ${err && err.message ? err.message : err}`);
            }
          }));
          lezFileCache.set(lezCid, peek);
          const bareType = String(peek.mime || "").split(";")[0].trim().toLowerCase();
          if (["image/jpeg", "image/png", "image/gif", "image/webp"].includes(bareType)) {
            await serveLezImagePage(req, res, name, lezCid, peek);
            return;
          }
          if (bareType === "application/pdf") {
            serveLezPdfPage(req, res, name, lezCid, peek);
            return;
          }
          if (/^(video|audio)\/[a-z0-9.+-]+$/.test(bareType)) {
            serveLezMediaPage(req, res, name, lezCid, bareType);
            return;
          }
          // A ChunkTech folder site: its root is a links list; fall through to the site path below.
          const isFolderList = bareType === "text/vnd.logos.lns-links" || isLinksListText(new TextDecoder("utf-8", { fatal: false }).decode(peek.bytes.subarray(0, 64)));
          if (!isFolderList && bareType !== "text/html" && bareType !== "text/plain") {
            // The name can point elsewhere later: short cache here; /.lez/<cid> stays immutable.
            await serveLezFile(req, res, name, lezCid, CACHE_CONTROL_SHORT);
            return;
          }
        }
      }

      const allowIndex = String(texts["gateway.index"] || "").trim().toLowerCase() === "on";
      const rootState = await loadSiteRoot(siteEntry, reqSignal);
      if (!rootState) {
        sendNoSitePage(req, res);
        return;
      }

      // Route 0: raw stored bytes of one blob of the CURRENT tree (`/.lns/raw/<cid>`), for clients that verify
      // every byte themselves (the Names Browser on a phone with no Storage node). Never sanitized or rewritten.
      if (rawMatch) {
        const cid = rawMatch[1];
        const index = await getRawIndex(siteEntry, rootState, reqSignal);
        const info = index.entries.get(cid);
        if (!info) {
          if (!index.complete) {
            throw new GatewayError(502, "Site tree incomplete", "Part of this site could not be fetched right now. Please retry shortly.", {
              cacheControl: CACHE_CONTROL_NO_STORE,
            });
          }
          sendNoSitePage(req, res);
          return;
        }
        const folderBlocked = info.folderSha256s.some((fs) => blocklist.isHashBlocked(fs).blocked);
        if (blocklist.isHashBlocked(info.sha256).blocked || folderBlocked) {
          sendStatusPage(req, res, {
            status: 451,
            title: "Site removed",
            message: "This content has been removed from this gateway.",
            cacheControl: CACHE_CONTROL_BLOCKED,
            abuseUrl: config.abuseUrl,
            name,
          });
          return;
        }
        if (info.size !== null && info.size !== undefined && info.size > info.maxBytes) throw tooLargeError(info.maxBytes);
        // fetchVerifiedBlob checks the bytes against the pinned SHA-256 before anything is sent.
        const blob = await fetchVerifiedBlob(cid, info.sha256, {
          maxBytes: info.maxBytes,
          expectedSize: info.size ?? null,
          site: name,
          signal: reqSignal,
        });
        if (sha256Hex(blob.bytes) !== info.sha256) {
          throw new GatewayError(502, "Integrity check failed", "Content SHA-256 did not match its pinned hash.");
        }
        rememberRawServed(siteEntry, cid, info);
        const etag = `"${info.sha256}"`;
        applySecurityHeaders(res, { allowIndex: false, csp: RAW_HTTP_CSP, allowCors: true });
        res.setHeader("Cache-Control", CACHE_CONTROL_IMMUTABLE);
        res.setHeader("ETag", etag);
        res.setHeader("X-LNS-SHA256", info.sha256);
        if (ifNoneMatchMatches(req.headers["if-none-match"], etag)) {
          res.statusCode = 304;
          res.end();
          return;
        }
        res.setHeader("Content-Type", "application/octet-stream");
        res.setHeader("Content-Disposition", `attachment; filename="${cid}"`);
        sendBytesWithRanges(req, res, blob.bytes, etag);
        return;
      }

      // Route 1: Content-addressed immutable asset (`/_imm/<sha256>/<filename>`)
      const immMatch = IMM_PATH_RE.exec(reqPath);
      if (immMatch) {
        const wantedSha = immMatch[1].toLowerCase();
        const nowMs = now();
        const immEntry = siteEntry.immEntries ? siteEntry.immEntries.get(wantedSha) : null;
        // The file name must be exactly the asset's own name: `/_imm/<sha>/<anything>` is not a cache-buster.
        // Return `no-store` on `/_imm/` 404s for valid existing sites so cold-start subfolder asset misses never poison CDN.
        if (!immEntry || nowMs >= immEntry.expiresAt || immMatch[2] !== basename(immEntry.sitePath)) {
          sendStatusPage(req, res, {
            status: 404,
            title: "Not found",
            message: "The requested immutable asset was not found for this site.",
            cacheControl: CACHE_CONTROL_NO_STORE,
            abuseUrl: config.abuseUrl,
            name,
          });
          return;
        }
        const immFolderBlocked =
          Array.isArray(immEntry.folderSha256s) &&
          immEntry.folderSha256s.some((folderSha) => blocklist.isHashBlocked(folderSha).blocked);
        if (blocklist.isHashBlocked(wantedSha).blocked || immFolderBlocked) {
          sendStatusPage(req, res, {
            status: 451,
            title: "Site removed",
            message: "This content has been removed from this gateway.",
            cacheControl: CACHE_CONTROL_BLOCKED,
            abuseUrl: config.abuseUrl,
            name,
          });
          return;
        }
        const maxBytes = maxBytesForSitePath(immEntry.sitePath, config);
        assertNotRefusedActiveAsset(immEntry.sitePath);
        const blob = await fetchVerifiedBlob(immEntry.cid, wantedSha, {
          maxBytes,
          expectedSize: immEntry.size ?? null,
          site: name,
          signal: reqSignal,
        });
        const { resolveAssetUrl, resolveCidUrl, hasSiteFile } = makeSubresourceResolvers(siteEntry, rootState);
        sendContentResponse(req, res, {
          name,
          rootSha256: rootState.rootSha256,
          fileSha256: wantedSha,
          source: rootState.source,
          sitePath: immEntry.sitePath,
          rawBytes: blob.bytes,
          allowIndex,
          cacheControl: CACHE_CONTROL_IMMUTABLE,
          etag: `"${wantedSha}"`,
          allowInlinePdf: true,
          resolveCidUrl,
          resolveAssetUrl,
          hasSiteFile,
        });
        return;
      }

      // Route 2: Single-file CID or on-chain single page
      if (rootState.kind === "single") {
        const cleanPath = normalizeSitePath(reqPath);
        if (cleanPath !== "/" && cleanPath !== "/index.html") {
          sendStatusPage(req, res, {
            status: 404,
            title: "Not found",
            message: `That path does not exist on lns://${name}.`,
            cacheControl: CACHE_CONTROL_NOT_FOUND,
            abuseUrl: config.abuseUrl,
            name,
          });
          return;
        }
        const bare = bareMimeType(rootState.contentType);
        const rawHtmlBytes =
          bare === "text/plain"
            ? Buffer.from(
                wrapPlainTextAsHtml(name, new TextDecoder("utf-8", { fatal: false }).decode(rootState.bytes)),
                "utf-8",
              )
            : rootState.bytes;
        sendContentResponse(req, res, {
          name,
          rootSha256: rootState.rootSha256,
          fileSha256: rootState.rootSha256,
          source: rootState.source,
          sitePath: "/index.html",
          rawBytes: rawHtmlBytes,
          allowIndex,
          cacheControl: CACHE_CONTROL_SHORT,
          etag: `"html-${rootState.rootSha256.slice(0, 24)}"`,
          forceHtml: true,
        });
        return;
      }

      // Route 3: Per-folder `lns-links/1` site
      if (rootState.kind === "links") {
        const loadFolderList = async (cid, expectedSha256) => {
          const blob = await fetchVerifiedBlob(cid, expectedSha256, {
            maxBytes: Math.min(config.maxInlineBytes, MAX_LINKS_OR_MANIFEST_BYTES),
            site: name,
            signal: reqSignal,
          });
          let text;
          try {
            text = new TextDecoder("utf-8", { fatal: true }).decode(blob.bytes);
          } catch {
            throw new GatewayError(502, "Invalid folder list", "Subfolder list is not valid UTF-8.");
          }
          const parsed = parseLinksList(text);
          if (!parsed.ok) {
            throw new GatewayError(502, "Invalid folder list", "A subfolder lns-links/1 list is malformed.");
          }
          return { list: parsed, sha256: blob.sha256, byteLength: blob.bytes.length };
        };

        const resolved = await resolveLinksTree(rootState.rootList, reqPath, loadFolderList, folderCache, {
          requireSha256: true,
          keyBySha256: true,
          onFolderSha: (folderSha) => {
            if (blocklist.isHashBlocked(folderSha).blocked) {
              throw new GatewayError(451, "Site removed", "This content has been removed from this gateway.", {
                code: "GATEWAY_BLOCKED",
                cacheControl: CACHE_CONTROL_BLOCKED,
              });
            }
          },
        });

        if (!resolved.ok) {
          if (resolved.status === "not_found" || resolved.status === "invalid") {
            sendStatusPage(req, res, {
              status: 404,
              title: "Not found",
              message: `That path does not exist on lns://${name}.`,
              cacheControl: CACHE_CONTROL_NOT_FOUND,
              abuseUrl: config.abuseUrl,
              name,
            });
            return;
          }
          throw new GatewayError(502, "Site resolution failed", "Could not verify site folder tree.");
        }

        registerFolderImmEntries(siteEntry, resolved.canonicalDir, resolved.folderEntries, resolved.folderSha256s);

        const entry = resolved.entry;
        const targetSha = entry.sha256 ? entry.sha256.toLowerCase() : "";
        if (!SHA256_RE.test(targetSha)) {
          throw new GatewayError(502, "Unverified file", "Requested file is missing a pinned SHA-256 hash.");
        }
        if (blocklist.isHashBlocked(targetSha).blocked) {
          sendStatusPage(req, res, {
            status: 451,
            title: "Site removed",
            message: "This content has been removed from this gateway.",
            cacheControl: CACHE_CONTROL_BLOCKED,
            abuseUrl: config.abuseUrl,
            name,
          });
          return;
        }

        const sitePath = resolved.resolvedPath;
        assertNotRefusedActiveAsset(sitePath);

        const maxBytes = maxBytesForSitePath(sitePath, config);
        const blob = await fetchVerifiedBlob(entry.cid, targetSha, { maxBytes, site: name, signal: reqSignal });

        const { resolveAssetUrl, resolveCidUrl, hasSiteFile } = makeSubresourceResolvers(
          siteEntry,
          rootState,
          resolved.folderEntries,
          resolved.canonicalDir,
        );
        const kind = servedTypeForPath(sitePath).kind;
        if (kind === "html") {
          const htmlForPrefetch = new TextDecoder("utf-8", { fatal: false }).decode(blob.bytes);
          const candidatePdfs = extractCandidatePdfIframePaths(htmlForPrefetch, sitePath);
          for (const pdfPath of candidatePdfs) {
            if (!hasSiteFile(pdfPath)) {
              try {
                await resolveLinksTree(rootState.rootList, pdfPath, loadFolderList, folderCache, {
                  requireSha256: true,
                  keyBySha256: true,
                  onFolderSha: (folderSha) => {
                    if (blocklist.isHashBlocked(folderSha).blocked) {
                      throw new GatewayError(451, "Site removed", "This content has been removed from this gateway.", {
                        code: "GATEWAY_BLOCKED",
                        cacheControl: CACHE_CONTROL_BLOCKED,
                      });
                    }
                  },
                });
              } catch (err) {
                if (err instanceof ClientGoneError || reqSignal.aborted) throw err;
              }
            }
          }
        }
        const etag =
          kind === "html"
            ? `"html-${rootState.rootSha256.slice(0, 16)}-${targetSha.slice(0, 16)}"`
            : `"${targetSha}"`;

        sendContentResponse(req, res, {
          name,
          rootSha256: rootState.rootSha256,
          fileSha256: targetSha,
          source: rootState.source,
          sitePath,
          rawBytes: blob.bytes,
          allowIndex,
          cacheControl: CACHE_CONTROL_SHORT,
          etag,
          allowInlinePdf: true,
          resolveCidUrl,
          resolveAssetUrl,
          hasSiteFile,
        });
        return;
      }

      // Route 4: Legacy v1 `lns-site-manifest`
      if (rootState.kind === "manifest") {
        const cleanPath = normalizeSitePath(reqPath);
        const files = rootState.manifest.files;
        let matchedPath = null;
        if (cleanPath === "/") {
          if (files[rootState.manifest.index]) matchedPath = rootState.manifest.index;
          else if (files["/index.html"]) matchedPath = "/index.html";
        } else if (files[cleanPath]) {
          matchedPath = cleanPath;
        } else if (cleanPath.endsWith("/") && files[`${cleanPath}index.html`]) {
          matchedPath = `${cleanPath}index.html`;
        } else if (!cleanPath.endsWith("/") && files[`${cleanPath}/index.html`]) {
          matchedPath = `${cleanPath}/index.html`;
        }

        if (!matchedPath) {
          sendStatusPage(req, res, {
            status: 404,
            title: "Not found",
            message: `That path does not exist on lns://${name}.`,
            cacheControl: CACHE_CONTROL_NOT_FOUND,
            abuseUrl: config.abuseUrl,
            name,
          });
          return;
        }

        const entry = files[matchedPath];
        if (!entry.sha256 || !SHA256_RE.test(entry.sha256)) {
          throw new GatewayError(502, "Unverified file", "Manifest entry is missing a pinned SHA-256 hash.");
        }
        const targetSha = entry.sha256.toLowerCase();
        if (blocklist.isHashBlocked(targetSha).blocked) {
          sendStatusPage(req, res, {
            status: 451,
            title: "Site removed",
            message: "This content has been removed from this gateway.",
            cacheControl: CACHE_CONTROL_BLOCKED,
            abuseUrl: config.abuseUrl,
            name,
          });
          return;
        }

        // The manifest's own `contentType` is ignored: the served type comes from the extension only.
        assertNotRefusedActiveAsset(matchedPath);

        const maxBytes = maxBytesForSitePath(matchedPath, config);
        if (entry.size !== null && entry.size > maxBytes) {
          throw new GatewayError(
            413,
            "File too large",
            `This file exceeds the gateway size limit (${maxBytes} bytes). Open it in LNS Browser instead.`,
            { cacheControl: CACHE_CONTROL_NOT_FOUND },
          );
        }

        const blob = await fetchVerifiedBlob(entry.cid, targetSha, {
          maxBytes,
          expectedSize: entry.size,
          site: name,
          signal: reqSignal,
        });

        const { resolveAssetUrl, resolveCidUrl, hasSiteFile } = makeSubresourceResolvers(siteEntry, rootState);
        const kind = servedTypeForPath(matchedPath).kind;
        const etag =
          kind === "html"
            ? `"html-${rootState.rootSha256.slice(0, 16)}-${targetSha.slice(0, 16)}"`
            : `"${targetSha}"`;

        sendContentResponse(req, res, {
          name,
          rootSha256: rootState.rootSha256,
          fileSha256: targetSha,
          source: rootState.source,
          sitePath: matchedPath,
          rawBytes: blob.bytes,
          allowIndex,
          cacheControl: CACHE_CONTROL_SHORT,
          etag,
          allowInlinePdf: true,
          resolveCidUrl,
          resolveAssetUrl,
          hasSiteFile,
        });
        return;
      }

      sendStatusPage(req, res, {
        status: 404,
        title: "Not found",
        message: "Page not found.",
        cacheControl: CACHE_CONTROL_NOT_FOUND,
        abuseUrl: config.abuseUrl,
        name,
      });
    }
  }

  function sendErrorResponse(req, res, err, parsedHostName) {
    {
      if (res.headersSent) {
        try {
          res.end();
        } catch {}
        return;
      }
      if (err instanceof FloodBusyError) {
        sendStatusPage(req, res, {
          status: 503,
          title: "Gateway busy",
          message: "The gateway is temporarily busy resolving new names. Please retry shortly.",
          cacheControl: CACHE_CONTROL_NO_STORE,
          retryAfter: err.retryAfterSeconds,
          abuseUrl: config.abuseUrl,
          name: parsedHostName,
        });
        return;
      }
      if (err instanceof GatewayError) {
        sendStatusPage(req, res, {
          status: err.status,
          title: err.title,
          message: err.message,
          cacheControl: err.cacheControl,
          retryAfter: err.retryAfter,
          abuseUrl: config.abuseUrl,
          name: parsedHostName,
        });
        return;
      }
      sendStatusPage(req, res, {
        status: 502,
        title: "Bad gateway",
        message: "An unexpected error occurred while serving this site.",
        cacheControl: CACHE_CONTROL_NO_STORE,
        abuseUrl: config.abuseUrl,
        name: parsedHostName,
      });
    }
  }

  return {
    config,
    flood,
    blocklist,
    storage: storageClient,
    folderCache,
    blobCache,
    renderCache,
    ensureInitialized,
    handleRequest,
    clearSiteCache,
    async flushPurges() {
      await Promise.all(Array.from(pendingPurges));
    },
    async close() {
      await Promise.all(Array.from(pendingPurges));
      await flood.flush();
    },
  };
}

/**
 * Creates a Node `http.Server` bound to `createGatewayHandler(options)` with bounded timeouts and connection cap.
 */
export function createGatewayServer(options = {}) {
  const gateway = createGatewayHandler(options);
  const server = http.createServer((req, res) => {
    gateway.handleRequest(req, res);
  });
  server.requestTimeout = gateway.config.requestTimeoutMs;
  server.headersTimeout = Math.min(10_000, gateway.config.requestTimeoutMs);
  server.keepAliveTimeout = 15_000;
  server.maxConnections = gateway.config.maxConnections;
  return { server, gateway };
}

function isExecutedDirectly() {
  if (!process.argv[1]) return false;
  const selfPath = fileURLToPath(import.meta.url);
  try {
    return realpathSync(selfPath) === realpathSync(resolve(process.argv[1]));
  } catch {
    return selfPath === resolve(process.argv[1]);
  }
}

if (isExecutedDirectly()) {
  const { server, gateway } = createGatewayServer();
  await gateway.ensureInitialized();

  process.on("SIGHUP", () => {
    gateway.clearSiteCache();
    gateway.blocklist.reload().catch(() => {});
  });

  const shutdown = async () => {
    server.close();
    await gateway.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  server.listen(gateway.config.port, gateway.config.host, () => {
    console.log(
      `lns-gateway serving *.${gateway.config.domain} on http://${gateway.config.host}:${gateway.config.port}`,
    );
  });
}
