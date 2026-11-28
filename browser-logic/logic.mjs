// Pure JS helpers for the native Basecamp LNS Web Browser QML view (tested under Node).
// Note: Qt QML's QV4 engine does NOT support ES2018 regex lookbehind (`(?<!...)`), TextDecoder,
// or atob, so everything here is self-contained ES5/ES6-safe JS.

const NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const CID_RE = /^[A-Za-z0-9]{8,128}$/;
const SHA256_RE = /^[0-9a-f]{64}$/i;
const CTRL_RE = /[\x00-\x1f\x7f-\x9f]/;
const BIDI_OR_CTRL_RE = /[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/;
const BIDI_OR_CTRL_GLOBAL_RE = /[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;
const PRIVATE_SITE_FONT_RE = /^lns-[0-9a-f]{12}$/i;
const B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export const LINKS_HEADER = "# lns-links/1";
export const LINKS_CONTENT_TYPE = "text/vnd.logos.lns-links";
export const MAX_ONCHAIN_LINKS_BYTES = 10 * 1024;
export const MAX_LINKS_DEPTH = 32;
export const MAX_LINKS_LIST_BYTES = 2 * 1024 * 1024;
export const MAX_LINKS_ENTRIES = 10000;
export const MAX_URL_BYTES = 2048;
export const DEFAULT_MAX_CONCURRENT_PREFETCH = 6;
export const MAX_SVG_OPS = 256;
export const MAX_SVG_USE_EXPANSIONS = 64;
export const MAX_SVG_TOTAL_PATH_BYTES = 64 * 1024;
export const MAX_SVG_CANVAS_DIM = 2048;
export const MAX_SVG_VIEWBOX_RATIO = 100;
export const MAX_SVG_POLYGON_TOKENS = 4096;
export const MAX_SVG_DEFS = 128;
export const MAX_PAGE_SVG_OPS = 1024;
export const MAX_PAGE_SVG_PATH_BYTES = 128 * 1024;
export const MAX_IMAGE_DIM = 4096;
export const MAX_IMAGE_PIXELS = 16 * 1024 * 1024;
export const MAX_DECODED_IMAGE_DIM = 2048;
export const MAX_PAGE_IMAGE_PIXELS = 64 * 1024 * 1024;
export const MAX_DOWNLOADS_BAR_ITEMS = 16;
export const MAX_DOWNLOAD_LABEL_LEN = 48;
export const MAX_FALLBACK_BLOCKS = 256;
export const MAX_FALLBACK_IMAGES = 64;
export const MAX_TREE_WALK_NODES = 8192;
export const MAX_TREE_WALK_DEPTH = 128;
export const MAX_MEM_CACHE_ENTRIES = 128;
export const MAX_AVATAR_DATA_URL_BYTES = 12 * 1024;
export const MAX_NAV_DROPDOWN_ITEMS = 15;
export const INTERNAL_HISTORY_URL = "internal:history";
export const INTERNAL_HOME_URL = "internal:home";

export const DEFAULT_FAVORITES = [
  { url: "lns://nameswallet", title: "Names Wallet", name: "nameswallet" },
  { url: "lns://helloworld", title: "Hello World", name: "helloworld" },
];

export const DEFAULT_STORAGE_SEED_PEERS = [
  "16Uiu2HAmV94WU11PJqTHQJ5zaMmo4phh8M6ZQkEnBmSE2xE2uJio /ip4/69.117.214.37/tcp/8173",
];

export const STORAGE_FIRST_ROOT_TIMEOUT_MS = 60000;
export const STORAGE_RETRY_TIMEOUT_MS = 30000;
export const STORAGE_ASSET_TIMEOUT_MS = 25000;
export const STORAGE_MAX_RETRIES = 6;
export const STORAGE_RETRY_BASE_MS = 2000;
export const STORAGE_RETRY_MAX_MS = 30000;
// Round 3 Finding 7: the core's storage download call may run up to 60 s, so QML must not
// abort a staged save before that (plus slack), or the `.part` file outlives its owner.
export const STAGED_SAVE_TIMEOUT_MS = 70000;
// Round 3 Finding 4: a successful peer dial is reused for this long before it is refreshed.
export const STORAGE_PEER_REDIAL_MS = 5 * 60 * 1000;
// Round 3 Finding 7: the core reaps orphaned `.part` staging files older than this.
export const STALE_PART_MAX_AGE_SECS = 15 * 60;

export function hasBidiOrControlChars(raw) {
  return BIDI_OR_CTRL_RE.test(String(raw === undefined || raw === null ? "" : raw));
}

export function sanitizeFilenameDisplay(raw) {
  return String(raw === undefined || raw === null ? "" : raw)
    .replace(BIDI_OR_CTRL_GLOBAL_RE, "")
    .trim();
}

export function isValidSha256(raw) {
  return typeof raw === "string" && SHA256_RE.test(raw.trim());
}

export function isArrayLike(x) {
  if (Array.isArray(x)) return true;
  if (!x || typeof x !== "object") return false;
  if (typeof x.length !== "number" || x.length < 0 || !isFinite(x.length) || Math.floor(x.length) !== x.length) {
    return false;
  }
  if (x.length === 0) {
    for (const k in x) {
      if (Object.prototype.hasOwnProperty.call(x, k) && k !== "length") return false;
    }
    return true;
  }
  return 0 in x || x[0] !== undefined;
}

export function toArray(x) {
  if (Array.isArray(x)) return x;
  if (!isArrayLike(x)) return [];
  const out = [];
  for (let i = 0; i < x.length; i++) out.push(x[i]);
  return out;
}

export function normalizeModuleValue(val, depth) {
  const d = depth || 0;
  if (val === null || val === undefined || typeof val !== "object" || d > 12) return val;
  if (isArrayLike(val)) {
    const arr = [];
    for (let i = 0; i < val.length; i++) {
      arr.push(normalizeModuleValue(val[i], d + 1));
    }
    return arr;
  }
  const out = {};
  const keys = Object.keys(val);
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    out[k] = normalizeModuleValue(val[k], d + 1);
  }
  return out;
}

export function answer(reply) {
  let cur = reply;
  for (let depth = 0; depth < 3 && typeof cur === "string"; depth++) {
    try {
      cur = JSON.parse(cur);
    } catch (e) {
      break;
    }
  }
  if (cur === undefined || cur === null || cur === "") {
    return { ok: false, error: "empty reply from core module" };
  }
  if (typeof cur === "boolean") {
    return { ok: true, value: cur };
  }
  if (typeof cur !== "object") {
    return { ok: false, error: "unexpected reply from core module: " + String(cur) };
  }
  cur = normalizeModuleValue(cur);
  if (cur.success === true) return { ok: true, value: cur.value };
  if (cur.success === false) {
    return {
      ok: false,
      error: String(cur.error || cur.message || JSON.stringify(cur)),
    };
  }
  if (cur.error || (cur.code && cur.message)) {
    return {
      ok: false,
      error: String(cur.error || cur.message || JSON.stringify(cur)),
    };
  }
  return { ok: true, value: cur };
}

export function parseStorageEventPayload(data) {
  let raw = data;
  // Unwrap Qt QVariantList (array-like object where Array.isArray can be false in QV4),
  // real JS Arrays, and single/double-encoded JSON strings, e.g. ["{\"message\":\"\",\"success\":true}"].
  for (let depth = 0; depth < 4; depth++) {
    if (raw === null || raw === undefined) return null;
    if (typeof raw === "string") {
      try {
        raw = JSON.parse(raw);
        continue;
      } catch (e) {
        return null;
      }
    }
    if (isArrayLike(raw)) {
      if (raw.length === 0) return null;
      raw = raw[0];
      continue;
    }
    break;
  }
  return raw && typeof raw === "object" && !isArrayLike(raw) ? normalizeModuleValue(raw) : null;
}

export function isPort8080Url(url) {
  return /^https?:\/\/(?:127\.0\.0\.1|localhost):8080(?:\/|$)/i.test(String(url || "").trim());
}

/**
 * Parses a multiline "Storage peers" string (one per line: `peerId /ip4/…/tcp/…`).
 * Blank lines and `#` comments are skipped.
 */
export function parseStoragePeers(rawText) {
  const lines = String(rawText || "").split(/\r?\n/);
  const peers = [];
  const errors = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.charAt(0) === "#") continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) {
      errors.push("Line " + (i + 1) + ": expected `peerId /ip4/…/tcp/…`");
      continue;
    }
    const peerId = parts[0];
    if (!/^[A-Za-z0-9]{16,128}$/.test(peerId)) {
      errors.push("Line " + (i + 1) + ": invalid peerId `" + peerId + "`");
      continue;
    }
    const addrs = [];
    let badAddr = "";
    for (let j = 1; j < parts.length; j++) {
      const a = parts[j];
      if (a.charAt(0) !== "/" || a.length < 4) {
        badAddr = a;
        break;
      }
      addrs.push(a);
    }
    if (badAddr) {
      errors.push("Line " + (i + 1) + ": invalid address `" + badAddr + "` (expected /ip4/…/tcp/…)");
      continue;
    }
    peers.push({ peerId: peerId, addrs: addrs, line: parts.join(" ") });
  }
  return { ok: errors.length === 0, peers: peers, errors: errors };
}

/**
 * Resolves the effective Logos Storage peer list.
 * When the user's setting is empty (or comments/whitespace only), falls back to
 * `DEFAULT_STORAGE_SEED_PEERS`. Any non-empty user list completely replaces the default.
 */
export function resolveEffectiveStoragePeers(rawText, useDefaultSeed) {
  const parsed = parseStoragePeers(rawText);
  if (!parsed.ok) {
    return { ok: false, peers: [], errors: parsed.errors, usingDefault: false, seedDisabled: false };
  }
  if (parsed.peers.length > 0) {
    return { ok: true, peers: parsed.peers, errors: [], usingDefault: false, seedDisabled: false };
  }
  // Round 3 Finding 4: the built-in seed peer can be switched off in Settings (on by default).
  if (useDefaultSeed === false) {
    return { ok: true, peers: [], errors: [], usingDefault: false, seedDisabled: true };
  }
  const defParsed = parseStoragePeers(DEFAULT_STORAGE_SEED_PEERS.join("\n"));
  return {
    ok: defParsed.ok,
    peers: defParsed.peers,
    errors: defParsed.errors,
    usingDefault: true,
    seedDisabled: false,
  };
}

export function getStorageDownloadTimeoutMs(purpose, attempt) {
  const p = String(purpose || "page");
  if (p === "asset" || p === "asset_dir") {
    return STORAGE_ASSET_TIMEOUT_MS;
  }
  const a = Number(attempt) || 0;
  return a <= 0 ? STORAGE_FIRST_ROOT_TIMEOUT_MS : STORAGE_RETRY_TIMEOUT_MS;
}

export function getStorageRetryDelayMs(retryNumber) {
  const n = Math.max(1, Math.floor(Number(retryNumber) || 1));
  const delay = STORAGE_RETRY_BASE_MS * Math.pow(2, n - 1);
  return Math.min(STORAGE_RETRY_MAX_MS, delay);
}

export function isNonRetryableStorageError(detail) {
  const lower = String(detail || "").trim().toLowerCase();
  if (!lower) return false;
  return (
    lower.indexOf("sha-256 mismatch") !== -1 ||
    lower.indexOf("integrity mismatch") !== -1 ||
    lower.indexOf("unverified file skipped") !== -1 ||
    lower.indexOf("invalid lns-links/1") !== -1 ||
    lower.indexOf("invalid utf-8") !== -1 ||
    lower.indexOf("exceeds limit") !== -1 ||
    lower.indexOf("conflicting concurrent download") !== -1 ||
    lower.indexOf("call refused") !== -1 ||
    lower.indexOf("expected integer") !== -1 ||
    lower.indexOf("invalid_args") !== -1 ||
    lower.indexOf("invalid arg") !== -1 ||
    lower.indexOf("unknown method") !== -1 ||
    lower.indexOf("unauthorized") !== -1 ||
    lower.indexOf("refused:") !== -1 ||
    lower.indexOf("folder nesting exceeds") !== -1
  );
}

export function formatStorageRetryNotice(attempt, maxRetries, delayMs) {
  const a = Math.max(1, Math.floor(Number(attempt) || 1));
  const max = Math.max(1, Math.floor(Number(maxRetries) || STORAGE_MAX_RETRIES));
  const sec = Math.max(1, Math.round((Number(delayMs) || 0) / 1000));
  return "Storage is still looking for this site — retrying (" + a + "/" + max + ") in " + sec + "s...";
}

export function formatExhaustedStorageError(opts) {
  const o = opts || {};
  const cleanPath = String(o.path || "/");
  const attempts = Math.max(1, Math.floor(Number(o.attempts) || 1));
  const peersConnected = Math.max(0, Math.floor(Number(o.peersConnected) || 0));
  const peersTotal = Math.max(0, Math.floor(Number(o.peersTotal) || 0));
  const usingDefault = Boolean(o.usingDefaultSeed);
  const lastErr = String(o.lastError || "").trim();

  const parts = [];
  parts.push(
    "Could not load " +
      cleanPath +
      " from Logos Storage after " +
      attempts +
      (attempts === 1 ? " attempt" : " attempts") +
      "."
  );
  if (peersTotal > 0) {
    const seedNote = usingDefault ? " (built-in seed peer)" : "";
    if (peersConnected > 0) {
      parts.push(
        "Connected to " +
          peersConnected +
          " of " +
          peersTotal +
          " storage " +
          (peersTotal === 1 ? "peer" : "peers") +
          seedNote +
          "."
      );
    } else {
      parts.push(
        "Could not reach any storage peers (0 of " +
          peersTotal +
          " connected" +
          (usingDefault ? ", built-in seed peer" : "") +
          ")."
      );
    }
  } else {
    parts.push("No storage peers were connected.");
  }
  if (lastErr) {
    parts.push("Last error: " + lastErr);
  }
  return parts.join(" ");
}

export function isTransientBusyNotice(rawNotice) {
  const s = String(rawNotice || "").trim().toLowerCase();
  if (!s) return false;
  return (
    s.indexOf("names is busy") === 0 ||
    s.indexOf("storage is still looking") === 0 ||
    s.indexOf("retrying (") !== -1
  );
}

export function shouldShowNoticeBanner(rawNotice, activeTab) {
  const s = String(rawNotice || "").trim();
  if (!s) return false;
  if (isTransientBusyNotice(s) && activeTab && activeTab.staticDoc && !activeTab.loading) {
    return false;
  }
  return true;
}

export function isBusyReply(reply, errText) {
  let cur = reply;
  for (let depth = 0; depth < 3 && typeof cur === "string"; depth++) {
    try {
      cur = JSON.parse(cur);
    } catch (e) {
      break;
    }
  }
  if (cur && typeof cur === "object") {
    if (cur.busy === true) return true;
    if (cur.value && typeof cur.value === "object" && cur.value.busy === true) return true;
    if (String(cur.code || "").toLowerCase() === "busy") return true;
  }
  const low = String(errText || (cur && (cur.error || cur.message)) || "").toLowerCase();
  return low === "busy" || low.indexOf("module is busy") !== -1 || low.indexOf("currently busy") !== -1;
}

export function formatUnreachableCidError(cid, detail) {
  const short = shortHash(cid, 12, 8);
  const raw = String(detail || "").trim();
  const lower = raw.toLowerCase();
  // Never rewrite bridge/SDK/argument refusals or integrity mismatches as "CID not reachable".
  if (
    lower.indexOf("call refused") !== -1 ||
    lower.indexOf("expected integer") !== -1 ||
    lower.indexOf("invalid_args") !== -1 ||
    lower.indexOf("invalid arg") !== -1 ||
    lower.indexOf("unknown method") !== -1 ||
    lower.indexOf("unauthorized") !== -1 ||
    lower.indexOf("sdk error") !== -1 ||
    lower.indexOf("refused:") !== -1 ||
    lower.indexOf("sha-256 mismatch") !== -1 ||
    lower.indexOf("integrity mismatch") !== -1
  ) {
    return raw;
  }
  if (
    lower.indexOf("404") !== -1 ||
    lower.indexOf("not found") !== -1 ||
    lower.indexOf("not available") !== -1 ||
    lower.indexOf("timed out") !== -1 ||
    lower.indexOf("timeout") !== -1 ||
    lower.indexOf("no peer") !== -1 ||
    lower.indexOf("manifest") !== -1
  ) {
    return (
      "CID " +
      short +
      " is not on any Logos Storage node this browser can reach. It may only exist on a private local node, or no peer is currently seeding it."
    );
  }
  return (
    "Could not fetch CID " +
    short +
    " from any reachable Logos Storage node" +
    (raw ? " (" + raw + ")" : "") +
    "."
  );
}

export function normalizeName(raw) {
  let host = String(raw || "").trim().toLowerCase();
  if (host.indexOf("lns://") === 0) host = host.slice(6);
  else if (host.indexOf("lns:") === 0) host = host.slice(4);
  if (host.charAt(0) === "@") host = host.slice(1);
  const slash = host.indexOf("/");
  if (slash !== -1) host = host.slice(0, slash);
  if (host.length > 4 && host.slice(-4) === ".lez") host = host.slice(0, -4);
  return host;
}

export function isValidName(name) {
  return NAME_RE.test(String(name || ""));
}

export function isExternalHttpsUrl(raw) {
  const s = String(raw || "").trim();
  if (s.length < 12 || s.length > 1024) return false;
  if (!/^[\x21-\x7e]+$/.test(s)) return false;
  if (!/^https:\/\//i.test(s)) return false;
  const rest = s.slice(8);
  const sep = rest.search(/[/?#]/);
  const authority = sep === -1 ? rest : rest.slice(0, sep);
  const tail = sep === -1 ? "" : rest.slice(sep);
  if (!authority || authority.indexOf("@") !== -1) return false;

  const colonIdx = authority.indexOf(":");
  let host = authority;
  if (colonIdx !== -1) {
    if (authority.indexOf(":", colonIdx + 1) !== -1) return false;
    host = authority.slice(0, colonIdx);
    const portStr = authority.slice(colonIdx + 1);
    if (!/^[0-9]{1,5}$/.test(portStr)) return false;
    const portNum = Number(portStr);
    if (!isFinite(portNum) || portNum < 1 || portNum > 65535) return false;
  }
  if (!host || host.length > 253 || host.charAt(0) === "." || host.charAt(host.length - 1) === "." || host.indexOf(".") === -1) {
    return false;
  }
  const labels = host.split(".");
  if (labels.length < 2) return false;
  for (let i = 0; i < labels.length; i++) {
    const lbl = labels[i];
    if (!lbl || lbl.length > 63) return false;
    if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(lbl)) return false;
  }
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || !/^[A-Za-z]/.test(tld)) return false;

  // Strict RFC 3986 path/query/fragment allowlist (rejects quotes, backticks, pipes, angle brackets, backslashes, parens, encoded NUL/CR/LF)
  for (let i = 0; i < tail.length; i++) {
    const ch = tail.charAt(i);
    if (ch === "%") {
      if (i + 2 >= tail.length) return false;
      const hex = tail.slice(i + 1, i + 3).toLowerCase();
      if (!/^[0-9a-f]{2}$/.test(hex)) return false;
      if (hex === "00" || hex === "0a" || hex === "0d") return false;
      i += 2;
      continue;
    }
    if (!/^[A-Za-z0-9\-._~/?#:@!$&+,;=]$/.test(ch)) return false;
  }
  return true;
}

export function formatStorageFetchError(cid, path, detail) {
  const short = shortHash(cid, 12, 8);
  const cleanPath = String(path || "/");
  const raw = String(detail || "").trim();
  const base = formatUnreachableCidError(cid, detail);
  if (raw && base === raw) {
    return "Failed to fetch " + cleanPath + " (CID " + short + "): " + raw;
  }
  return "Failed to fetch " + cleanPath + " (CID " + short + "): " + base;
}

export function normalizePath(rawPath) {
  const s = String(rawPath === undefined || rawPath === null ? "/" : rawPath);
  if (CTRL_RE.test(s)) {
    return { ok: false, error: "Path contains control characters" };
  }
  const hashIdx = s.indexOf("#");
  const fragment = hashIdx !== -1 ? s.slice(hashIdx) : "";
  const withoutFrag = hashIdx !== -1 ? s.slice(0, hashIdx) : s;
  const qIdx = withoutFrag.indexOf("?");
  const pathPart = qIdx !== -1 ? withoutFrag.slice(0, qIdx) : withoutFrag;

  const hadTrailingSlash = pathPart === "" || pathPart.charAt(pathPart.length - 1) === "/";
  const rawSegs = pathPart.split("/");
  const segments = [];
  for (let i = 0; i < rawSegs.length; i++) {
    const seg = rawSegs[i];
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (segments.length > 0) segments.pop();
      continue;
    }
    segments.push(seg);
  }
  if (segments.length === 0) {
    return { ok: true, path: "/", segments: [], trailingSlash: true, fragment: fragment };
  }
  const normalized = "/" + segments.join("/") + (hadTrailingSlash ? "/" : "");
  return {
    ok: true,
    path: normalized,
    segments: segments,
    trailingSlash: hadTrailingSlash,
    fragment: fragment,
  };
}

export function resolveRelativeSitePath(href, currentPath) {
  const raw = String(href || "").trim();
  if (!raw || CTRL_RE.test(raw)) return null;
  if (raw.indexOf(":") !== -1 || raw.indexOf("//") === 0 || raw.charAt(0) === "#") return null;
  const cur = String(currentPath || "/");
  let joined;
  if (raw.charAt(0) === "/") {
    joined = raw;
  } else {
    const cleanCur = cur.split(/[?#]/)[0] || "/";
    const lastSlash = cleanCur.lastIndexOf("/");
    const dir = lastSlash >= 0 ? cleanCur.slice(0, lastSlash + 1) : "/";
    joined = dir + raw;
  }
  const norm = normalizePath(joined);
  if (!norm.ok) return null;
  return norm.path + (norm.fragment || "");
}

export function parseUrl(raw) {
  const s = String(raw || "").trim();
  if (!s) return { ok: false, error: "Enter an LNS URL (e.g. lns://jef) or CID (cid://...)" };
  if (s.length > MAX_URL_BYTES || utf8ToBytes(s).length > MAX_URL_BYTES) {
    return { ok: false, error: "URL exceeds maximum length of " + MAX_URL_BYTES + " bytes" };
  }
  // Round 3 Finding 5: BiDi overrides/isolates are refused too, so the address bar and Back/Forward
  // menus can never show a visually reversed URL.
  if (BIDI_OR_CTRL_RE.test(s)) return { ok: false, error: "URL contains invalid control or BiDi characters" };

  if (/^cid:\/\//i.test(s)) {
    const rest = s.slice(6);
    const sepMatch = rest.search(/[/?#]/);
    const cid = sepMatch === -1 ? rest : rest.slice(0, sepMatch);
    const tail = sepMatch === -1 ? "/" : rest.slice(sepMatch);
    if (!CID_RE.test(cid)) return { ok: false, error: "Invalid CID format" };
    const norm = normalizePath(tail.charAt(0) === "/" ? tail : "/" + tail);
    if (!norm.ok) return { ok: false, error: norm.error };
    const res = {
      ok: true,
      kind: "cid",
      cid: cid,
      path: norm.path,
      siteBase: "cid://" + cid,
      canonical: "cid://" + cid + (norm.path === "/" ? "" : norm.path),
    };
    if (norm.fragment) res.fragment = norm.fragment;
    return res;
  }

  let body = s;
  if (/^lns:\/\//i.test(body)) body = body.slice(6);
  else if (/^lns:/i.test(body)) body = body.slice(4);
  if (body.charAt(0) === "@") body = body.slice(1);

  const sepIdx = body.search(/[/?#]/);
  let host = (sepIdx === -1 ? body : body.slice(0, sepIdx)).toLowerCase();
  if (host.length > 4 && host.slice(-4) === ".lez") host = host.slice(0, -4);
  const tail = sepIdx === -1 ? "/" : body.slice(sepIdx);

  if (!NAME_RE.test(host)) {
    return { ok: false, error: "Invalid LNS name: " + host };
  }
  const norm = normalizePath(tail.charAt(0) === "/" ? tail : "/" + tail);
  if (!norm.ok) return { ok: false, error: norm.error };
  const res = {
    ok: true,
    kind: "lns",
    name: host,
    path: norm.path,
    siteBase: "lns://" + host,
    canonical: "lns://" + host + (norm.path === "/" ? "" : norm.path),
  };
  if (norm.fragment) res.fragment = norm.fragment;
  return res;
}

export function isCandidateAvatarDataUrl(raw) {
  if (typeof raw !== "string") return false;
  const s = raw.trim();
  if (!s || s.length > MAX_AVATAR_DATA_URL_BYTES) return false;
  if (CTRL_RE.test(s)) return false;
  return /^data:image\/(?:png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/i.test(s);
}

export function extractSiteInfo(record, requestedName) {
  const texts = (record && record.texts) || {};
  const rawCid =
    typeof texts.cid === "string"
      ? texts.cid.trim().replace(/^cid\s*(?:=|:\/\/|:)\s*/i, "")
      : "";
  const cid = CID_RE.test(rawCid) ? rawCid : "";
  const sha256 =
    typeof texts["cid.sha256"] === "string" && SHA256_RE.test(texts["cid.sha256"])
      ? texts["cid.sha256"].toLowerCase()
      : "";
  const siteType = typeof texts["cid.type"] === "string" ? texts["cid.type"] : "";
  const rawAvatar =
    typeof texts.avatar === "string"
      ? texts.avatar.trim()
      : (record && typeof record.avatar === "string" ? record.avatar.trim() : "");
  const avatar = isCandidateAvatarDataUrl(rawAvatar) ? rawAvatar : "";
  // Security (Round 3 Finding 1): the name this record is used for is ALWAYS the name the user
  // asked for, never the RPC-supplied `record.name`, so a hostile lookup cannot point one
  // name's "older version" cache (or avatar, or display) at another name.
  const reqName = normalizeName(requestedName || "");
  const boundName = (requestedName !== undefined && requestedName !== null)
    ? (isValidName(reqName) ? reqName : "")
    : String((record && record.name) || "");
  return {
    name: boundName,
    display: sanitizeDisplayText(typeof texts.display === "string" ? texts.display : "", 200) || boundName,
    // RECHECK-FIXES3 N3: the record's bio is shown in chrome; strip BiDi/control like titles.
    bio: sanitizeDisplayText(typeof texts.bio === "string" ? texts.bio : "", 500),
    cid: cid,
    sha256: sha256,
    siteType: siteType,
    avatar: avatar,
    hasSite: cid.length > 0,
    texts: texts,
  };
}

export function buildProfileEntries(cid, sha256, siteType) {
  const cleanCid = String(cid || "").trim();
  if (!CID_RE.test(cleanCid)) return { ok: false, error: "CID must be 8-128 alphanumeric characters" };
  const entries = { cid: cleanCid };
  const cleanHash = String(sha256 || "").trim().toLowerCase();
  if (cleanHash) {
    if (!SHA256_RE.test(cleanHash)) return { ok: false, error: "SHA-256 must be 64 hex characters" };
    entries["cid.sha256"] = cleanHash;
  }
  const cleanType = String(siteType || "").trim();
  if (cleanType) entries["cid.type"] = cleanType;
  return { ok: true, entries: entries };
}

export function utf8ToBytes(str) {
  const s = String(str || "");
  const out = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const c2 = s.charCodeAt(i + 1);
      if (c2 >= 0xdc00 && c2 <= 0xdfff) {
        i += 1;
        const cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        out.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
        continue;
      }
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    } else {
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return out;
}

export function bytesToUtf8Strict(bytes) {
  const b = bytes || [];
  let out = "";
  let i = 0;
  while (i < b.length) {
    const b0 = b[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i >= b.length) return { ok: false, error: "Truncated UTF-8 sequence" };
      const b1 = b[i++];
      if ((b1 & 0xc0) !== 0x80) return { ok: false, error: "Invalid UTF-8 continuation byte" };
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 1 >= b.length) return { ok: false, error: "Truncated UTF-8 sequence" };
      const b1 = b[i++];
      const b2 = b[i++];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        return { ok: false, error: "Invalid UTF-8 continuation byte" };
      }
      if (b0 === 0xe0 && b1 < 0xa0) return { ok: false, error: "Overlong UTF-8 sequence" };
      if (b0 === 0xed && b1 >= 0xa0) return { ok: false, error: "UTF-8 surrogate code point" };
      out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 2 >= b.length) return { ok: false, error: "Truncated UTF-8 sequence" };
      const b1 = b[i++];
      const b2 = b[i++];
      const b3 = b[i++];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        return { ok: false, error: "Invalid UTF-8 continuation byte" };
      }
      if (b0 === 0xf0 && b1 < 0x90) return { ok: false, error: "Overlong UTF-8 sequence" };
      if (b0 === 0xf4 && b1 > 0x8f) return { ok: false, error: "UTF-8 code point out of range" };
      let cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    } else {
      return { ok: false, error: "Invalid UTF-8 leading byte" };
    }
  }
  return { ok: true, text: out };
}

export function base64DecodedLength(b64) {
  const s = String(b64 || "").replace(/[^A-Za-z0-9+/=]/g, "");
  if (s.length === 0) return 0;
  let pad = 0;
  if (s.length >= 1 && s.charAt(s.length - 1) === "=") pad += 1;
  if (s.length >= 2 && s.charAt(s.length - 2) === "=") pad += 1;
  return Math.max(0, Math.floor((s.length * 3) / 4) - pad);
}

export function bytesToUtf8(bytes) {
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0 && i < bytes.length) {
      const b1 = bytes[i++];
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
    } else if ((b0 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
    } else if ((b0 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      const b3 = bytes[i++];
      let cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    }
  }
  return out;
}

export function base64ToBytes(b64) {
  const s = String(b64 || "").replace(/[^A-Za-z0-9+/=]/g, "");
  const out = [];
  for (let i = 0; i < s.length; i += 4) {
    const c0 = B64_ALPHA.indexOf(s.charAt(i));
    const c1 = B64_ALPHA.indexOf(s.charAt(i + 1));
    const c2 = s.charAt(i + 2) === "=" ? -1 : B64_ALPHA.indexOf(s.charAt(i + 2));
    const c3 = s.charAt(i + 3) === "=" ? -1 : B64_ALPHA.indexOf(s.charAt(i + 3));
    if (c0 < 0 || c1 < 0) break;
    out.push((c0 << 2) | (c1 >> 4));
    if (c2 >= 0) out.push(((c1 & 15) << 4) | (c2 >> 2));
    if (c3 >= 0) out.push(((c2 & 3) << 6) | c3);
  }
  return out;
}

export function bytesToBase64(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += B64_ALPHA[(n >> 18) & 63];
    out += B64_ALPHA[(n >> 12) & 63];
    out += i + 1 < bytes.length ? B64_ALPHA[(n >> 6) & 63] : "=";
    out += i + 2 < bytes.length ? B64_ALPHA[n & 63] : "=";
  }
  return out;
}

function base64UrlEncodeUtf8(str) {
  return bytesToBase64(utf8ToBytes(str)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Pure JS SHA-256 (FIPS 180-4) for QML QV4 verification of storage_module chunks.
const SHA_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

export function sha256HexBytes(bytes) {
  const len = bytes.length;
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len << 3) >>> 0;
  const paddedLen = ((len + 9 + 63) & ~63);
  const buf = new Array(paddedLen);
  for (let i = 0; i < len; i++) buf[i] = bytes[i] & 0xff;
  buf[len] = 0x80;
  for (let i = len + 1; i < paddedLen - 8; i++) buf[i] = 0;
  buf[paddedLen - 8] = (bitLenHi >>> 24) & 0xff;
  buf[paddedLen - 7] = (bitLenHi >>> 16) & 0xff;
  buf[paddedLen - 6] = (bitLenHi >>> 8) & 0xff;
  buf[paddedLen - 5] = bitLenHi & 0xff;
  buf[paddedLen - 4] = (bitLenLo >>> 24) & 0xff;
  buf[paddedLen - 3] = (bitLenLo >>> 16) & 0xff;
  buf[paddedLen - 2] = (bitLenLo >>> 8) & 0xff;
  buf[paddedLen - 1] = bitLenLo & 0xff;

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = ((buf[off + i * 4] << 24) | (buf[off + i * 4 + 1] << 16) | (buf[off + i * 4 + 2] << 8) | buf[off + i * 4 + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  let hex = "";
  for (let i = 0; i < 8; i++) {
    hex += ("00000000" + hs[i].toString(16)).slice(-8);
  }
  return hex;
}

export function sha256HexUtf8(str) {
  return sha256HexBytes(utf8ToBytes(str));
}

export function tryParseManifestJson(text) {
  const s = String(text || "").trim();
  if (!s || s.charAt(0) !== "{") return null;
  try {
    const obj = JSON.parse(s);
    if (obj && obj.kind === "lns-site-manifest" && obj.files && typeof obj.files === "object") {
      return obj;
    }
  } catch (e) {}
  return null;
}

export function isValidSegmentName(name) {
  if (typeof name !== "string" || name.length === 0) return false;
  if (name === "." || name === "..") return false;
  if (BIDI_OR_CTRL_RE.test(name)) return false;
  // Security (Finding 1): Reject HTML metacharacters `< > " '` alongside path/URL separators.
  if (/[\/\\?#\s<>"']/.test(name)) return false;
  if (utf8ToBytes(name).length > 255) return false;
  return true;
}

export function validateSaveFilename(rawName) {
  const raw = String(rawName === undefined || rawName === null ? "" : rawName);
  // Checked before trim(): trim() strips U+FEFF and would let a disguised name through.
  if (BIDI_OR_CTRL_RE.test(raw)) {
    return { ok: false, error: "Download filename contains control or BiDi override characters" };
  }
  const name = raw.trim();
  if (!name) return { ok: false, error: "Download filename must not be empty" };
  if (name === "." || name === "..") {
    return { ok: false, error: "Unsafe download filename: " + name };
  }
  if (name.charAt(0) === ".") {
    return { ok: false, error: "Hidden dotfile download names are not allowed: " + name };
  }
  if (BIDI_OR_CTRL_RE.test(name)) {
    return { ok: false, error: "Download filename contains control or BiDi override characters" };
  }
  if (/[\/\\:*?"<>|]/.test(name)) {
    return { ok: false, error: "Download filename contains forbidden characters" };
  }
  if (utf8ToBytes(name).length > 255) {
    return { ok: false, error: "Download filename exceeds 255 bytes" };
  }
  return { ok: true, filename: name };
}

export function buildSaveTargetPath(downloadsDir, rawName) {
  const cleanDir = String(downloadsDir || "").trim().replace(/\/+$/, "");
  if (!cleanDir) {
    return { ok: false, error: "Downloads folder is unavailable (no /tmp fallback allowed)." };
  }
  if (BIDI_OR_CTRL_RE.test(cleanDir)) {
    return { ok: false, error: "Downloads folder path contains control or BiDi characters." };
  }
  const checked = validateSaveFilename(rawName);
  if (!checked.ok) return checked;
  return { ok: true, filename: checked.filename, path: cleanDir + "/" + checked.filename };
}

export function findPinnedSha256(cid, relPath, pageData) {
  const cleanCid = String(cid || "").trim();
  const cleanPath = String(relPath || "").trim();
  if (!pageData || typeof pageData !== "object") return "";
  if (cleanCid && pageData.cid === cleanCid && typeof pageData.sha256 === "string" && SHA256_RE.test(pageData.sha256)) {
    return pageData.sha256.toLowerCase();
  }
  const files = toArray(pageData.files);
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    if (!f || typeof f !== "object") continue;
    const matchCid = cleanCid && f.cid === cleanCid;
    const matchPath = cleanPath && f.path === cleanPath;
    if ((matchCid || matchPath) && typeof f.sha256 === "string" && SHA256_RE.test(f.sha256)) {
      return f.sha256.toLowerCase();
    }
  }
  return "";
}

export function createSafeMap() {
  return Object.create(null);
}

export function safeMapGet(map, key) {
  if (!map || typeof map !== "object") return undefined;
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
}

export function safeMapSet(map, key, value) {
  if (map && typeof map === "object") {
    map[key] = value;
  }
}

export function boundedCacheSet(map, key, value, maxEntries) {
  if (!map || typeof map !== "object" || !key) return;
  const cap = maxEntries || MAX_MEM_CACHE_ENTRIES;
  if (!Object.prototype.hasOwnProperty.call(map, key)) {
    const keys = Object.keys(map);
    while (keys.length >= cap) {
      const oldest = keys.shift();
      delete map[oldest];
    }
  }
  map[key] = value;
}

// Security (Finding 10): Caches are strictly keyed by verified 64-hex SHA-256 content hash,
// NEVER by CID alone, so one site cannot poison or collide with another site's entries.
export function getCachedLinksEntry(cache, _cid, expectedSha256) {
  const exp = expectedSha256 ? String(expectedSha256).trim().toLowerCase() : "";
  if (!SHA256_RE.test(exp)) {
    return { hit: false, mismatch: false, list: null, sha256: "" };
  }
  const entry = safeMapGet(cache, exp);
  if (!entry || typeof entry !== "object") {
    return { hit: false, mismatch: false, list: null, sha256: "" };
  }
  const list = entry.list && entry.list.ok ? entry.list : (entry.ok ? entry : null);
  const cachedSha = typeof entry.sha256 === "string" ? entry.sha256.toLowerCase() : "";
  if (!list || cachedSha !== exp) {
    if (cache && typeof cache === "object") {
      delete cache[exp];
    }
    return { hit: false, mismatch: false, list: null, sha256: "" };
  }
  return { hit: true, mismatch: false, list: list, sha256: cachedSha };
}

export function getCachedImageEntry(cache, _cid, expectedSha256) {
  const exp = expectedSha256 ? String(expectedSha256).trim().toLowerCase() : "";
  if (!SHA256_RE.test(exp)) {
    return { hit: false, mismatch: false, uri: "", file_url: "", svg: null, sha256: "" };
  }
  const entry = safeMapGet(cache, exp);
  if (!entry || typeof entry !== "object") {
    return { hit: false, mismatch: false, uri: "", file_url: "", svg: null, sha256: "" };
  }
  const uri = typeof entry.uri === "string" ? entry.uri : "";
  const fileUrl = typeof entry.file_url === "string" ? entry.file_url : "";
  const svg = entry.svg && entry.svg.kind === "svg" ? entry.svg : null;
  const cachedSha = typeof entry.sha256 === "string" ? entry.sha256.toLowerCase() : "";
  if ((!uri && !fileUrl && !svg) || cachedSha !== exp) {
    if (cache && typeof cache === "object") {
      delete cache[exp];
    }
    return { hit: false, mismatch: false, uri: "", file_url: "", svg: null, sha256: "" };
  }
  return { hit: true, mismatch: false, uri: uri, file_url: fileUrl, svg: svg, sha256: cachedSha };
}

// Security (Finding 6): Never coalesce concurrent downloads unless tab, navigation, CID,
// purpose, assetKind, AND valid 64-hex expectedSha256 all match exactly.
export function canCoalesceDownload(existing, incoming) {
  if (!existing || !incoming) return false;
  if (existing.tabId !== incoming.tabId || existing.navSeq !== incoming.navSeq) return false;
  if (!existing.cid || existing.cid !== incoming.cid) return false;
  if (existing.purpose !== incoming.purpose) return false;
  if ((existing.assetKind || "") !== (incoming.assetKind || "")) return false;
  const expA = String(existing.expectedSha256 || "").trim().toLowerCase();
  const expB = String(incoming.expectedSha256 || "").trim().toLowerCase();
  if (!SHA256_RE.test(expA) || expA !== expB) return false;
  return true;
}

// Security (Round 2 New 8): Key active downloads by unique download ID (NEVER by CID),
// so a conflicting same-CID fetch can never silently overwrite an active slot.
export function createDownloadRegistry() {
  return { nextId: 1, byId: createSafeMap() };
}

export function registerActiveDownload(reg, dl) {
  if (!reg || !reg.byId || !dl) return "";
  const id = "dl-" + (reg.nextId++);
  dl.downloadId = id;
  safeMapSet(reg.byId, id, dl);
  return id;
}

export function findCoalesceableDownload(reg, incoming) {
  if (!reg || !reg.byId || !incoming) return null;
  for (const k in reg.byId) {
    if (!Object.prototype.hasOwnProperty.call(reg.byId, k)) continue;
    const cur = reg.byId[k];
    if (cur && canCoalesceDownload(cur, incoming)) return cur;
  }
  return null;
}

export function hasConflictingActiveDownload(reg, incoming) {
  if (!reg || !reg.byId || !incoming || !incoming.cid) return false;
  for (const k in reg.byId) {
    if (!Object.prototype.hasOwnProperty.call(reg.byId, k)) continue;
    const cur = reg.byId[k];
    if (cur && cur.cid === incoming.cid && !canCoalesceDownload(cur, incoming)) {
      return true;
    }
  }
  return false;
}

export function findActiveDownloadBySession(reg, sessionId) {
  const sid = String(sessionId || "").trim();
  if (!sid || !reg || !reg.byId) return null;
  for (const k in reg.byId) {
    if (!Object.prototype.hasOwnProperty.call(reg.byId, k)) continue;
    const cur = reg.byId[k];
    if (cur && (cur.sessionId === sid || cur.cid === sid)) return cur;
  }
  return null;
}

export function removeActiveDownload(reg, downloadId) {
  if (!reg || !reg.byId || !downloadId) return null;
  if (!Object.prototype.hasOwnProperty.call(reg.byId, downloadId)) return null;
  const cur = reg.byId[downloadId];
  delete reg.byId[downloadId];
  return cur;
}

export function listActiveDownloads(reg) {
  const out = [];
  if (!reg || !reg.byId) return out;
  for (const k in reg.byId) {
    if (Object.prototype.hasOwnProperty.call(reg.byId, k) && reg.byId[k]) {
      out.push(reg.byId[k]);
    }
  }
  return out;
}

export function hasActiveDownloadsInRegistry(reg) {
  if (!reg || !reg.byId) return false;
  for (const k in reg.byId) {
    if (Object.prototype.hasOwnProperty.call(reg.byId, k)) return true;
  }
  return false;
}

// Security (Round 2 New 1): Track concurrent staged saves by unique saveId so starting
// a second download never drops or leaks the first download's staging file or verification.
export function createSaveRegistry() {
  return { nextId: 1, byId: createSafeMap() };
}

export function registerActiveSave(reg, save) {
  if (!reg || !reg.byId || !save) return null;
  const id = save.saveId ? String(save.saveId) : ("save-" + (reg.nextId++));
  const entry = Object.assign({}, save, {
    saveId: id,
    startedAt: save.startedAt || Date.now(),
  });
  safeMapSet(reg.byId, id, entry);
  return entry;
}

export function takeMatchingActiveSave(reg, sessionId) {
  const sid = String(sessionId || "").trim();
  if (!sid || !reg || !reg.byId) return null;
  let bestKey = "";
  let bestAt = Infinity;
  for (const k in reg.byId) {
    if (!Object.prototype.hasOwnProperty.call(reg.byId, k)) continue;
    const sv = reg.byId[k];
    if (!sv) continue;
    if (sv.sessionId === sid || sv.cid === sid) {
      const t = Number(sv.startedAt || 0);
      if (t < bestAt) {
        bestAt = t;
        bestKey = k;
      }
    }
  }
  if (!bestKey) return null;
  const found = reg.byId[bestKey];
  delete reg.byId[bestKey];
  return found;
}

export function removeActiveSave(reg, saveId) {
  if (!reg || !reg.byId || !saveId) return null;
  if (!Object.prototype.hasOwnProperty.call(reg.byId, saveId)) return null;
  const sv = reg.byId[saveId];
  delete reg.byId[saveId];
  return sv;
}

export function sweepExpiredSaves(reg, nowMs, timeoutMs) {
  const expired = [];
  if (!reg || !reg.byId) return expired;
  const now = Number(nowMs || Date.now());
  const limit = Number(timeoutMs || STAGED_SAVE_TIMEOUT_MS);
  for (const k in reg.byId) {
    if (!Object.prototype.hasOwnProperty.call(reg.byId, k)) continue;
    const sv = reg.byId[k];
    if (sv && now - (sv.startedAt || 0) >= limit) {
      expired.push(sv);
      delete reg.byId[k];
    }
  }
  return expired;
}

export function listActiveSaves(reg) {
  const out = [];
  if (!reg || !reg.byId) return out;
  for (const k in reg.byId) {
    if (Object.prototype.hasOwnProperty.call(reg.byId, k) && reg.byId[k]) {
      out.push(reg.byId[k]);
    }
  }
  return out;
}

export function hasActiveSaves(reg) {
  if (!reg || !reg.byId) return false;
  for (const k in reg.byId) {
    if (Object.prototype.hasOwnProperty.call(reg.byId, k)) return true;
  }
  return false;
}

// Security (Round 2 New 5): Only show verified downloads (valid CID + pinned 64-hex SHA-256
// + safe filename) in the chrome bar, bounded to MAX_DOWNLOADS_BAR_ITEMS and short labels.
export function filterVerifiedBarDownloads(downloads, pageData, rootList, manifest, linksCache) {
  const list = toArray(downloads);
  const out = [];
  const seen = createSafeMap();
  for (let i = 0; i < list.length && out.length < MAX_DOWNLOADS_BAR_ITEMS; i++) {
    const item = list[i];
    if (!item || typeof item !== "object") continue;
    let cid = String(item.cid || "").trim();
    const relPath = String(item.path || "").trim();
    let sha = String(item.sha256 || findPinnedSha256(cid, relPath, pageData) || "").trim().toLowerCase();
    if ((!cid || !SHA256_RE.test(sha)) && relPath && rootList) {
      const resolved = resolveLinksSync(
        rootList,
        relPath,
        function (dirCid, dirSha) {
          const hit = getCachedLinksEntry(linksCache, dirCid, dirSha || "");
          return hit.hit ? { ok: true, list: hit.list, sha256: hit.sha256 } : { ok: false, error: "not cached" };
        },
        linksCache
      );
      if (resolved.ok && resolved.foldersVerified && resolved.entry) {
        if (!cid) cid = resolved.entry.cid;
        if (!SHA256_RE.test(sha) && resolved.entry.sha256) {
          sha = String(resolved.entry.sha256).trim().toLowerCase();
        }
      }
    } else if ((!cid || !SHA256_RE.test(sha)) && relPath && manifest && manifest.files) {
      const mEnt = Object.prototype.hasOwnProperty.call(manifest.files, relPath) ? manifest.files[relPath] : null;
      if (mEnt && mEnt.cid) {
        if (!cid) cid = String(mEnt.cid).trim();
        if (!SHA256_RE.test(sha) && mEnt.sha256) {
          sha = String(mEnt.sha256).trim().toLowerCase();
        }
      }
    }
    if (!CID_RE.test(cid) || !SHA256_RE.test(sha)) continue;
    const rawName = String(item.filename || item.label || "").trim();
    const checked = validateSaveFilename(rawName);
    if (!checked.ok) continue;
    const dedupeKey = cid + "|" + sha + "|" + checked.filename;
    if (safeMapGet(seen, dedupeKey)) continue;
    safeMapSet(seen, dedupeKey, true);
    const cleanDisplay = sanitizeFilenameDisplay(checked.filename);
    const displayLabel = cleanDisplay.length > MAX_DOWNLOAD_LABEL_LEN
      ? cleanDisplay.slice(0, MAX_DOWNLOAD_LABEL_LEN - 3) + "..."
      : cleanDisplay;
    out.push({
      href: String(item.href || ""),
      cid: cid,
      sha256: sha,
      path: relPath,
      filename: checked.filename,
      label: displayLabel,
      displayLabel: displayLabel,
    });
  }
  return out;
}

// Security (Finding 13): Every download requires an explicit confirmation step displaying
// the real validated filename, CID, and pinned SHA-256 before writing to disk.
export function prepareDownloadConfirmation(item, downloadsDir, resolvedCid, resolvedSha) {
  const cid = String(resolvedCid || (item && item.cid) || "").trim();
  const sha = String(resolvedSha || (item && item.sha256) || "").trim().toLowerCase();
  const relPath = String((item && item.path) || "").trim();
  const untrimmedName = String((item && (item.filename || item.label)) || "");
  if (BIDI_OR_CTRL_RE.test(untrimmedName)) {
    return { ok: false, error: "Download filename contains control or BiDi override characters" };
  }
  const rawName = untrimmedName.trim();
  if (!CID_RE.test(cid)) {
    return { ok: false, error: "Cannot download: missing or invalid CID." };
  }
  if (!SHA256_RE.test(sha)) {
    return { ok: false, error: "Unverified file skipped: download has no pinned 64-hex SHA-256 hash." };
  }
  const target = buildSaveTargetPath(downloadsDir, rawName);
  if (!target.ok) {
    return { ok: false, error: target.error };
  }
  return {
    ok: true,
    requiresConfirmation: true,
    cid: cid,
    sha256: sha,
    filename: target.filename,
    path: target.path,
    relPath: relPath,
  };
}

export function isStaleDownload(dl, currentNavSeq) {
  if (!dl || typeof dl !== "object") return true;
  if (typeof dl.navSeq !== "number") return false;
  return dl.navSeq !== currentNavSeq;
}

export function isLinksContentType(ct) {
  const bare = String(ct || "").split(";")[0].trim().toLowerCase();
  return bare === LINKS_CONTENT_TYPE;
}

export function isLinksListText(text) {
  const s = String(text || "");
  const nl = s.indexOf("\n");
  const first = (nl === -1 ? s : s.slice(0, nl)).replace(/\r$/, "").trim();
  return first === LINKS_HEADER;
}

export function cmpCodePoint(a, b) {
  const ba = utf8ToBytes(a);
  const bb = utf8ToBytes(b);
  const len = ba.length < bb.length ? ba.length : bb.length;
  for (let i = 0; i < len; i++) {
    if (ba[i] !== bb[i]) return ba[i] < bb[i] ? -1 : 1;
  }
  return ba.length < bb.length ? -1 : (ba.length > bb.length ? 1 : 0);
}

function shortLinksToken(s, maxLen) {
  const str = String(s === undefined || s === null ? "" : s);
  return str.length > maxLen ? str.slice(0, maxLen) + "..." : str;
}

/**
 * Parses a per-folder `lns-links/1` list.
 * - Line 1 must be `# lns-links/1`.
 * - Optional `# index <name>` (default `index.html`) and `# title <text>`.
 * - Files: `<name> <cid>[ <sha256>]`
 * - Subfolders: `<name>/ <cid>[ <sha256>]`
 * - Rejects bad lines, duplicates (including file/folder collision), traversal, and invalid CIDs/hashes.
 */
export function parseLinksList(text) {
  const src = String(text === undefined || text === null ? "" : text);
  if (src.length > MAX_LINKS_LIST_BYTES || (src.length > Math.floor(MAX_LINKS_LIST_BYTES / 3) && utf8ToBytes(src).length > MAX_LINKS_LIST_BYTES)) {
    return { ok: false, error: "Links list exceeds maximum size of " + MAX_LINKS_LIST_BYTES + " bytes" };
  }
  // Reject NUL or control chars (ASCII + C1) other than \t, \r, \n
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(src)) {
    return { ok: false, error: "Links list contains invalid control characters" };
  }
  const lines = src.split("\n");
  const firstLine = (lines[0] || "").replace(/\r$/, "").trim();
  if (firstLine !== LINKS_HEADER) {
    return { ok: false, error: "Links list must start with '" + LINKS_HEADER + "'" };
  }

  let indexName = "index.html";
  let hasIndexDirective = false;
  let title = "";
  const byName = Object.create(null);
  const entries = [];

  for (let i = 1; i < lines.length; i++) {
    const lineNo = i + 1;
    const rawLine = lines[i].replace(/\r$/, "");
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (trimmed.charAt(0) === "#") {
      const rest = trimmed.slice(1).trim();
      if (rest === "index" || rest.indexOf("index ") === 0 || rest.indexOf("index\t") === 0) {
        const val = rest.slice(5).trim();
        if (!isValidSegmentName(val)) {
          return { ok: false, error: "Line " + lineNo + ": invalid # index name '" + shortLinksToken(val, 80) + "'" };
        }
        if (hasIndexDirective) {
          return { ok: false, error: "Line " + lineNo + ": duplicate # index directive" };
        }
        indexName = val;
        hasIndexDirective = true;
      } else if (rest.indexOf("title ") === 0 || rest.indexOf("title\t") === 0) {
        title = rest.slice(5).replace(/\t/g, " ").trim().slice(0, 200);
      }
      continue;
    }

    if (entries.length >= MAX_LINKS_ENTRIES) {
      return { ok: false, error: "Links list exceeds maximum of " + MAX_LINKS_ENTRIES + " entries" };
    }

    const parts = trimmed.split(/[ \t]+/);
    if (parts.length < 2 || parts.length > 3) {
      return { ok: false, error: "Line " + lineNo + ": expected '<name>[/] <cid>[ <sha256>]'" };
    }

    const rawName = parts[0];
    const cid = parts[1];
    const rawSha = parts.length === 3 ? parts[2] : "";

    const isDir = rawName.charAt(rawName.length - 1) === "/";
    const name = isDir ? rawName.slice(0, -1) : rawName;
    if (!isValidSegmentName(name)) {
      return { ok: false, error: "Line " + lineNo + ": invalid entry name '" + shortLinksToken(rawName, 80) + "'" };
    }
    if (!CID_RE.test(cid)) {
      return { ok: false, error: "Line " + lineNo + ": invalid CID '" + shortLinksToken(cid, 80) + "'" };
    }
    let sha256 = "";
    if (rawSha) {
      if (!SHA256_RE.test(rawSha)) {
        return { ok: false, error: "Line " + lineNo + ": invalid SHA-256 '" + shortLinksToken(rawSha, 80) + "'" };
      }
      sha256 = rawSha.toLowerCase();
    }
    if (Object.prototype.hasOwnProperty.call(byName, name)) {
      return { ok: false, error: "Line " + lineNo + ": duplicate entry '" + name + "'" };
    }

    const entry = {
      name: name,
      kind: isDir ? "dir" : "file",
      cid: cid,
      sha256: sha256,
    };
    byName[name] = entry;
    entries.push(entry);
  }

  entries.sort(function (a, b) {
    return cmpCodePoint(a.name, b.name);
  });

  return {
    ok: true,
    version: 1,
    index: indexName,
    title: title,
    entries: entries,
    byName: byName,
  };
}

/**
 * Formats a per-folder `lns-links/1` list with deterministic sorted lines.
 */
export function formatLinksList(spec) {
  const s = spec || {};
  const lines = [LINKS_HEADER];
  const title = s.title ? String(s.title).replace(/[\r\n\t]/g, " ").trim().slice(0, 200) : "";
  if (title) {
    if (CTRL_RE.test(title)) {
      return { ok: false, error: "Title contains control characters" };
    }
    lines.push("# title " + title);
  }
  if (s.index !== undefined && s.index !== null && String(s.index) !== "") {
    const idx = String(s.index);
    if (!isValidSegmentName(idx)) {
      return { ok: false, error: "Invalid index name '" + idx + "'" };
    }
    lines.push("# index " + idx);
  }

  const rawEntries = toArray(s.entries);
  const seen = Object.create(null);
  const normalized = [];
  for (let i = 0; i < rawEntries.length; i++) {
    const item = rawEntries[i];
    if (!item || typeof item !== "object") {
      return { ok: false, error: "Invalid entry at index " + i };
    }
    const name = String(item.name || "");
    const kind = item.kind === "dir" ? "dir" : "file";
    const cid = String(item.cid || "").trim();
    const sha = item.sha256 ? String(item.sha256).trim().toLowerCase() : "";
    if (!isValidSegmentName(name)) {
      return { ok: false, error: "Invalid entry name '" + name + "'" };
    }
    if (!CID_RE.test(cid)) {
      return { ok: false, error: "Invalid CID for '" + name + "'" };
    }
    if (sha && !SHA256_RE.test(sha)) {
      return { ok: false, error: "Invalid SHA-256 for '" + name + "'" };
    }
    if (Object.prototype.hasOwnProperty.call(seen, name)) {
      return { ok: false, error: "Duplicate entry '" + name + "'" };
    }
    seen[name] = true;
    normalized.push({ name: name, kind: kind, cid: cid, sha256: sha });
  }

  normalized.sort(function (a, b) {
    return cmpCodePoint(a.name, b.name);
  });

  for (let i = 0; i < normalized.length; i++) {
    const e = normalized[i];
    let line = e.name + (e.kind === "dir" ? "/" : "") + " " + e.cid;
    if (e.sha256) line += " " + e.sha256;
    lines.push(line);
  }

  return { ok: true, text: lines.join("\n") + "\n" };
}

/**
 * Single synchronous step of walking a per-folder `lns-links/1` tree.
 * Returns `{ action: "fetch_dir" | "found" | "not_found", ... }`.
 */
export function stepLinksResolve(list, segments, stepIndex, trailingSlash) {
  const segs = toArray(segments);
  const idx = stepIndex || 0;
  const reqPath = segs.length === 0 ? "/" : "/" + segs.join("/") + (trailingSlash ? "/" : "");

  if (!list || !list.byName) {
    return { action: "not_found", requestedPath: reqPath, error: "Missing folder list" };
  }

  // Reached target directory (either root `/` or after descending into final folder segment)
  if (idx >= segs.length) {
    const indexName = list.index || "index.html";
    const indexEntry = Object.prototype.hasOwnProperty.call(list.byName, indexName)
      ? list.byName[indexName]
      : null;
    const dirPrefix = segs.length === 0 ? "" : "/" + segs.join("/");
    const canonicalDir = dirPrefix + "/";
    if (indexEntry && indexEntry.kind === "file") {
      return {
        action: "found",
        entry: indexEntry,
        resolvedPath: canonicalDir + indexEntry.name,
        canonicalUrlPath: canonicalDir,
        canonicalDir: canonicalDir,
        folderEntries: toArray(list.entries),
        folderTitle: list.title || "",
      };
    }
    return {
      action: "not_found",
      requestedPath: reqPath,
      isDirectory: true,
      canonicalUrlPath: canonicalDir,
      folderEntries: toArray(list.entries),
      error: "No index page (" + indexName + ") in " + canonicalDir,
    };
  }

  const seg = segs[idx];
  const isLast = idx === segs.length - 1;
  const entry = Object.prototype.hasOwnProperty.call(list.byName, seg) ? list.byName[seg] : null;
  if (!entry) {
    return {
      action: "not_found",
      requestedPath: reqPath,
      isDirectory: false,
      error: "No such page: " + reqPath,
    };
  }

  if (entry.kind === "dir") {
    return {
      action: "fetch_dir",
      name: entry.name,
      cid: entry.cid,
      sha256: entry.sha256 || "",
      nextIndex: idx + 1,
    };
  }

  // Exact file entry
  if (!isLast || trailingSlash) {
    return {
      action: "not_found",
      requestedPath: reqPath,
      isDirectory: false,
      error: "No such page: " + reqPath,
    };
  }

  const resolvedPath = "/" + segs.join("/");
  const canonicalDir = segs.length <= 1 ? "/" : "/" + segs.slice(0, -1).join("/") + "/";
  return {
    action: "found",
    entry: entry,
    resolvedPath: resolvedPath,
    canonicalUrlPath: resolvedPath,
    canonicalDir: canonicalDir,
    folderEntries: toArray(list.entries),
    folderTitle: list.title || "",
  };
}

/**
 * Synchronous tree resolver (QV4-safe) using a `loadFolderFn(cid, sha256)` callback and CID cache.
 */
export function resolveLinksSync(rootList, rawPath, loadFolderFn, cache) {
  const norm = normalizePath(rawPath);
  if (!norm.ok) {
    return { ok: false, status: "invalid", error: norm.error };
  }
  const cidCache = cache || Object.create(null);
  let current = rootList;
  let idx = 0;
  let depth = 0;
  let foldersVerified = true;

  while (depth <= MAX_LINKS_DEPTH) {
    const step = stepLinksResolve(current, norm.segments, idx, norm.trailingSlash);
    if (step.action === "found") {
      return {
        ok: true,
        status: "found",
        entry: step.entry,
        resolvedPath: step.resolvedPath,
        canonicalUrlPath: step.canonicalUrlPath,
        canonicalDir: step.canonicalDir,
        folderEntries: step.folderEntries,
        folderTitle: step.folderTitle,
        fragment: norm.fragment,
        foldersVerified: foldersVerified,
      };
    }
    if (step.action === "not_found") {
      return {
        ok: false,
        status: "not_found",
        requestedPath: step.requestedPath,
        isDirectory: !!step.isDirectory,
        canonicalUrlPath: step.canonicalUrlPath || "",
        folderEntries: step.folderEntries || [],
        error: step.error,
      };
    }
    depth += 1;
    if (depth > MAX_LINKS_DEPTH) {
      return { ok: false, status: "error", error: "Folder nesting exceeds limit (" + MAX_LINKS_DEPTH + ")" };
    }
    const expSha = step.sha256 ? String(step.sha256).trim().toLowerCase() : "";
    const hasPinnedSha = SHA256_RE.test(expSha);
    if (!hasPinnedSha) {
      foldersVerified = false;
    }
    const cached = hasPinnedSha
      ? getCachedLinksEntry(cidCache, step.cid, expSha)
      : { hit: false, mismatch: false, list: null, sha256: "" };
    let nextList = cached.hit ? cached.list : null;
    if (!nextList) {
      if (typeof loadFolderFn !== "function") {
        return { ok: false, status: "error", cid: step.cid, error: "No folder loader provided for CID " + step.cid };
      }
      const loaded = loadFolderFn(step.cid, expSha);
      const loadedList = loaded && loaded.list && loaded.list.ok ? loaded.list : (loaded && loaded.ok ? loaded : null);
      const loadedSha = loaded && typeof loaded.sha256 === "string" ? loaded.sha256.trim().toLowerCase() : "";
      if (!loadedList) {
        return {
          ok: false,
          status: "error",
          cid: step.cid,
          error: (loaded && loaded.error) || ("Failed to load subfolder CID " + step.cid),
        };
      }
      if (hasPinnedSha && loadedSha && loadedSha !== expSha) {
        return {
          ok: false,
          status: "error",
          cid: step.cid,
          error: "SHA-256 mismatch for subfolder CID " + step.cid,
        };
      }
      nextList = loadedList;
      // Security (Finding 10): Only cache folders with a verified pinned SHA-256, keyed strictly by SHA-256.
      if (hasPinnedSha && (!loadedSha || loadedSha === expSha)) {
        boundedCacheSet(cidCache, expSha, { list: nextList, sha256: expSha }, MAX_MEM_CACHE_ENTRIES);
      }
    }
    current = nextList;
    idx = step.nextIndex;
  }
  return { ok: false, status: "error", error: "Folder nesting exceeds limit" };
}

export function isBinaryDownloadPath(path) {
  const clean = String(path || "").split(/[?#]/)[0].toLowerCase();
  return /\.(?:lgx|wasm|zip|tar|gz|tgz|xz|bz2|bin|dmg|deb|rpm|appimage|exe|msi|apk|pdf)$/.test(clean);
}

export function sniffImageMimeBytes(bytes) {
  const b = bytes || [];
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) {
    return "image/png";
  }
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    return "image/jpeg";
  }
  if (b.length >= 6 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) {
    return "image/gif";
  }
  if (
    b.length >= 12 &&
    b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
    b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50
  ) {
    return "image/webp";
  }
  return "";
}

// Security (Finding 9): Parse raster image dimensions from headers WITHOUT decompressing pixels.
export function parseImageDimensions(bytes) {
  const b = bytes || [];
  // PNG: 8-byte signature + length + "IHDR" + 4-byte BE width + 4-byte BE height
  if (
    b.length >= 24 &&
    b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 &&
    b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a &&
    b[12] === 0x49 && b[13] === 0x48 && b[14] === 0x44 && b[15] === 0x52
  ) {
    const w = ((b[16] << 24) | (b[17] << 16) | (b[18] << 8) | b[19]) >>> 0;
    const h = ((b[20] << 24) | (b[21] << 16) | (b[22] << 8) | b[23]) >>> 0;
    return { width: w, height: h };
  }
  // GIF87a / GIF89a
  if (
    b.length >= 10 &&
    b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38 &&
    (b[4] === 0x37 || b[4] === 0x39) && b[5] === 0x61
  ) {
    return { width: b[6] | (b[7] << 8), height: b[8] | (b[9] << 8) };
  }
  // JPEG: walk markers to SOF0-SOF15 (excluding DHT 0xC4, JPG 0xC8, DAC 0xCC)
  if (b.length >= 4 && b[0] === 0xff && b[1] === 0xd8) {
    let i = 2;
    while (i + 1 < b.length) {
      if (b[i] !== 0xff) break;
      while (i < b.length && b[i] === 0xff) i += 1;
      if (i >= b.length) break;
      const marker = b[i++];
      if (marker === 0xd9 || marker === 0xda) break;
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
      if (i + 1 >= b.length) break;
      const segLen = (b[i] << 8) | b[i + 1];
      if (segLen < 2 || i + segLen > b.length) break;
      const isSof = marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
      if (isSof) {
        if (segLen < 7) return null;
        const h = (b[i + 3] << 8) | b[i + 4];
        const w = (b[i + 5] << 8) | b[i + 6];
        return { width: w, height: h };
      }
      i += segLen;
    }
    return null;
  }
  // WebP: RIFF....WEBP + VP8X / VP8L / VP8
  if (
    b.length >= 30 &&
    b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
    b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50
  ) {
    if (b[12] === 0x56 && b[13] === 0x50 && b[14] === 0x38 && b[15] === 0x58) {
      const w = 1 + (b[24] | (b[25] << 8) | (b[26] << 16));
      const h = 1 + (b[27] | (b[28] << 8) | (b[29] << 16));
      return { width: w, height: h };
    }
    if (b[12] === 0x56 && b[13] === 0x50 && b[14] === 0x38 && b[15] === 0x4c && b[20] === 0x2f) {
      const bits = (b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24)) >>> 0;
      return { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
    }
    if (
      b[12] === 0x56 && b[13] === 0x50 && b[14] === 0x38 && b[15] === 0x20 &&
      b[23] === 0x9d && b[24] === 0x01 && b[25] === 0x2a
    ) {
      return { width: (b[26] | (b[27] << 8)) & 0x3fff, height: (b[28] | (b[29] << 8)) & 0x3fff };
    }
  }
  return null;
}

export function validateImageDimensions(bytes) {
  const dims = parseImageDimensions(bytes);
  if (!dims) {
    return { ok: false, error: "Unrecognized or truncated raster image header" };
  }
  if (
    dims.width < 1 ||
    dims.height < 1 ||
    dims.width > MAX_IMAGE_DIM ||
    dims.height > MAX_IMAGE_DIM ||
    dims.width * dims.height > MAX_IMAGE_PIXELS
  ) {
    return {
      ok: false,
      error: "Image dimensions " + dims.width + "x" + dims.height + " exceed safety cap (4096x4096 / 16 MP)",
    };
  }
  return { ok: true, width: dims.width, height: dims.height };
}

export function clampCanvasDim(val, maxDim) {
  const cap = maxDim || MAX_SVG_CANVAS_DIM;
  const n = Number(val);
  if (!isFinite(n) || n <= 0) return 1;
  return Math.max(1, Math.min(cap, Math.round(n)));
}

// Security (Round 2 New 4): Acyclic decode cap for Qt Quick Image.sourceSize so decoded
// RGBA buffers stay proportional to rendered layout size and never exceed MAX_DECODED_IMAGE_DIM.
export function computeImageSourceSizeCap(resolvedBoxW, style, zoom) {
  const z = Number(zoom) > 0 ? Number(zoom) : 1.0;
  const st = style || {};
  const boxW = Math.max(1, Number(resolvedBoxW) || 320);
  const stW = Number(st.width) > 0 ? Number(st.width) * z : 0;
  const stH = Number(st.height) > 0 ? Number(st.height) * z : 0;
  const targetW = stW > 0 ? Math.min(boxW, stW) : boxW;
  const maxW = Math.max(1, Math.min(MAX_DECODED_IMAGE_DIM, Math.ceil(targetW * 2)));
  const maxH = stH > 0
    ? Math.max(1, Math.min(MAX_DECODED_IMAGE_DIM, Math.ceil(stH * 2)))
    : MAX_DECODED_IMAGE_DIM;
  return { width: maxW, height: maxH };
}

export function createPageAssetBudget(initialSvgOps, initialSvgPathBytes) {
  return {
    imagePixels: 0,
    maxImagePixels: MAX_PAGE_IMAGE_PIXELS,
    svgOps: Math.max(0, Number(initialSvgOps) || 0),
    maxSvgOps: MAX_PAGE_SVG_OPS,
    svgPathBytes: Math.max(0, Number(initialSvgPathBytes) || 0),
    maxSvgPathBytes: MAX_PAGE_SVG_PATH_BYTES,
  };
}

export function consumeImagePixelBudget(budget, width, height) {
  const w = Number(width) || 0;
  const h = Number(height) || 0;
  if (!budget || !isFinite(w) || !isFinite(h) || w < 1 || h < 1 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM) {
    return false;
  }
  const pixels = w * h;
  const maxTotal = budget.maxImagePixels || MAX_PAGE_IMAGE_PIXELS;
  if (pixels > MAX_IMAGE_PIXELS || budget.imagePixels + pixels > maxTotal) {
    return false;
  }
  budget.imagePixels += pixels;
  return true;
}

export function measureSvgPatchWork(svgPatch) {
  const ops = toArray(svgPatch && svgPatch.ops);
  let pathBytes = 0;
  for (let i = 0; i < ops.length; i++) {
    const o = ops[i];
    if (!o) continue;
    if (typeof o.d === "string") pathBytes += o.d.length;
    if (typeof o.points === "string") pathBytes += o.points.length;
  }
  return { ops: ops.length, pathBytes: pathBytes };
}

export function countStaticTreeSvgWork(rootNode) {
  let ops = 0;
  let pathBytes = 0;
  if (!rootNode || typeof rootNode !== "object") return { ops: 0, pathBytes: 0 };
  const stack = [{ node: rootNode, depth: 0 }];
  let visited = 0;
  while (stack.length > 0 && visited < MAX_TREE_WALK_NODES) {
    const cur = stack.pop();
    const n = cur.node;
    if (!n || typeof n !== "object" || cur.depth > MAX_TREE_WALK_DEPTH) continue;
    visited += 1;
    if (n.kind === "svg") {
      const w = measureSvgPatchWork(n);
      ops += w.ops;
      pathBytes += w.pathBytes;
    }
    const kids = toArray(n.children);
    for (let i = kids.length - 1; i >= 0; i--) {
      if (kids[i]) stack.push({ node: kids[i], depth: cur.depth + 1 });
    }
    if (n.summary) stack.push({ node: n.summary, depth: cur.depth + 1 });
  }
  return { ops: ops, pathBytes: pathBytes };
}

export function consumeSvgWorkBudget(budget, svgPatch) {
  if (!budget || !svgPatch) return false;
  const w = measureSvgPatchWork(svgPatch);
  if (w.ops <= 0) return false;
  const maxOps = budget.maxSvgOps || MAX_PAGE_SVG_OPS;
  const maxBytes = budget.maxSvgPathBytes || MAX_PAGE_SVG_PATH_BYTES;
  if (budget.svgOps + w.ops > maxOps || budget.svgPathBytes + w.pathBytes > maxBytes) {
    return false;
  }
  budget.svgOps += w.ops;
  budget.svgPathBytes += w.pathBytes;
  return true;
}

function isValidSvgViewBox(vbW, vbH) {
  if (!isFinite(vbW) || !isFinite(vbH) || vbW <= 0 || vbH <= 0) return false;
  const ratio = Math.max(vbW / vbH, vbH / vbW);
  return isFinite(ratio) && ratio <= MAX_SVG_VIEWBOX_RATIO;
}

function safeHexColor(val) {
  const tok = String(val || "").trim().split(/\s+/)[0].toLowerCase();
  if (/^#[0-9a-f]{6}$/.test(tok)) return tok;
  if (/^#[0-9a-f]{3}$/.test(tok)) {
    return "#" + tok[1] + tok[1] + tok[2] + tok[2] + tok[3] + tok[3];
  }
  const map = {
    white: "#ffffff",
    black: "#000000",
    blue: "#0055ff",
    red: "#dc2626",
    green: "#16a34a",
    yellow: "#eab308",
    orange: "#ea580c",
    purple: "#9333ea",
    gray: "#6b7280",
    grey: "#6b7280",
    navy: "#1e3a8a",
    teal: "#0d9488",
    cyan: "#06b6d4",
    aqua: "#06b6d4",
    magenta: "#d946ef",
    fuchsia: "#d946ef",
    silver: "#cbd5e1",
    maroon: "#7f1d1d",
  };
  return Object.prototype.hasOwnProperty.call(map, tok) ? map[tok] : "";
}

function decodeHtmlEntities(s) {
  return String(s || "")
    .replace(/&rarr;/g, "→")
    .replace(/&larr;/g, "←")
    .replace(/&mdash;/g, "—")
    .replace(/&ndash;/g, "–")
    .replace(/&middot;/g, "·")
    .replace(/&hellip;/g, "…")
    .replace(/&nbsp;/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

export function escapeHtml(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Fallback safe HTML sanitizer for Basecamp when bytes arrive via `storage_module` and the
// installed `lns_browser_core` binary does not yet expose `render_html`.
export function sanitizeHtmlFallback(rawHtml, siteBase, currentPath) {
  const src = String(rawHtml || "").slice(0, 131072);
  const curPath = String(currentPath || "/");
  let title = "";
  const tm = src.match(/<title(?:[\s/][^>]*)?>([\s\S]*?)<\/title[^>]*>/i);
  if (tm) title = decodeHtmlEntities(tm[1].trim()).slice(0, 200);

  let bgColor = "";
  let fgColor = "";
  let linkColor = "";
  let svgFill = "";
  const classFills = Object.create(null);
  const styleRe = /<style(?:[\s/][^>]*)?>([\s\S]*?)<\/style[^>]*>/gi;
  let sm;
  while ((sm = styleRe.exec(src)) !== null) {
    const css = sm[1].replace(/\/\*[\s\S]*?\*\//g, "");
    const bodyM = css.match(/(?:^|[}\s])body\s*\{([^}]*)\}/i);
    if (bodyM) {
      const bgM = bodyM[1].match(/background(?:-color)?\s*:\s*([^;]+)/i);
      if (bgM) bgColor = safeHexColor(bgM[1]) || bgColor;
      const fgM = bodyM[1].match(/(?:^|;)\s*color\s*:\s*([^;]+)/i);
      if (fgM) fgColor = safeHexColor(fgM[1]) || fgColor;
    }
    const aM = css.match(/(?:^|[}\s])a\s*\{([^}]*)\}/i);
    if (aM) {
      const lcM = aM[1].match(/(?:^|;)\s*color\s*:\s*([^;]+)/i);
      if (lcM) linkColor = safeHexColor(lcM[1]) || linkColor;
    }
    const clsRe = /\.([a-zA-Z0-9_-]+)\s*\{([^}]*)\}/g;
    let cm;
    while ((cm = clsRe.exec(css)) !== null) {
      const fM = cm[2].match(/(?:fill|color)\s*:\s*([^;]+)/i);
      const col = fM ? safeHexColor(fM[1]) : "";
      if (col) {
        classFills[cm[1].toLowerCase()] = col;
        if (cm[1].toLowerCase() === "hero") svgFill = col;
      }
    }
  }

  const blocks = [];
  const downloads = [];
  let body = src
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<script(?:[\s/][^>]*)?>[\s\S]*?<\/script[^>]*>/gi, "")
    .replace(/<style(?:[\s/][^>]*)?>[\s\S]*?<\/style[^>]*>/gi, "")
    .replace(/<head(?:[\s/][^>]*)?>[\s\S]*?<\/head[^>]*>/gi, "")
    .replace(/<iframe(?:[\s/][^>]*)?>[\s\S]*?<\/iframe[^>]*>/gi, "")
    .replace(/<textarea(?:[\s/][^>]*)?>[\s\S]*?<\/textarea[^>]*>/gi, "")
    .replace(/<noscript(?:[\s/][^>]*)?>[\s\S]*?<\/noscript[^>]*>/gi, "")
    .replace(/<xmp(?:[\s/][^>]*)?>[\s\S]*?<\/xmp[^>]*>/gi, "")
    .replace(/<img(?:[\s/][^>]*)?src\s*=\s*["']https?:[^"']*["'][^>]*>/gi, "");

  // Extract safe inline <svg> blocks and <img> blocks in document order
  const hasSvg = /<svg(?:[\s/][^>]*)?>[\s\S]*?<\/svg[^>]*>/i.test(body);
  if (hasSvg) {
    body = body.replace(/<h1(?:[\s/][^>]*)?class\s*=\s*["'][^"']*\bsr\b[^"']*["'][^>]*>[\s\S]*?<\/h1[^>]*>/gi, "");
  }

  // Collect <a href="..." download="..."> links for native Save buttons (bounded)
  const dlRe = /<a(?:[\s/]([^>]*))?>([\s\S]*?)<\/a[^>]*>/gi;
  let dm;
  while ((dm = dlRe.exec(body)) !== null && downloads.length < MAX_DOWNLOADS_BAR_ITEMS) {
    const aAttrs = dm[1] || "";
    const dlAttrM = aAttrs.match(/(?:^|[\s/])download(?:\s*=\s*(?:"([^"]*)"|'([^']*)'))?/i);
    const hm = aAttrs.match(/(?:^|[\s/])href\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    const href = hm ? decodeHtmlEntities((hm[1] || hm[2] || "").trim()) : "";
    if (!href) continue;
    const isCid = /^cid:\/\/([A-Za-z0-9]{8,128})$/i.exec(href);
    const relResolved = !isCid ? resolveRelativeSitePath(href, curPath) : null;
    const explicitDownload = Boolean(dlAttrM);
    const isBinary = relResolved ? isBinaryDownloadPath(relResolved) : false;
    if (!explicitDownload && !isBinary) continue;
    const rawLabel = sanitizeFilenameDisplay(decodeHtmlEntities(dm[2].replace(/<[^>]*>/g, "").trim()));
    const label = rawLabel.slice(0, 64);
    let filename = dlAttrM ? sanitizeFilenameDisplay(decodeHtmlEntities((dlAttrM[1] || dlAttrM[2] || "").trim())) : "";
    if (!filename && relResolved) {
      const parts = relResolved.split(/[?#]/)[0].split("/");
      filename = sanitizeFilenameDisplay(parts[parts.length - 1] || "");
    }
    if (!filename && isCid) filename = isCid[1].slice(0, 12) + ".bin";
    if (isCid) {
      downloads.push({
        href: "cid://" + isCid[1],
        cid: isCid[1],
        path: "",
        filename: filename,
        label: label || filename,
      });
    } else if (relResolved && siteBase) {
      downloads.push({
        href: siteBase + relResolved,
        cid: "",
        path: relResolved.split(/[?#]/)[0],
        filename: filename,
        label: label || filename,
      });
    }
  }

  const SAFE_TAGS = {
    h1: true, h2: true, h3: true, h4: true, p: true, ul: true, ol: true, li: true,
    b: true, strong: true, i: true, em: true, code: true, pre: true, blockquote: true,
    br: true, hr: true, span: true, div: true,
  };

  function cleanFragment(frag) {
    const s = String(frag || "");
    let out = "";
    let idx = 0;
    while (idx < s.length) {
      const lt = s.indexOf("<", idx);
      if (lt === -1) {
        out += escapeHtml(decodeHtmlEntities(s.slice(idx)));
        break;
      }
      if (lt > idx) {
        out += escapeHtml(decodeHtmlEntities(s.slice(idx, lt)));
      }
      if (s.slice(lt, lt + 4) === "<!--") {
        const cEnd = s.indexOf("-->", lt + 4);
        idx = cEnd === -1 ? s.length : cEnd + 3;
        continue;
      }
      const gt = s.indexOf(">", lt + 1);
      if (gt === -1) {
        out += escapeHtml(s.slice(lt));
        break;
      }
      const inside = s.slice(lt + 1, gt);
      const isClose = inside.charAt(0) === "/";
      const rest = isClose ? inside.slice(1) : inside;
      const nameM = rest.match(/^([a-zA-Z][a-zA-Z0-9]*)/);
      if (!nameM) {
        idx = gt + 1;
        continue;
      }
      const low = nameM[1].toLowerCase();
      const attrPart = rest.slice(nameM[0].length);
      if (attrPart.length > 0 && !/^[\s/]/.test(attrPart)) {
        idx = gt + 1;
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(SAFE_TAGS, low)) {
        out += isClose ? "</" + low + ">" : "<" + low + ">";
      } else if (low === "a") {
        if (isClose) {
          out += "</a>";
        } else {
          const hm = attrPart.match(/(?:^|[\s/])href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s/>]+))/i);
          const rawHref = hm ? (hm[1] !== undefined ? hm[1] : (hm[2] !== undefined ? hm[2] : hm[3])) : "";
          const href = decodeHtmlEntities(String(rawHref || "").trim());
          if (/^(lns|cid):\/\//i.test(href) || isExternalHttpsUrl(href)) {
            out += '<a href="' + escapeHtml(href) + '">';
          } else if (href && siteBase) {
            const cleanPath = resolveRelativeSitePath(href, curPath);
            if (cleanPath) {
              out += '<a href="' + escapeHtml(siteBase + cleanPath) + '">';
            }
          }
        }
      }
      idx = gt + 1;
    }
    return out;
  }

  function parseImgTagToBlock(rawImg) {
    const attrs = rawImg.slice(4, rawImg.length - 1);
    const src = decodeHtmlEntities(getSvgAttr(attrs, "src") || "").trim();
    if (!src || CTRL_RE.test(src)) return null;
    const alt = decodeHtmlEntities(getSvgAttr(attrs, "alt") || "");
    const wRaw = Number(String(getSvgAttr(attrs, "width") || "").replace(/px$/i, ""));
    const hRaw = Number(String(getSvgAttr(attrs, "height") || "").replace(/px$/i, ""));
    const width = wRaw > 0 && wRaw <= 2000 ? Math.round(wRaw) : null;
    const height = hRaw > 0 && hRaw <= 2000 ? Math.round(hRaw) : null;

    if (/^data:image\/(?:png|jpeg|gif|webp);base64,[A-Za-z0-9+/=\r\n]+$/i.test(src) && src.length <= 131072) {
      return { kind: "image", data_uri: src, src_cid: "", src_path: "", alt: alt, width: width, height: height };
    }
    const cidM = /^cid:\/\/([A-Za-z0-9]{8,128})$/i.exec(src);
    if (cidM) {
      return { kind: "image", data_uri: "", src_cid: cidM[1], src_path: "", alt: alt, width: width, height: height };
    }
    if (src.indexOf(":") === -1 && src.indexOf("//") !== 0 && siteBase) {
      const rel = resolveRelativeSitePath(src, curPath);
      if (rel) {
        return {
          kind: "image",
          data_uri: "",
          src_cid: "",
          src_path: rel.split(/[?#]/)[0],
          alt: alt,
          width: width,
          height: height,
        };
      }
    }
    return null;
  }

  const mediaRe = /<svg(?:[\s/][^>]*)?>[\s\S]*?<\/svg[^>]*>|<img(?:[\s/][^>]*)?>/gi;
  let lastIdx = 0;
  let m;
  let pageSvgOps = 0;
  let pageSvgPathBytes = 0;
  let imgCount = 0;
  while ((m = mediaRe.exec(body)) !== null && blocks.length < MAX_FALLBACK_BLOCKS) {
    const before = cleanFragment(body.slice(lastIdx, m.index)).trim();
    if (before && blocks.length < MAX_FALLBACK_BLOCKS) blocks.push({ kind: "html", html: before });
    const rawTag = m[0];
    if (/^<img\b/i.test(rawTag)) {
      if (imgCount < MAX_FALLBACK_IMAGES && blocks.length < MAX_FALLBACK_BLOCKS) {
        const imgBlock = parseImgTagToBlock(rawTag);
        if (imgBlock) {
          blocks.push(imgBlock);
          imgCount += 1;
        }
      }
      lastIdx = m.index + rawTag.length;
      continue;
    }
    const rawSvg = rawTag;
    const lowSvg = stripBenignSvgXmlns(rawSvg.toLowerCase());
    const safeSvg =
      rawSvg.length <= 65536 &&
      lowSvg.indexOf("<script") === -1 &&
      lowSvg.indexOf("<foreignobject") === -1 &&
      lowSvg.indexOf("javascript:") === -1 &&
      lowSvg.indexOf("http://") === -1 &&
      lowSvg.indexOf("https://") === -1 &&
      !/\son[a-z]+\s*=/i.test(lowSvg);
    if (safeSvg && pageSvgOps < MAX_PAGE_SVG_OPS && pageSvgPathBytes < MAX_PAGE_SVG_PATH_BYTES && blocks.length < MAX_FALLBACK_BLOCKS) {
      const vb = rawSvg.match(/viewBox\s*=\s*["']\s*([\d.-]+)[\s,]+([\d.-]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i);
      const vbX = vb ? Number(vb[1]) : 0;
      const vbY = vb ? Number(vb[2]) : 0;
      const vbW = vb && Number(vb[3]) > 0 ? Number(vb[3]) : 600;
      const vbH = vb && Number(vb[4]) > 0 ? Number(vb[4]) : 120;
      if (isValidSvgViewBox(vbW, vbH)) {
        const w = clampCanvasDim(vbW < 120 ? Math.min(760, Math.ceil(vbW * 10)) : Math.min(760, Math.ceil(vbW)), MAX_SVG_CANVAS_DIM);
        const h = clampCanvasDim(Math.max(24, Math.round((w * vbH) / vbW)), MAX_SVG_CANVAS_DIM);
        const fillMatch = rawSvg.slice(0, rawSvg.indexOf(">")).match(/\bfill\s*=\s*["']([^"']+)["']/i);
        const defaultFill = (fillMatch && safeHexColor(fillMatch[1])) || svgFill || linkColor || fgColor || "#0055ff";
        const altMatch = rawSvg.slice(0, rawSvg.indexOf(">")).match(/aria-label\s*=\s*["']([^"']+)["']/i);
        const alt = altMatch ? decodeHtmlEntities(altMatch[1]) : "";
        const rawOps = extractSvgCanvasOps(rawSvg, defaultFill, classFills);
        const ops = [];
        for (let oi = 0; oi < rawOps.length; oi++) {
          if (pageSvgOps >= MAX_PAGE_SVG_OPS) break;
          const o = rawOps[oi];
          const bLen = (o.d ? o.d.length : 0) + (o.points ? o.points.length : 0);
          if (pageSvgPathBytes + bLen > MAX_PAGE_SVG_PATH_BYTES) break;
          pageSvgOps += 1;
          pageSvgPathBytes += bLen;
          ops.push(o);
        }
        if (ops.length > 0) {
          blocks.push({
            kind: "svg",
            alt: alt,
            vb_x: vbX,
            vb_y: vbY,
            vb_w: vbW,
            vb_h: vbH,
            width: w,
            height: h,
            ops: ops,
          });
        } else if (alt) {
          blocks.push({ kind: "html", html: "<h2>" + escapeHtml(alt) + "</h2>" });
        }
      }
    }
    lastIdx = m.index + rawSvg.length;
  }
  const tail = blocks.length < MAX_FALLBACK_BLOCKS ? cleanFragment(body.slice(lastIdx)).trim() : "";
  if (tail) blocks.push({ kind: "html", html: tail });

  const htmlAll = blocks.filter(function (b) { return b.kind === "html"; }).map(function (b) { return b.html; }).join("");
  return {
    title: title,
    html: htmlAll,
    bg_color: bgColor || null,
    fg_color: fgColor || null,
    link_color: linkColor || null,
    blocks: blocks,
    downloads: downloads,
  };
}

function stripBenignSvgXmlns(lowerSvg) {
  return String(lowerSvg || "")
    .replace(/xmlns\s*=\s*"http:\/\/www\.w3\.org\/2000\/svg"/g, "")
    .replace(/xmlns\s*=\s*'http:\/\/www\.w3\.org\/2000\/svg'/g, "")
    .replace(/xmlns:xlink\s*=\s*"http:\/\/www\.w3\.org\/1999\/xlink"/g, "")
    .replace(/xmlns:xlink\s*=\s*'http:\/\/www\.w3\.org\/1999\/xlink'/g, "");
}

export function isSvgPath(rawPath) {
  const clean = String(rawPath || "").split(/[?#]/)[0].trim().toLowerCase();
  return clean.length >= 4 && clean.slice(-4) === ".svg";
}

export function isSvgBytes(bytes) {
  const b = bytes || [];
  if (b.length === 0 || b.length > 262144) return false;
  const sliceLen = Math.min(b.length, 1024);
  const head = bytesToUtf8(b.slice(0, sliceLen)).replace(/^\uFEFF/, "").trim().toLowerCase();
  if (head.indexOf("<svg") === 0) return true;
  if ((head.indexOf("<?xml") === 0 || head.indexOf("<!--") === 0) && head.indexOf("<svg") !== -1) {
    return true;
  }
  return false;
}

export function parseStandaloneSvgToNodePatch(rawSvg, defaultFill) {
  const src = String(rawSvg || "").replace(/^\uFEFF/, "").trim();
  if (!src || src.length > 65536) return null;
  const lowCheck = stripBenignSvgXmlns(src.toLowerCase());
  if (
    lowCheck.indexOf("<script") !== -1 ||
    lowCheck.indexOf("<foreignobject") !== -1 ||
    lowCheck.indexOf("<!doctype") !== -1 ||
    lowCheck.indexOf("<!entity") !== -1 ||
    lowCheck.indexOf("javascript:") !== -1 ||
    lowCheck.indexOf("http://") !== -1 ||
    lowCheck.indexOf("https://") !== -1 ||
    lowCheck.indexOf("data:") !== -1 ||
    lowCheck.indexOf("file:") !== -1 ||
    /\son[a-z]+\s*=/i.test(lowCheck)
  ) {
    return null;
  }
  const svgStart = src.toLowerCase().indexOf("<svg");
  if (svgStart === -1) return null;
  const sub = src.slice(svgStart);
  const gt = sub.indexOf(">");
  if (gt === -1) return null;
  const openTag = sub.slice(0, gt + 1);
  const vb = openTag.match(/viewBox\s*=\s*["']\s*([\d.-]+)[\s,]+([\d.-]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i);
  const wAttr = Number(String(getSvgAttr(openTag, "width") || "").replace(/px$/i, ""));
  const hAttr = Number(String(getSvgAttr(openTag, "height") || "").replace(/px$/i, ""));
  const vbX = vb ? Number(vb[1]) : 0;
  const vbY = vb ? Number(vb[2]) : 0;
  const vbW = vb && Number(vb[3]) > 0 ? Number(vb[3]) : (wAttr > 0 ? wAttr : 100);
  const vbH = vb && Number(vb[4]) > 0 ? Number(vb[4]) : (hAttr > 0 ? hAttr : 100);
  if (!isValidSvgViewBox(vbW, vbH)) return null;
  const natW = clampCanvasDim(wAttr > 0 && wAttr <= MAX_SVG_CANVAS_DIM ? Math.round(wAttr) : Math.min(760, Math.ceil(vbW)), MAX_SVG_CANVAS_DIM);
  const natH = clampCanvasDim(hAttr > 0 && hAttr <= MAX_SVG_CANVAS_DIM ? Math.round(hAttr) : Math.max(1, Math.round((natW * vbH) / (vbW || 1))), MAX_SVG_CANVAS_DIM);
  const fillAttr = getSvgAttr(openTag, "fill");
  const effFill = (fillAttr && safeHexColor(fillAttr)) || defaultFill || "#1b1a17";
  const ops = extractSvgCanvasOps(sub, effFill, null);
  if (ops.length === 0) return null;
  return {
    kind: "svg",
    alt: decodeHtmlEntities(getSvgAttr(openTag, "aria-label") || ""),
    natural_width: natW,
    natural_height: natH,
    vb_x: vbX,
    vb_y: vbY,
    vb_w: vbW,
    vb_h: vbH,
    ops: ops,
  };
}

function getSvgAttr(attrs, name) {
  const re = new RegExp("(?:^|[\\s/])" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')", "i");
  const m = String(attrs || "").match(re);
  return m ? (m[1] !== undefined ? m[1] : m[2]) : "";
}

function parseSvgStyleDecls(attrs) {
  const map = Object.create(null);
  const raw = getSvgAttr(attrs, "style");
  if (!raw) return map;
  const parts = raw.split(";");
  for (let i = 0; i < parts.length; i++) {
    const colon = parts[i].indexOf(":");
    if (colon === -1) continue;
    const k = parts[i].slice(0, colon).trim().toLowerCase();
    const v = parts[i].slice(colon + 1).trim();
    if (k && v) map[k] = v;
  }
  return map;
}

function parseSvgPaintValue(rawVal, currentColor) {
  if (!rawVal) return null;
  const low = String(rawVal).trim().toLowerCase();
  if (low === "none" || low === "transparent") return { mode: "none", color: "" };
  if (low === "currentcolor") return { mode: "color", color: currentColor || "#000000" };
  const c = safeHexColor(rawVal);
  return c ? { mode: "color", color: c } : null;
}

function parseSvgTranslate(transformStr) {
  const m = String(transformStr || "").match(/translate\(\s*([^)]+)\)/i);
  if (!m) return { tx: 0, ty: 0 };
  const nums = m[1].trim().split(/[\s,]+/).map(Number);
  return {
    tx: isFinite(nums[0]) ? nums[0] : 0,
    ty: nums.length > 1 && isFinite(nums[1]) ? nums[1] : 0,
  };
}

function sanitizeSvgLinecap(val) {
  const low = String(val || "").trim().toLowerCase();
  return (low === "butt" || low === "round" || low === "square") ? low : null;
}

function sanitizeSvgLinejoin(val) {
  const low = String(val || "").trim().toLowerCase();
  return (low === "miter" || low === "round" || low === "bevel") ? low : null;
}

function parseSvgStrokeWidth(raw) {
  if (!raw) return null;
  const n = Number(String(raw).trim().replace(/px$/i, ""));
  return isFinite(n) && n > 0 ? Math.max(0.1, Math.min(64, n)) : null;
}

function resolveSvgElemStyle(attrs, styleMap, currentColor, classFills) {
  let fillSpec = null;
  const clsAttr = getSvgAttr(attrs, "class");
  if (clsAttr && classFills) {
    const parts = clsAttr.trim().split(/\s+/);
    for (let i = 0; i < parts.length; i++) {
      const key = parts[i].toLowerCase();
      const c = Object.prototype.hasOwnProperty.call(classFills, key) ? classFills[key] : "";
      if (c) fillSpec = { mode: "color", color: c };
    }
  }
  const attrFill = parseSvgPaintValue(getSvgAttr(attrs, "fill"), currentColor);
  if (attrFill) fillSpec = attrFill;
  const styleFill = parseSvgPaintValue(styleMap["fill"], currentColor);
  if (styleFill) fillSpec = styleFill;

  let strokeSpec = null;
  const attrStroke = parseSvgPaintValue(getSvgAttr(attrs, "stroke"), currentColor);
  if (attrStroke) strokeSpec = attrStroke;
  const styleStroke = parseSvgPaintValue(styleMap["stroke"], currentColor);
  if (styleStroke) strokeSpec = styleStroke;

  const strokeWidth = parseSvgStrokeWidth(styleMap["stroke-width"] || getSvgAttr(attrs, "stroke-width"));
  const strokeLinecap = sanitizeSvgLinecap(styleMap["stroke-linecap"] || getSvgAttr(attrs, "stroke-linecap"));
  const strokeLinejoin = sanitizeSvgLinejoin(styleMap["stroke-linejoin"] || getSvgAttr(attrs, "stroke-linejoin"));

  const opRaw = styleMap["opacity"] || styleMap["fill-opacity"] || styleMap["stroke-opacity"] ||
    getSvgAttr(attrs, "opacity") || getSvgAttr(attrs, "fill-opacity") || getSvgAttr(attrs, "stroke-opacity");
  const opacity = opRaw !== "" && opRaw !== undefined && !isNaN(Number(opRaw))
    ? Math.max(0, Math.min(1, Number(opRaw)))
    : 1;

  return {
    fillSpec: fillSpec,
    strokeSpec: strokeSpec,
    strokeWidth: strokeWidth,
    strokeLinecap: strokeLinecap,
    strokeLinejoin: strokeLinejoin,
    opacity: opacity,
  };
}

function deriveSvgGroupState(parent, attrs, defaultFill, classFills) {
  const styleMap = parseSvgStyleDecls(attrs);
  const resolved = resolveSvgElemStyle(attrs, styleMap, defaultFill, classFills);
  let fill = parent.fill;
  let fillNone = parent.fillNone;
  if (resolved.fillSpec) {
    if (resolved.fillSpec.mode === "none") {
      fill = "";
      fillNone = true;
    } else {
      fill = resolved.fillSpec.color;
      fillNone = false;
    }
  }
  let stroke = parent.stroke;
  if (resolved.strokeSpec) {
    stroke = resolved.strokeSpec.mode === "none" ? "" : resolved.strokeSpec.color;
  }
  const tr = parseSvgTranslate(getSvgAttr(attrs, "transform"));
  return {
    fill: fill,
    fillNone: fillNone,
    stroke: stroke,
    strokeWidth: resolved.strokeWidth !== null ? resolved.strokeWidth : parent.strokeWidth,
    strokeLinecap: resolved.strokeLinecap || parent.strokeLinecap,
    strokeLinejoin: resolved.strokeLinejoin || parent.strokeLinejoin,
    opacity: Math.max(0, Math.min(1, parent.opacity * resolved.opacity)),
    tx: parent.tx + tr.tx,
    ty: parent.ty + tr.ty,
  };
}

export function extractSvgCanvasOps(rawSvg, defaultFill, classFills) {
  const defs = Object.create(null);
  const ops = [];
  let rootState = {
    fill: defaultFill || "#000000",
    fillNone: false,
    stroke: "",
    strokeWidth: null,
    strokeLinecap: null,
    strokeLinejoin: null,
    opacity: 1,
    tx: 0,
    ty: 0,
  };
  const groups = [];
  let inDefs = false;
  let seenRootSvg = false;
  let defCount = 0;
  let useCount = 0;
  let totalPathBytes = 0;
  const tagRe = /<(\/?)([a-zA-Z0-9:_-]+)([^>]*)>/g;
  let m;
  while ((m = tagRe.exec(String(rawSvg || ""))) !== null && ops.length < MAX_SVG_OPS) {
    const isClose = m[1] === "/";
    const tag = m[2].toLowerCase();
    const rawAttrs = m[3] || "";
    const isSelfClosing = !isClose && /\/\s*$/.test(rawAttrs);
    const attrs = isSelfClosing ? rawAttrs.replace(/\/\s*$/, "") : rawAttrs;

    if (tag === "svg" && !inDefs && !isClose && !seenRootSvg) {
      seenRootSvg = true;
      rootState = deriveSvgGroupState(rootState, attrs, defaultFill, classFills);
      continue;
    }
    if (tag === "defs") {
      inDefs = !isClose;
      continue;
    }
    if (tag === "g" && !inDefs) {
      if (isClose) {
        groups.pop();
      } else if (!isSelfClosing && groups.length < 32) {
        const parent = groups.length > 0 ? groups[groups.length - 1] : rootState;
        groups.push(deriveSvgGroupState(parent, attrs, defaultFill, classFills));
      }
      continue;
    }
    if (isClose) continue;

    const grp = groups.length > 0 ? groups[groups.length - 1] : rootState;
    const effCurrentColor = grp.fill || defaultFill || "#000000";
    const styleMap = parseSvgStyleDecls(attrs);
    const elemStyle = resolveSvgElemStyle(attrs, styleMap, effCurrentColor, classFills);
    const opacity = Math.max(0, Math.min(1, grp.opacity * elemStyle.opacity));

    const fill = elemStyle.fillSpec
      ? (elemStyle.fillSpec.mode === "none" ? "" : elemStyle.fillSpec.color)
      : (grp.fillNone ? "" : (grp.fill || defaultFill || ""));
    const stroke = elemStyle.strokeSpec
      ? (elemStyle.strokeSpec.mode === "none" ? "" : elemStyle.strokeSpec.color)
      : grp.stroke;
    const strokeWidth = elemStyle.strokeWidth !== null ? elemStyle.strokeWidth : grp.strokeWidth;
    const strokeLinecap = elemStyle.strokeLinecap || grp.strokeLinecap;
    const strokeLinejoin = elemStyle.strokeLinejoin || grp.strokeLinejoin;

    if (tag === "path") {
      const d = getSvgAttr(attrs, "d");
      if (!d) continue;
      const id = getSvgAttr(attrs, "id");
      if (id && d.length <= MAX_SVG_TOTAL_PATH_BYTES) {
        const cleanId = id.trim();
        if (cleanId && (Object.prototype.hasOwnProperty.call(defs, cleanId) || defCount < MAX_SVG_DEFS)) {
          if (!Object.prototype.hasOwnProperty.call(defs, cleanId)) defCount += 1;
          defs[cleanId] = d;
        }
      }
      if (inDefs) continue;
      if (!fill && !stroke) continue;
      if (totalPathBytes + d.length > MAX_SVG_TOTAL_PATH_BYTES) break;
      totalPathBytes += d.length;
      const tr = parseSvgTranslate(getSvgAttr(attrs, "transform"));
      ops.push({
        op: "path",
        d: d,
        x: grp.tx + tr.tx,
        y: grp.ty + tr.ty,
        fill: fill || "",
        stroke: stroke || null,
        stroke_width: strokeWidth,
        stroke_linecap: strokeLinecap,
        stroke_linejoin: strokeLinejoin,
        opacity: opacity,
      });
    } else if (tag === "use" && !inDefs) {
      if (useCount >= MAX_SVG_USE_EXPANSIONS) continue;
      const href = (getSvgAttr(attrs, "href") || getSvgAttr(attrs, "xlink:href") || "").trim().replace(/^#/, "");
      const d = Object.prototype.hasOwnProperty.call(defs, href) ? defs[href] : "";
      if (!d) continue;
      if (!fill && !stroke) continue;
      if (totalPathBytes + d.length > MAX_SVG_TOTAL_PATH_BYTES) break;
      useCount += 1;
      totalPathBytes += d.length;
      const x = Number(getSvgAttr(attrs, "x") || 0) || 0;
      const y = Number(getSvgAttr(attrs, "y") || 0) || 0;
      const tr = parseSvgTranslate(getSvgAttr(attrs, "transform"));
      ops.push({
        op: "path",
        d: d,
        x: x + grp.tx + tr.tx,
        y: y + grp.ty + tr.ty,
        fill: fill || "",
        stroke: stroke || null,
        stroke_width: strokeWidth,
        stroke_linecap: strokeLinecap,
        stroke_linejoin: strokeLinejoin,
        opacity: opacity,
      });
    } else if (tag === "rect" && !inDefs) {
      if (!fill && !stroke) continue;
      const x = Number(getSvgAttr(attrs, "x") || 0) || 0;
      const y = Number(getSvgAttr(attrs, "y") || 0) || 0;
      const w = Number(String(getSvgAttr(attrs, "width") || "").replace(/px$/i, ""));
      const h = Number(String(getSvgAttr(attrs, "height") || "").replace(/px$/i, ""));
      const rx = Number(String(getSvgAttr(attrs, "rx") || getSvgAttr(attrs, "ry") || "").replace(/px$/i, "")) || null;
      if (w > 0 && h > 0) {
        ops.push({
          op: "rect",
          x: x + grp.tx,
          y: y + grp.ty,
          w: w,
          h: h,
          rx: rx,
          fill: fill || "",
          stroke: stroke || null,
          stroke_width: strokeWidth,
          stroke_linecap: strokeLinecap,
          stroke_linejoin: strokeLinejoin,
          opacity: opacity,
        });
      }
    } else if (tag === "circle" && !inDefs) {
      if (!fill && !stroke) continue;
      const cx = Number(getSvgAttr(attrs, "cx") || 0) || 0;
      const cy = Number(getSvgAttr(attrs, "cy") || 0) || 0;
      const r = Number(getSvgAttr(attrs, "r") || 0);
      if (r > 0) {
        ops.push({
          op: "circle",
          x: cx + grp.tx,
          y: cy + grp.ty,
          r: r,
          fill: fill || "",
          stroke: stroke || null,
          stroke_width: strokeWidth,
          stroke_linecap: strokeLinecap,
          stroke_linejoin: strokeLinejoin,
          opacity: opacity,
        });
      }
    } else if (tag === "polygon" && !inDefs) {
      const pts = getSvgAttr(attrs, "points");
      if ((fill || stroke) && pts) {
        if (totalPathBytes + pts.length > MAX_SVG_TOTAL_PATH_BYTES) break;
        totalPathBytes += pts.length;
        ops.push({
          op: "polygon",
          points: pts,
          x: grp.tx,
          y: grp.ty,
          fill: fill || "",
          stroke: stroke || null,
          stroke_width: strokeWidth,
          stroke_linecap: strokeLinecap,
          stroke_linejoin: strokeLinejoin,
          opacity: opacity,
        });
      }
    } else if (tag === "line" && !inDefs) {
      if (!stroke) continue;
      const x1 = Number(getSvgAttr(attrs, "x1") || 0) || 0;
      const y1 = Number(getSvgAttr(attrs, "y1") || 0) || 0;
      const x2 = Number(getSvgAttr(attrs, "x2") || 0) || 0;
      const y2 = Number(getSvgAttr(attrs, "y2") || 0) || 0;
      const d = "M" + x1 + " " + y1 + "L" + x2 + " " + y2;
      if (totalPathBytes + d.length > MAX_SVG_TOTAL_PATH_BYTES) break;
      totalPathBytes += d.length;
      ops.push({
        op: "path",
        d: d,
        x: grp.tx,
        y: grp.ty,
        fill: "",
        stroke: stroke,
        stroke_width: strokeWidth !== null ? strokeWidth : 1,
        stroke_linecap: strokeLinecap,
        stroke_linejoin: strokeLinejoin,
        opacity: opacity,
      });
    } else if (tag === "polyline" && !inDefs) {
      const pts = getSvgAttr(attrs, "points");
      if ((!fill && !stroke) || !pts) continue;
      if (totalPathBytes + pts.length > MAX_SVG_TOTAL_PATH_BYTES) break;
      const nums = (String(pts).match(/-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?/gi) || []).slice(0, MAX_SVG_POLYGON_TOKENS);
      if (nums.length >= 4) {
        let d = "M" + nums[0] + " " + nums[1];
        for (let p = 2; p + 1 < nums.length; p += 2) {
          d += " L" + nums[p] + " " + nums[p + 1];
        }
        if (totalPathBytes + d.length > MAX_SVG_TOTAL_PATH_BYTES) break;
        totalPathBytes += d.length;
        ops.push({
          op: "path",
          d: d,
          x: grp.tx,
          y: grp.ty,
          fill: fill || "",
          stroke: stroke || null,
          stroke_width: strokeWidth,
          stroke_linecap: strokeLinecap,
          stroke_linejoin: strokeLinejoin,
          opacity: opacity,
        });
      }
    }
  }
  return ops;
}

// Draws a sanitized `kind: "svg"` block onto a QtQuick Canvas 2D context (zero QtSvg dependency).
// Accepts both JS Arrays and Qt QVariantList array-like objects for `block.ops`.
export function drawSvgToCanvas(ctx, block, canvasW, canvasH) {
  if (!ctx || !block || canvasW <= 0 || canvasH <= 0) return;
  const effW = clampCanvasDim(canvasW, MAX_SVG_CANVAS_DIM);
  const effH = clampCanvasDim(canvasH, MAX_SVG_CANVAS_DIM);
  const ops = toArray(block.ops);
  if (ops.length === 0) return;
  const vbX = Number(block.vb_x || 0) || 0;
  const vbY = Number(block.vb_y || 0) || 0;
  const vbW = Number(block.vb_w || 0) > 0 ? Number(block.vb_w) : 100;
  const vbH = Number(block.vb_h || 0) > 0 ? Number(block.vb_h) : 100;
  if (!isValidSvgViewBox(vbW, vbH)) return;

  ctx.clearRect(0, 0, effW, effH);
  ctx.save();
  ctx.scale(effW / vbW, effH / vbH);
  if (vbX !== 0 || vbY !== 0) ctx.translate(-vbX, -vbY);

  const opLimit = Math.min(ops.length, MAX_SVG_OPS);
  let drawnPathBytes = 0;
  for (let i = 0; i < opLimit; i++) {
    const item = ops[i];
    if (!item || (!item.fill && !item.stroke)) continue;
    ctx.save();
    ctx.globalAlpha = item.opacity !== undefined && item.opacity !== null && !isNaN(Number(item.opacity)) ? Number(item.opacity) : 1;
    if (item.fill) ctx.fillStyle = item.fill;
    if (item.stroke) {
      ctx.strokeStyle = item.stroke;
      ctx.lineWidth = Number(item.stroke_width || 1) || 1;
      ctx.lineCap = item.stroke_linecap || "butt";
      ctx.lineJoin = item.stroke_linejoin || "miter";
    }

    if (item.op === "rect") {
      const rx = Number(item.rx || 0) || 0;
      const x = Number(item.x || 0) || 0;
      const y = Number(item.y || 0) || 0;
      const w = Number(item.w || 0) || 0;
      const h = Number(item.h || 0) || 0;
      if (rx > 0) {
        const r = Math.min(rx, w / 2, h / 2);
        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.lineTo(x + w - r, y);
        ctx.quadraticCurveTo(x + w, y, x + w, y + r);
        ctx.lineTo(x + w, y + h - r);
        ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
        ctx.lineTo(x + r, y + h);
        ctx.quadraticCurveTo(x, y + h, x, y + h - r);
        ctx.lineTo(x, y + r);
        ctx.quadraticCurveTo(x, y, x + r, y);
        ctx.closePath();
        if (item.fill) ctx.fill();
        if (item.stroke && ctx.stroke) ctx.stroke();
      } else {
        if (item.fill) ctx.fillRect(x, y, w, h);
        if (item.stroke) {
          if (ctx.strokeRect) {
            ctx.strokeRect(x, y, w, h);
          } else if (ctx.stroke) {
            ctx.beginPath();
            ctx.moveTo(x, y);
            ctx.lineTo(x + w, y);
            ctx.lineTo(x + w, y + h);
            ctx.lineTo(x, y + h);
            ctx.closePath();
            ctx.stroke();
          }
        }
      }
    } else if (item.op === "circle") {
      ctx.beginPath();
      ctx.arc(Number(item.x || 0) || 0, Number(item.y || 0) || 0, Number(item.r || 0) || 0, 0, Math.PI * 2);
      if (item.fill) ctx.fill();
      if (item.stroke && ctx.stroke) ctx.stroke();
    } else if (item.op === "polygon" && item.points) {
      const ptsStr = String(item.points);
      if (drawnPathBytes + ptsStr.length > MAX_SVG_TOTAL_PATH_BYTES) {
        ctx.restore();
        break;
      }
      drawnPathBytes += ptsStr.length;
      const ox = Number(item.x || 0) || 0;
      const oy = Number(item.y || 0) || 0;
      if (ox || oy) ctx.translate(ox, oy);
      const nums = (ptsStr.match(/-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?/gi) || []).slice(0, MAX_SVG_POLYGON_TOKENS);
      if (nums.length >= 4) {
        ctx.beginPath();
        ctx.moveTo(Number(nums[0]), Number(nums[1]));
        for (let p = 2; p + 1 < nums.length; p += 2) {
          ctx.lineTo(Number(nums[p]), Number(nums[p + 1]));
        }
        ctx.closePath();
        if (item.fill) ctx.fill();
        if (item.stroke && ctx.stroke) ctx.stroke();
      }
    } else if (item.op === "path" && item.d) {
      const dStr = String(item.d);
      if (drawnPathBytes + dStr.length > MAX_SVG_TOTAL_PATH_BYTES) {
        ctx.restore();
        break;
      }
      drawnPathBytes += dStr.length;
      const ox = Number(item.x || 0) || 0;
      const oy = Number(item.y || 0) || 0;
      if (ox || oy) ctx.translate(ox, oy);
      traceSvgPath(ctx, dStr);
      if (item.fill) ctx.fill();
      if (item.stroke && ctx.stroke) ctx.stroke();
    }
    ctx.restore();
  }
  ctx.restore();
}

function traceSvgPath(ctx, d) {
  const tokens = (String(d || "").match(/[a-zA-Z]|-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?/gi) || []).slice(0, 4096);
  let i = 0;
  let cmd = "";
  let prevCmd = "";
  let cx = 0;
  let cy = 0;
  let sx = 0;
  let sy = 0;
  let cpx = 0;
  let cpy = 0;
  ctx.beginPath();

  function isCmd(tok) {
    return tok && tok.length === 1 && /[a-zA-Z]/.test(tok);
  }
  function nextNum() {
    return i < tokens.length ? Number(tokens[i++]) : 0;
  }

  while (i < tokens.length) {
    if (isCmd(tokens[i])) {
      cmd = tokens[i++];
    } else if (!cmd) {
      break;
    }
    if (cmd === "M" || cmd === "m") {
      const nx = nextNum();
      const ny = nextNum();
      cx = cmd === "m" ? cx + nx : nx;
      cy = cmd === "m" ? cy + ny : ny;
      sx = cx;
      sy = cy;
      ctx.moveTo(cx, cy);
      prevCmd = cmd;
      cmd = cmd === "m" ? "l" : "L";
    } else if (cmd === "L" || cmd === "l") {
      const nx = nextNum();
      const ny = nextNum();
      cx = cmd === "l" ? cx + nx : nx;
      cy = cmd === "l" ? cy + ny : ny;
      ctx.lineTo(cx, cy);
      prevCmd = cmd;
    } else if (cmd === "H" || cmd === "h") {
      const nx = nextNum();
      cx = cmd === "h" ? cx + nx : nx;
      ctx.lineTo(cx, cy);
      prevCmd = cmd;
    } else if (cmd === "V" || cmd === "v") {
      const ny = nextNum();
      cy = cmd === "v" ? cy + ny : ny;
      ctx.lineTo(cx, cy);
      prevCmd = cmd;
    } else if (cmd === "C" || cmd === "c") {
      const x1 = nextNum(), y1 = nextNum(), x2 = nextNum(), y2 = nextNum(), x = nextNum(), y = nextNum();
      if (cmd === "c") {
        cpx = cx + x2; cpy = cy + y2;
        ctx.bezierCurveTo(cx + x1, cy + y1, cpx, cpy, cx + x, cy + y);
        cx += x; cy += y;
      } else {
        cpx = x2; cpy = y2;
        ctx.bezierCurveTo(x1, y1, x2, y2, x, y);
        cx = x; cy = y;
      }
      prevCmd = cmd;
    } else if (cmd === "S" || cmd === "s") {
      const x2 = nextNum(), y2 = nextNum(), x = nextNum(), y = nextNum();
      const x1 = (prevCmd === "C" || prevCmd === "c" || prevCmd === "S" || prevCmd === "s") ? (2 * cx - cpx) : cx;
      const y1 = (prevCmd === "C" || prevCmd === "c" || prevCmd === "S" || prevCmd === "s") ? (2 * cy - cpy) : cy;
      if (cmd === "s") {
        cpx = cx + x2; cpy = cy + y2;
        ctx.bezierCurveTo(x1, y1, cpx, cpy, cx + x, cy + y);
        cx += x; cy += y;
      } else {
        cpx = x2; cpy = y2;
        ctx.bezierCurveTo(x1, y1, x2, y2, x, y);
        cx = x; cy = y;
      }
      prevCmd = cmd;
    } else if (cmd === "Q" || cmd === "q") {
      const x1 = nextNum(), y1 = nextNum(), x = nextNum(), y = nextNum();
      if (cmd === "q") {
        cpx = cx + x1; cpy = cy + y1;
        ctx.quadraticCurveTo(cpx, cpy, cx + x, cy + y);
        cx += x; cy += y;
      } else {
        cpx = x1; cpy = y1;
        ctx.quadraticCurveTo(x1, y1, x, y);
        cx = x; cy = y;
      }
      prevCmd = cmd;
    } else if (cmd === "T" || cmd === "t") {
      const x = nextNum(), y = nextNum();
      const x1 = (prevCmd === "Q" || prevCmd === "q" || prevCmd === "T" || prevCmd === "t") ? (2 * cx - cpx) : cx;
      const y1 = (prevCmd === "Q" || prevCmd === "q" || prevCmd === "T" || prevCmd === "t") ? (2 * cy - cpy) : cy;
      cpx = x1; cpy = y1;
      if (cmd === "t") {
        ctx.quadraticCurveTo(x1, y1, cx + x, cy + y);
        cx += x; cy += y;
      } else {
        ctx.quadraticCurveTo(x1, y1, x, y);
        cx = x; cy = y;
      }
      prevCmd = cmd;
    } else if (cmd === "Z" || cmd === "z") {
      ctx.closePath();
      cx = sx;
      cy = sy;
      prevCmd = cmd;
      cmd = "";
    } else {
      // Skip unsupported command token gracefully
      prevCmd = "";
      cmd = "";
    }
  }
}

export function buildPublishDeepLink(params) {
  const payload = {};
  const name = normalizeName(params && params.name);
  if (name) payload.name = name;
  if (params && params.cid) payload.cid = String(params.cid).trim();
  if (params && params.sha256) payload.sha256 = String(params.sha256).trim().toLowerCase();
  if (params && params.site_type) payload.site_type = String(params.site_type).trim();
  if (params && params.html) payload.html = String(params.html);
  if (params && params.return_app) payload.return_app = String(params.return_app).trim();
  return "basecamp://intent/names.publish_site?p=" + base64UrlEncodeUtf8(JSON.stringify(payload));
}

export function shortHash(value, head, tail) {
  const s = String(value || "");
  const h = head || 10;
  const t = tail || 8;
  if (s.length <= h + t + 3) return s;
  return s.slice(0, h) + "..." + s.slice(-t);
}

// ── Tabs, Verified State Transitions, Bookmarks & History ─────────────────

export function createTab(id, opts) {
  const o = opts || {};
  return {
    id: id,
    title: String(o.title || ""),
    url: String(o.url || ""),
    siteBase: String(o.siteBase || ""),
    host: String(o.host || ""),
    kind: String(o.kind || ""),
    path: String(o.path || "/"),
    mode: String(o.mode || ""),
    rootCid: String(o.rootCid || ""),
    rootSha256: String(o.rootSha256 || ""),
    verified: Boolean(o.verified),
    onChainVerified: Boolean(o.onChainVerified),
    staleVersion: o.staleVersion || null,
    skippedUnverifiedCount: Number(o.skippedUnverifiedCount || 0),
    loading: Boolean(o.loading),
    loadProgress: Number(o.loadProgress || 0),
    zoomPercent: clampZoomPercent(o.zoomPercent !== undefined ? o.zoomPercent : 100),
    history: toArray(o.history),
    historyIdx: typeof o.historyIdx === "number" ? o.historyIdx : -1,
    historyMeta: toArray(o.historyMeta),
    internalPage: String(o.internalPage || ""),
    pageData: o.pageData || null,
    siteInfo: o.siteInfo || null,
    notFoundState: o.notFoundState || null,
    storageError: o.storageError || null,
    navSeq: Number(o.navSeq || 0),
    rawHtml: String(o.rawHtml || ""),
    stylesheetsMap: o.stylesheetsMap || null,
    staticDoc: o.staticDoc || null,
    imageDataMap: o.imageDataMap || null,
    fontUrlMap: o.fontUrlMap || null,
    assetBudget: o.assetBudget || createPageAssetBudget(0, 0),
  };
}

// Security (Finding 7): Always clear verified/onChainVerified and prior page state on navigation,
// Stop, error, 404, or no-site so a stale badge can never persist for a failed or new target.
export function beginTabNavigationState(tab, parsed, nextSeq, histState) {
  return Object.assign({}, tab, {
    url: parsed.canonical,
    siteBase: parsed.siteBase,
    host: parsed.kind === "lns" ? parsed.name : parsed.cid,
    kind: parsed.kind,
    path: parsed.path,
    navSeq: nextSeq,
    history: histState.history,
    historyIdx: histState.historyIdx,
    historyMeta: histState && histState.historyMeta ? histState.historyMeta : toArray(tab && tab.historyMeta),
    internalPage: "",
    loading: true,
    loadProgress: 18,
    verified: false,
    onChainVerified: false,
    staleVersion: null,
    skippedUnverifiedCount: 0,
    mode: "",
    rootCid: "",
    rootSha256: "",
    staticDoc: null,
    pageData: null,
    siteInfo: null,
    notFoundState: null,
    storageError: null,
    rawHtml: "",
    stylesheetsMap: createSafeMap(),
    imageDataMap: createSafeMap(),
    fontUrlMap: createSafeMap(),
    assetBudget: createPageAssetBudget(0, 0),
  });
}

export function stopTabLoadingState(tab) {
  const hasDoc = Boolean(tab && tab.staticDoc);
  const isStale = Boolean(hasDoc && tab && tab.staleVersion);
  return Object.assign({}, tab, {
    loading: false,
    loadProgress: 0,
    verified: hasDoc && !isStale ? Boolean(tab.verified) : false,
    onChainVerified: hasDoc && !isStale ? Boolean(tab.onChainVerified) : false,
  });
}

export function errorTabState(tab, cid, path, message) {
  return Object.assign({}, tab, {
    loading: false,
    loadProgress: 0,
    verified: false,
    onChainVerified: false,
    staleVersion: null,
    skippedUnverifiedCount: 0,
    staticDoc: null,
    pageData: null,
    notFoundState: null,
    storageError: {
      cid: cid || "",
      path: path || "/",
      message: message || "Storage fetch failed",
    },
  });
}

export function notFoundTabState(tab, requestedPath, siteBase, singlePage) {
  return Object.assign({}, tab, {
    loading: false,
    loadProgress: 0,
    verified: false,
    onChainVerified: false,
    staleVersion: null,
    skippedUnverifiedCount: 0,
    staticDoc: null,
    storageError: null,
    notFoundState: {
      requestedPath: requestedPath || "/",
      siteBase: siteBase || (tab ? tab.siteBase : ""),
      singlePage: Boolean(singlePage),
    },
  });
}

export function noSiteTabState(tab, siteInfoObj) {
  return Object.assign({}, tab, {
    loading: false,
    loadProgress: 0,
    verified: false,
    onChainVerified: false,
    staleVersion: null,
    skippedUnverifiedCount: 0,
    staticDoc: null,
    siteInfo: siteInfoObj || null,
    notFoundState: null,
    storageError: null,
  });
}

export function normalizeVerifiedSiteRecord(raw) {
  if (!raw || typeof raw !== "object") return null;
  const name = normalizeName(raw.name || "");
  if (!name || !isValidName(name)) return null;
  const rootCid = String(raw.root_cid || raw.rootCid || "").trim();
  const rootSha = String(raw.root_sha256 || raw.rootSha256 || "").trim().toLowerCase();
  if (!CID_RE.test(rootCid) || !SHA256_RE.test(rootSha)) return null;
  const modeRaw = String(raw.mode || "single").trim().toLowerCase();
  const mode = (modeRaw === "links" || modeRaw === "manifest" || modeRaw === "single") ? modeRaw : "single";
  const siteType = String(raw.site_type || raw.siteType || "").trim().toLowerCase().slice(0, 32);
  const verifiedAt = Math.max(0, Math.floor(Number(raw.verified_at !== undefined ? raw.verified_at : raw.verifiedAt) || 0));
  return {
    name: name,
    root_cid: rootCid,
    root_sha256: rootSha,
    mode: mode,
    site_type: siteType,
    verified_at: verifiedAt,
  };
}

export function getLastVerifiedSiteForName(siteMap, rawName) {
  if (!siteMap || typeof siteMap !== "object") return null;
  const name = normalizeName(rawName || "");
  if (!name || !isValidName(name)) return null;
  return normalizeVerifiedSiteRecord(safeMapGet(siteMap, name));
}

export function recordLastVerifiedSite(siteMap, record) {
  const clean = normalizeVerifiedSiteRecord(record);
  const next = Object.assign(createSafeMap(), siteMap || {});
  if (!clean) return next;
  boundedCacheSet(next, clean.name, clean, 256);
  return next;
}

export function hasDifferentVerifiedRoot(savedRecord, targetRootSha256) {
  const saved = normalizeVerifiedSiteRecord(savedRecord);
  const targetSha = String(targetRootSha256 || "").trim().toLowerCase();
  if (!saved || !SHA256_RE.test(targetSha)) return false;
  return saved.root_sha256 !== targetSha;
}

export function formatVersionTime(rawTs, nowMs, useUtc) {
  const ms = normalizeTimestampMs(rawTs);
  if (ms <= 0) return "an earlier visit";
  const now = normalizeTimestampMs(nowMs !== undefined ? nowMs : Date.now()) || Date.now();
  const dayLabel = formatHistoryDayLabel(ms, now, useUtc);
  const hhmm = formatHistoryTime(ms, useUtc);
  if (dayLabel === "Today") return hhmm || "earlier today";
  if (dayLabel === "Yesterday") return hhmm ? ("yesterday at " + hhmm) : "yesterday";
  if (dayLabel === "Earlier") return "an earlier visit";
  return hhmm ? (dayLabel + " at " + hhmm) : dayLabel;
}

export function formatStaleVersionBanner(staleInfo, nowMs, useUtc) {
  if (!staleInfo || typeof staleInfo !== "object") return "";
  const timeStr = formatVersionTime(staleInfo.savedAt, nowMs, useUtc);
  const status = String(staleInfo.status || "loading");
  if (status === "verification_failed") {
    return "Showing the version from " + timeStr + " — the newer version failed verification and was not loaded.";
  }
  if (status === "failed") {
    return "Showing the version from " + timeStr + " — this name now points to a newer version that could not be fetched yet.";
  }
  if (status === "waiting_storage") {
    return "Showing the version from " + timeStr + " — this name now points to a newer version; it will load once Basecamp's Storage node has started.";
  }
  return "Showing the version from " + timeStr + " — this name now points to a newer version that is still loading.";
}

export function staleVersionTabState(tab, staleInfo, pagePatch) {
  const p = pagePatch || {};
  const s = staleInfo || {};
  return Object.assign({}, tab, p, {
    loading: false,
    loadProgress: 100,
    verified: false,
    onChainVerified: false,
    notFoundState: null,
    storageError: null,
    staleVersion: {
      savedAt: Math.max(0, Math.floor(Number(s.savedAt || s.verified_at || 0))),
      savedRootCid: String(s.savedRootCid || s.root_cid || ""),
      savedRootSha256: String(s.savedRootSha256 || s.root_sha256 || "").toLowerCase(),
      targetRootCid: String(s.targetRootCid || ""),
      targetRootSha256: String(s.targetRootSha256 || "").toLowerCase(),
      status: String(s.status || "loading"),
      detail: String(s.detail || ""),
      attempt: Number(s.attempt || 0),
      maxRetries: Number(s.maxRetries || STORAGE_MAX_RETRIES),
    },
  });
}

export function keepStaleOnUpdateFailureTabState(tab, status, detail) {
  if (!tab || !tab.staleVersion) return tab;
  return Object.assign({}, tab, {
    loading: false,
    verified: false,
    onChainVerified: false,
    storageError: null,
    staleVersion: Object.assign({}, tab.staleVersion, {
      status: String(status || "failed"),
      detail: String(detail || ""),
    }),
  });
}

export function swapVerifiedUpdateTabState(tab, newPagePatch) {
  const p = newPagePatch || {};
  const validVerified = Boolean(
    p.verified === true &&
    p.staticDoc &&
    isValidSha256(p.rootSha256 || (p.pageData && p.pageData.root_sha256) || "")
  );
  if (!validVerified) {
    return keepStaleOnUpdateFailureTabState(
      tab,
      "verification_failed",
      String(p.error || "Newer version failed SHA-256 verification")
    );
  }
  return Object.assign({}, tab, p, {
    loading: false,
    loadProgress: 100,
    verified: true,
    onChainVerified: false,
    staleVersion: null,
    notFoundState: null,
    storageError: null,
  });
}

export function formatBadgeState(tab, badgeExpanded) {
  if (!tab || !tab.url || tab.kind === "internal" || tab.internalPage) {
    return { visible: false, verified: false, label: "" };
  }
  if (tab.staleVersion && tab.staticDoc && !tab.storageError && !tab.notFoundState) {
    return { visible: true, verified: false, stale: true, label: "older version" };
  }
  if (tab.loading) {
    return { visible: true, verified: false, label: "..." };
  }
  const canVerify = Boolean(tab.verified && tab.staticDoc && !tab.storageError && !tab.notFoundState);
  if (!canVerify) {
    return { visible: true, verified: false, label: "UNVERIFIED" };
  }
  if (!badgeExpanded) {
    return { visible: true, verified: true, label: "✓" };
  }
  if (tab.onChainVerified && tab.mode === "onchain-page") {
    return { visible: true, verified: true, label: "✓ ON CHAIN" };
  }
  return { visible: true, verified: true, label: "✓ VERIFIED" };
}

export function closeTabState(tabs, activeIndex, closeIndex) {
  const list = toArray(tabs).slice();
  if (closeIndex < 0 || closeIndex >= list.length) {
    return { tabs: list, activeIndex: activeIndex, closedTab: null, shouldCloseWindow: list.length === 0 };
  }
  const closedTab = list.splice(closeIndex, 1)[0];
  if (list.length === 0) {
    return { tabs: [], activeIndex: -1, closedTab: closedTab, shouldCloseWindow: true };
  }
  let nextIdx = activeIndex;
  if (closeIndex < activeIndex) {
    nextIdx = activeIndex - 1;
  } else if (closeIndex === activeIndex) {
    nextIdx = Math.min(closeIndex, list.length - 1);
  }
  return { tabs: list, activeIndex: nextIdx, closedTab: closedTab, shouldCloseWindow: false };
}

export function pushTabHistory(tab, canonical, title, name) {
  const hist = toArray(tab && tab.history);
  const rawMeta = toArray(tab && tab.historyMeta);
  const meta = [];
  for (let i = 0; i < hist.length; i++) {
    const existing = rawMeta[i];
    meta.push(
      existing && typeof existing === "object"
        ? { url: String(existing.url || hist[i]), title: String(existing.title || ""), name: String(existing.name || "") }
        : { url: String(hist[i]), title: "", name: "" }
    );
  }
  const idx = tab && typeof tab.historyIdx === "number" ? tab.historyIdx : -1;
  if (idx >= 0 && hist[idx] === canonical) {
    if (title || name) {
      meta[idx] = {
        url: canonical,
        title: sanitizeDisplayText(title || meta[idx].title || "", 200),
        name: sanitizeEntryName(name || meta[idx].name || ""),
      };
    }
    return { history: hist, historyIdx: idx, historyMeta: meta };
  }
  const next = hist.slice(0, idx + 1);
  const nextMeta = meta.slice(0, idx + 1);
  next.push(canonical);
  nextMeta.push({
    url: canonical,
    title: sanitizeDisplayText(title || "", 200),
    name: sanitizeEntryName(name || ""),
  });
  while (next.length > 100) {
    next.shift();
    nextMeta.shift();
  }
  return { history: next, historyIdx: next.length - 1, historyMeta: nextMeta };
}

export function updateTabHistoryMeta(tab, title, name) {
  if (!tab) return [];
  const hist = toArray(tab.history);
  const rawMeta = toArray(tab.historyMeta);
  const idx = typeof tab.historyIdx === "number" ? tab.historyIdx : -1;
  const out = [];
  for (let i = 0; i < hist.length; i++) {
    const m = rawMeta[i];
    out.push(
      m && typeof m === "object"
        ? { url: String(m.url || hist[i]), title: String(m.title || ""), name: String(m.name || "") }
        : { url: String(hist[i]), title: "", name: "" }
    );
  }
  if (idx >= 0 && idx < out.length) {
    out[idx] = {
      url: hist[idx],
      title: sanitizeDisplayText(title || out[idx].title || "", 200),
      name: sanitizeEntryName(name || out[idx].name || ""),
    };
  }
  return out;
}

function buildNavDropdownEntry(url, meta, index) {
  const s = String(url || "");
  if (s === INTERNAL_HISTORY_URL) {
    return { index: index, url: s, title: "History", address: "", name: "", isInternal: true };
  }
  if (s === INTERNAL_HOME_URL) {
    return { index: index, url: s, title: "Favorites", address: "", name: "", isInternal: true };
  }
  const parsed = parseUrl(s);
  const resolvedName = (meta && meta.name) ? String(meta.name) : (parsed.ok && parsed.kind === "lns" ? parsed.name : "");
  const fallbackTitle = resolvedName || (parsed.ok && parsed.kind === "cid" ? shortHash(parsed.cid, 10, 6) : s);
  const cleanMetaTitle = meta && meta.title ? sanitizeDisplayText(meta.title, 200) : "";
  const title = cleanMetaTitle || sanitizeDisplayText(fallbackTitle, 200);
  return {
    index: index,
    url: s,
    title: title,
    address: s,
    name: resolvedName,
    isInternal: false,
  };
}

export function getTabBackList(tab, maxItems) {
  if (!canTabGoBack(tab)) return [];
  const hist = toArray(tab.history);
  const meta = toArray(tab.historyMeta);
  const limit = Math.max(1, Math.min(MAX_NAV_DROPDOWN_ITEMS, Number(maxItems) || MAX_NAV_DROPDOWN_ITEMS));
  const out = [];
  for (let i = tab.historyIdx - 1; i >= 0 && out.length < limit; i--) {
    out.push(buildNavDropdownEntry(hist[i], meta[i], i));
  }
  return out;
}

export function getTabForwardList(tab, maxItems) {
  if (!canTabGoForward(tab)) return [];
  const hist = toArray(tab.history);
  const meta = toArray(tab.historyMeta);
  const limit = Math.max(1, Math.min(MAX_NAV_DROPDOWN_ITEMS, Number(maxItems) || MAX_NAV_DROPDOWN_ITEMS));
  const out = [];
  for (let i = tab.historyIdx + 1; i < hist.length && out.length < limit; i++) {
    out.push(buildNavDropdownEntry(hist[i], meta[i], i));
  }
  return out;
}

export function canTabGoBack(tab) {
  return Boolean(tab && typeof tab.historyIdx === "number" && tab.historyIdx > 0);
}

export function canTabGoForward(tab) {
  return Boolean(tab && typeof tab.historyIdx === "number" && tab.historyIdx >= 0 && tab.historyIdx < toArray(tab.history).length - 1);
}

export function formatWindowTitle(tab) {
  if (!tab) return "LNS Browser";
  if (tab.kind === "lns" && tab.host) {
    return tab.host + " — LNS Browser";
  }
  if (tab.kind === "cid" && tab.host) {
    return shortHash(tab.host, 10, 6) + " — LNS Browser";
  }
  const cleanTitle = sanitizeDisplayText(tab.title || "", 200);
  if (cleanTitle) {
    return cleanTitle + " — LNS Browser";
  }
  return "LNS Browser";
}

export function formatTabTitle(tab) {
  if (!tab) return "New Tab";
  if (tab.host) {
    return tab.kind === "cid" ? shortHash(tab.host, 8, 4) : tab.host;
  }
  const cleanTitle = sanitizeDisplayText(tab.title || "", 200);
  if (cleanTitle) {
    return cleanTitle;
  }
  return "New Tab";
}

export function clampWindowGeometry(geom) {
  const g = geom && typeof geom === "object" ? geom : {};
  const rawW = Number(g.width);
  const rawH = Number(g.height);
  const rawX = Number(g.x);
  const rawY = Number(g.y);
  const width = isFinite(rawW) && rawW > 0 ? Math.max(720, Math.min(4096, Math.round(rawW))) : 1120;
  const height = isFinite(rawH) && rawH > 0 ? Math.max(480, Math.min(2560, Math.round(rawH))) : 760;
  const x = isFinite(rawX) ? Math.max(-200, Math.min(6000, Math.round(rawX))) : 120;
  const y = isFinite(rawY) ? Math.max(0, Math.min(3000, Math.round(rawY))) : 80;
  return { x: x, y: y, width: width, height: height };
}

export function clampZoomPercent(pct) {
  const n = Number(pct);
  if (!isFinite(n) || n <= 0) return 100;
  return Math.max(50, Math.min(200, Math.round(n / 10) * 10));
}

export function isBookmarked(bookmarks, url) {
  const clean = String(url || "").trim();
  if (!clean) return false;
  const list = toArray(bookmarks);
  for (let i = 0; i < list.length; i++) {
    if (list[i] && list[i].url === clean) return true;
  }
  return false;
}

export function toggleBookmark(bookmarks, entry) {
  const list = toArray(bookmarks).slice();
  const url = sanitizeStoredUrl((entry && entry.url) || "");
  if (!url) return { bookmarks: list, bookmarked: false };
  for (let i = 0; i < list.length; i++) {
    if (list[i] && list[i].url === url) {
      list.splice(i, 1);
      return { bookmarks: list, bookmarked: false };
    }
  }
  list.unshift({
    url: url,
    title: sanitizeDisplayText((entry && entry.title) || "", 200) || url,
    name: sanitizeEntryName((entry && entry.name) || ""),
    added_at: Number((entry && (entry.added_at || entry.addedAt)) || Math.floor(Date.now() / 1000)),
  });
  return { bookmarks: list.slice(0, 500), bookmarked: true };
}

export function seedDefaultFavorites(bookmarks, alreadySeeded, nowSec) {
  const list = toArray(bookmarks).slice();
  if (alreadySeeded) {
    return { seeded: false, shouldMarkSeeded: false, bookmarks: list };
  }
  if (list.length > 0) {
    return { seeded: false, shouldMarkSeeded: true, bookmarks: list };
  }
  const ts = Number(nowSec) > 0 ? Math.floor(Number(nowSec)) : Math.floor(Date.now() / 1000);
  const defaults = [];
  for (let i = 0; i < DEFAULT_FAVORITES.length; i++) {
    const d = DEFAULT_FAVORITES[i];
    defaults.push({
      url: d.url,
      title: d.title,
      name: d.name,
      added_at: ts,
    });
  }
  return { seeded: true, shouldMarkSeeded: true, bookmarks: defaults };
}

export function addOrUpdateBookmark(bookmarks, entry) {
  const list = toArray(bookmarks).slice();
  const rawUrl = String((entry && entry.url) || "").trim();
  const parsed = parseUrl(rawUrl);
  if (!parsed.ok) {
    return { ok: false, error: parsed.error, bookmarks: list };
  }
  const canonical = parsed.canonical;
  const resolvedName = parsed.kind === "lns" ? parsed.name : "";
  const rawTitle = sanitizeFilenameDisplay((entry && entry.title) || "").replace(/\s+/g, " ").trim();
  const cleanTitle = (rawTitle || resolvedName || (parsed.kind === "cid" ? shortHash(parsed.cid, 10, 6) : canonical)).slice(0, 200);
  const ts = Number((entry && (entry.added_at || entry.addedAt)) || Math.floor(Date.now() / 1000));
  for (let i = 0; i < list.length; i++) {
    if (list[i] && list[i].url === canonical) {
      list[i] = Object.assign({}, list[i], {
        title: cleanTitle,
        name: resolvedName || list[i].name || "",
      });
      return { ok: true, bookmarks: list, entry: list[i] };
    }
  }
  const item = {
    url: canonical,
    title: cleanTitle,
    name: resolvedName,
    added_at: ts,
  };
  list.push(item);
  return { ok: true, bookmarks: list.slice(0, 500), entry: item };
}

export function renameBookmark(bookmarks, url, newTitle) {
  const cleanUrl = String(url || "").trim();
  const cleanTitle = sanitizeFilenameDisplay(newTitle || "").replace(/\s+/g, " ").trim().slice(0, 200);
  const list = toArray(bookmarks).slice();
  if (!cleanUrl || !cleanTitle) return list;
  for (let i = 0; i < list.length; i++) {
    if (list[i] && list[i].url === cleanUrl) {
      list[i] = Object.assign({}, list[i], { title: cleanTitle });
      break;
    }
  }
  return list;
}

export function removeBookmark(bookmarks, url) {
  const cleanUrl = String(url || "").trim();
  const list = toArray(bookmarks);
  const out = [];
  for (let i = 0; i < list.length; i++) {
    if (list[i] && list[i].url !== cleanUrl) out.push(list[i]);
  }
  return out;
}

const SITE_ICON_PALETTE = [
  "#2E6F95",
  "#3B7A57",
  "#8C5A2B",
  "#6D4C93",
  "#B3533C",
  "#2C7A7B",
  "#4A5D9E",
  "#8A6B2F",
  "#9B4A6A",
  "#4E6E58",
];

export function siteNameForUrl(url, fallbackName) {
  const fb = normalizeName(fallbackName || "");
  if (fb && isValidName(fb)) return fb;
  const s = String(url || "").trim();
  if (!s || s === INTERNAL_HISTORY_URL || s === INTERNAL_HOME_URL) return "";
  const parsed = parseUrl(s);
  if (parsed.ok) {
    if (parsed.kind === "lns") return parsed.name;
    if (parsed.kind === "cid") return parsed.cid;
  }
  return "";
}

export function siteInitial(title, name, url) {
  const t = String(title || "").trim();
  let candidate = "";
  if (t && !/^(?:lns|cid):\/\//i.test(t)) {
    candidate = t;
  } else {
    candidate = String(name || "").trim() || siteNameForUrl(url, "") || t;
  }
  for (let i = 0; i < candidate.length; i++) {
    const ch = candidate.charAt(i);
    if (/[A-Za-z0-9]/.test(ch)) return ch.toUpperCase();
  }
  return candidate ? candidate.charAt(0).toUpperCase() : "?";
}

export function siteColorForName(nameOrUrl) {
  const key = siteNameForUrl(nameOrUrl, "") || String(nameOrUrl || "").trim().toLowerCase() || "lns";
  let h = 2166136261;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return SITE_ICON_PALETTE[h % SITE_ICON_PALETTE.length];
}

export function getAvatarUrlForName(avatarMap, nameOrUrl) {
  if (!avatarMap || typeof avatarMap !== "object") return "";
  const key = siteNameForUrl(nameOrUrl, "");
  if (!key || !isValidName(key)) return "";
  const val = safeMapGet(avatarMap, key);
  if (typeof val === "string" && val.indexOf("file://") === 0) {
    return val;
  }
  return "";
}

export function removeHistoryEntry(historyList, url) {
  const cleanUrl = String(url || "").trim();
  const list = toArray(historyList);
  const out = [];
  for (let i = 0; i < list.length; i++) {
    if (list[i] && list[i].url !== cleanUrl) out.push(list[i]);
  }
  return out;
}

export function filterHistoryEntries(historyList, query) {
  const list = toArray(historyList);
  const q = String(query || "").trim().toLowerCase();
  if (!q) return list.slice();
  const out = [];
  for (let i = 0; i < list.length; i++) {
    const it = list[i];
    if (!it) continue;
    const t = String(it.title || "").toLowerCase();
    const u = String(it.url || "").toLowerCase();
    const n = String(it.name || "").toLowerCase();
    if (t.indexOf(q) !== -1 || u.indexOf(q) !== -1 || n.indexOf(q) !== -1) {
      out.push(it);
    }
  }
  return out;
}

export function normalizeTimestampMs(rawTs) {
  const n = Number(rawTs);
  if (!isFinite(n) || n <= 0) return 0;
  return n < 1e12 ? Math.floor(n * 1000) : Math.floor(n);
}

const HISTORY_WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const HISTORY_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function pad2(n) {
  return n < 10 ? "0" + String(n) : String(n);
}

function dateParts(ms, useUtc) {
  const d = new Date(ms);
  if (useUtc) {
    return {
      year: d.getUTCFullYear(),
      month: d.getUTCMonth(),
      day: d.getUTCDate(),
      dow: d.getUTCDay(),
      hours: d.getUTCHours(),
      minutes: d.getUTCMinutes(),
    };
  }
  return {
    year: d.getFullYear(),
    month: d.getMonth(),
    day: d.getDate(),
    dow: d.getDay(),
    hours: d.getHours(),
    minutes: d.getMinutes(),
  };
}

export function formatHistoryTime(rawTs, useUtc) {
  const ms = normalizeTimestampMs(rawTs);
  if (ms <= 0) return "";
  const p = dateParts(ms, Boolean(useUtc));
  return pad2(p.hours) + ":" + pad2(p.minutes);
}

export function formatHistoryDayLabel(rawTs, nowMs, useUtc) {
  const ms = normalizeTimestampMs(rawTs);
  if (ms <= 0) return "Earlier";
  const now = normalizeTimestampMs(nowMs !== undefined ? nowMs : Date.now()) || Date.now();
  const tp = dateParts(ms, Boolean(useUtc));
  const np = dateParts(now, Boolean(useUtc));
  const tDay = Math.floor(Date.UTC(tp.year, tp.month, tp.day) / 86400000);
  const nDay = Math.floor(Date.UTC(np.year, np.month, np.day) / 86400000);
  const diff = nDay - tDay;
  if (diff === 0) return "Today";
  if (diff === 1) return "Yesterday";
  return HISTORY_WEEKDAYS[tp.dow] + ", " + HISTORY_MONTHS[tp.month] + " " + tp.day + ", " + tp.year;
}

export function groupHistoryByDay(historyList, nowMs, useUtc) {
  const list = toArray(historyList);
  const now = normalizeTimestampMs(nowMs !== undefined ? nowMs : Date.now()) || Date.now();
  const dated = [];
  const earlier = [];
  for (let i = 0; i < list.length; i++) {
    const it = list[i];
    if (!it || !it.url) continue;
    const rawTs = it.visited_at !== undefined ? it.visited_at : it.visitedAt;
    const ms = normalizeTimestampMs(rawTs);
    const enriched = Object.assign({}, it, {
      title: sanitizeDisplayText(it.title || it.name || it.url, 200) || sanitizeDisplayText(it.url, MAX_URL_BYTES),
      name: sanitizeEntryName(it.name || siteNameForUrl(it.url, "")),
      visited_at: ms > 0 ? Math.floor(ms / 1000) : 0,
      timeLabel: formatHistoryTime(ms, useUtc),
      _tsMs: ms,
      _origIdx: i,
    });
    if (ms > 0) {
      dated.push(enriched);
    } else {
      earlier.push(enriched);
    }
  }
  dated.sort(function (a, b) {
    if (b._tsMs !== a._tsMs) return b._tsMs - a._tsMs;
    return a._origIdx - b._origIdx;
  });

  const groups = [];
  const byKey = createSafeMap();
  for (let i = 0; i < dated.length; i++) {
    const item = dated[i];
    const tp = dateParts(item._tsMs, Boolean(useUtc));
    const key = tp.year + "-" + pad2(tp.month + 1) + "-" + pad2(tp.day);
    let grp = safeMapGet(byKey, key);
    if (!grp) {
      grp = {
        key: key,
        label: formatHistoryDayLabel(item._tsMs, now, useUtc),
        items: [],
      };
      safeMapSet(byKey, key, grp);
      groups.push(grp);
    }
    grp.items.push({
      url: item.url,
      title: item.title,
      name: item.name,
      visited_at: item.visited_at,
      timeLabel: item.timeLabel,
    });
  }
  if (earlier.length > 0) {
    const earlierItems = [];
    for (let i = 0; i < earlier.length; i++) {
      const e = earlier[i];
      earlierItems.push({
        url: e.url,
        title: e.title,
        name: e.name,
        visited_at: 0,
        timeLabel: "",
      });
    }
    groups.push({
      key: "earlier",
      label: "Earlier",
      items: earlierItems,
    });
  }
  return groups;
}

export function recordHistoryEntry(historyList, entry, maxEntries) {
  const limit = maxEntries || 200;
  const url = sanitizeStoredUrl((entry && entry.url) || "");
  if (!url) return toArray(historyList);
  const existing = toArray(historyList);
  const out = [{
    url: url,
    title: sanitizeDisplayText((entry && entry.title) || "", 200) || url,
    name: sanitizeEntryName((entry && entry.name) || ""),
    visited_at: Number((entry && (entry.visited_at || entry.visitedAt)) || Math.floor(Date.now() / 1000)),
  }];
  for (let i = 0; i < existing.length && out.length < limit; i++) {
    const item = existing[i];
    if (item && item.url && item.url !== url) {
      out.push(item);
    }
  }
  return out;
}

export function extractRecentSites(historyList, maxSites) {
  const limit = maxSites || 8;
  const list = toArray(historyList);
  const seen = Object.create(null);
  const out = [];
  for (let i = 0; i < list.length && out.length < limit; i++) {
    const item = list[i];
    if (!item || !item.url) continue;
    const parsed = parseUrl(item.url);
    if (!parsed.ok) continue;
    const key = parsed.siteBase;
    if (Object.prototype.hasOwnProperty.call(seen, key)) continue;
    seen[key] = true;
    out.push({
      siteBase: parsed.siteBase,
      url: parsed.siteBase,
      name: parsed.kind === "lns" ? parsed.name : shortHash(parsed.cid, 10, 6),
      title: item.title || (parsed.kind === "lns" ? parsed.name : shortHash(parsed.cid, 10, 6)),
      lastPath: parsed.path,
      visited_at: item.visited_at || 0,
    });
  }
  return out;
}

export function countTextMatches(htmlOrText, query) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) return 0;
  const plain = decodeHtmlEntities(String(htmlOrText || "").replace(/<[^>]*>/g, " ")).toLowerCase();
  let count = 0;
  let pos = 0;
  while (true) {
    const idx = plain.indexOf(q, pos);
    if (idx === -1) break;
    count += 1;
    pos = idx + q.length;
  }
  return count;
}

// ── Native Static Profile v1 Helpers (Qt Quick Renderer) ──────────────────

function toHex2(n) {
  const clamped = Math.max(0, Math.min(255, Math.round(Number(n) || 0)));
  const h = clamped.toString(16);
  return h.length < 2 ? "0" + h : h;
}

/**
 * Returns true when a CSS color represents full transparency (`transparent` or alpha 0).
 */
export function isTransparentColor(cssColor) {
  if (cssColor === null || cssColor === undefined) return false;
  const s = String(cssColor).trim().toLowerCase();
  if (!s) return false;
  if (s === "transparent" || s === "none") return true;
  if (/^#00[0-9a-f]{6}$/.test(s)) return true; // Qt #aarrggbb with alpha 00
  const rgbaM = /^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*\)$/.exec(s);
  if (rgbaM) {
    const a = Number(rgbaM[4]);
    return isFinite(a) && a <= 0.0005;
  }
  return false;
}

/**
 * Converts CSS colors (`#rrggbb`, `#rgb`, `rgb(...)`, `rgba(...)`, `transparent`)
 * into Qt Quick `color`-compatible strings (`#rrggbb` or `#aarrggbb`).
 * Explicit `transparent` or alpha-0 colors ALWAYS return `"transparent"` (never a visible fallback).
 */
export function qtColor(cssColor, fallback) {
  const fb = fallback !== undefined ? fallback : "transparent";
  if (cssColor === null || cssColor === undefined) return fb;
  const s = String(cssColor).trim();
  if (!s) return fb;
  const low = s.toLowerCase();
  if (low === "transparent") return "transparent";
  if (low === "none") return fb;
  if (/^#[0-9a-f]{6}$/i.test(s)) return low;
  if (/^#[0-9a-f]{3}$/i.test(s)) {
    return ("#" + s[1] + s[1] + s[2] + s[2] + s[3] + s[3]).toLowerCase();
  }
  const rgbaM = /^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/i.exec(s);
  if (rgbaM) {
    const r = Number(rgbaM[1]);
    const g = Number(rgbaM[2]);
    const b = Number(rgbaM[3]);
    const a = rgbaM[4] !== undefined ? Math.max(0, Math.min(1, Number(rgbaM[4]))) : 1;
    if (a <= 0.0005) return "transparent";
    const hexRgb = toHex2(r) + toHex2(g) + toHex2(b);
    if (a >= 0.999) return "#" + hexRgb;
    return "#" + toHex2(a * 255) + hexRgb;
  }
  return s;
}

/**
 * Computes CSS line-height in pixels (`unitless line-height * element's own font-size`).
 * Used with Qt Quick `Text.FixedHeight` so unitless `1.5` / `1.2` / `1` matches CSS instead of
 * multiplying the font's built-in leading.
 */
export function computeLineHeightPx(fontSize, lineHeight, zoom) {
  const z = Number(zoom) > 0 ? Number(zoom) : 1.0;
  const fs = Math.max(9, Math.round(Number(fontSize || 16) * z));
  const lh = Number(lineHeight);
  const mult = isFinite(lh) && lh > 0 ? Math.max(0.8, Math.min(4.0, lh)) : 1.45;
  return Math.max(fs, Math.round(fs * mult));
}

/**
 * Converts a local `file://` URL (such as `Qt.resolvedUrl("../cache/")`) into a normalized local
 * filesystem path. Rejects non-`file://` schemes, `..` traversal, and control characters.
 */
export function fileUrlToLocalPath(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s || CTRL_RE.test(s)) return "";
  if (!/^file:\/\//i.test(s)) return "";
  let rest = s.slice(7);
  if (/^localhost\//i.test(rest)) {
    rest = rest.slice(9);
  }
  let decoded = rest;
  try {
    decoded = decodeURIComponent(rest);
  } catch (e) {
    return "";
  }
  if (!decoded || CTRL_RE.test(decoded)) return "";
  // Windows drive URL `file:///C:/...` -> `C:/...`
  if (/^\/[A-Za-z]:\//.test(decoded)) {
    decoded = decoded.slice(1);
  }
  const segs = decoded.split(/[\/\\]/);
  for (let i = 0; i < segs.length; i++) {
    if (segs[i] === "..") return "";
  }
  const cleaned = decoded.length > 1 ? decoded.replace(/\/+$/, "") : decoded;
  return cleaned;
}

const GENERIC_FONT_FAMILIES = {
  "sans-serif": true,
  serif: true,
  monospace: true,
  "system-ui": true,
  "-apple-system": true,
  blinkmacsystemfont: true,
  "ui-sans-serif": true,
  "ui-serif": true,
  "ui-monospace": true,
  "ui-rounded": true,
  cursive: true,
  fantasy: true,
  emoji: true,
  math: true,
  fangsong: true,
};

export function isGenericFontFamily(name) {
  const low = String(name || "").trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(GENERIC_FONT_FAMILIES, low);
}

const RESERVED_CHROME_FONT_FAMILIES = {
  "avenir next": true,
  avenir: true,
  menlo: true,
  "sf pro": true,
  "sf pro text": true,
  "sf pro display": true,
  "sf mono": true,
  helvetica: true,
  "helvetica neue": true,
  arial: true,
  georgia: true,
  times: true,
  "times new roman": true,
  courier: true,
  "courier new": true,
  "segoe ui": true,
  roboto: true,
  ubuntu: true,
  "dejavu sans": true,
  "dejavu sans mono": true,
  "noto sans": true,
  inter: true,
  "liberation sans": true,
  "liberation mono": true,
  cantarell: true,
  "fira sans": true,
  "fira code": true,
  monaco: true,
  consolas: true,
  "lucida grande": true,
};

// Security (Round 2 New 3): Reject browser-chrome and system UI font family names
// so untrusted `@font-face` files cannot hijack or collide with trusted chrome fonts.
export function isReservedChromeFontFamily(name) {
  const norm = String(name || "").trim().replace(/\s+/g, " ").toLowerCase();
  if (!norm) return true;
  if (isGenericFontFamily(norm)) return true;
  if (Object.prototype.hasOwnProperty.call(RESERVED_CHROME_FONT_FAMILIES, norm)) return true;
  if (norm.indexOf(".sf") === 0 || norm.indexOf(".apple") === 0 || norm.indexOf("system") === 0 || norm.indexOf("lns-") === 0) {
    return true;
  }
  return false;
}

// Security (Round 2 New 3): Isolated site fonts rewritten by `lns_browser_core` ALWAYS
// carry a deterministic private SFNT family name `lns-<12hex>`.
export function isPrivateSiteFontName(name) {
  return PRIVATE_SITE_FONT_RE.test(String(name || "").trim());
}

/**
 * Maps a CSS `font-family` stack to a Qt Quick font family name, preferring verified
 * site `@font-face` fonts loaded via `FontLoader` while NEVER allowing generic CSS
 * family keywords (`sans-serif`, `monospace`, `serif`, etc.) or browser-chrome font
 * families (`Avenir Next`, `Menlo`, etc.) to be overridden.
 */
export function resolveQtFontFamily(cssFontFamily, loadedFontMap, defaultSans, defaultMono) {
  const sans = defaultSans || "Avenir Next";
  const mono = defaultMono || "Menlo";
  const sansLow = String(sans).trim().toLowerCase();
  const monoLow = String(mono).trim().toLowerCase();
  const raw = String(cssFontFamily || "").trim();
  if (!raw) return sans;
  const parts = raw.split(",");
  for (let i = 0; i < parts.length; i++) {
    let tok = parts[i].trim();
    if ((tok.charAt(0) === '"' && tok.charAt(tok.length - 1) === '"') ||
        (tok.charAt(0) === "'" && tok.charAt(tok.length - 1) === "'")) {
      tok = tok.slice(1, -1).trim();
    }
    if (!tok) continue;
    const low = tok.toLowerCase();
    // Security (Finding 12 & Round 2 New 3): Check generic & chrome families BEFORE loadedFontMap
    // so a malicious page cannot hijack `sans-serif` / `monospace` / `Avenir Next` / `Menlo`.
    if (low === "sans-serif" || low === "system-ui" || low === "-apple-system" || low === "blinkmacsystemfont" || low === "ui-sans-serif" || low === "ui-rounded") {
      return sans;
    }
    if (low === "monospace" || low === "ui-monospace") {
      return mono;
    }
    if (low === "serif" || low === "ui-serif") {
      return "Georgia";
    }
    if (isGenericFontFamily(low)) {
      return sans;
    }
    const isReserved = isReservedChromeFontFamily(low) || low === sansLow || low === monoLow;
    if (!isReserved && loadedFontMap && Object.prototype.hasOwnProperty.call(loadedFontMap, low) && loadedFontMap[low]) {
      const mapped = String(loadedFontMap[low]).trim();
      const mappedLow = mapped.toLowerCase();
      if (mapped && !isGenericFontFamily(mappedLow) && mappedLow !== sansLow && mappedLow !== monoLow && (!isReservedChromeFontFamily(mappedLow) || isPrivateSiteFontName(mapped))) {
        return mapped;
      }
    }
    if (i === parts.length - 1) {
      return tok;
    }
  }
  return sans;
}

/**
 * Computes the available target box width before shrink-to-fit clamping.
 */
export function computeTargetBoxWidth(style, availableWidth, zoom) {
  const st = style || {};
  const z = Number(zoom) > 0 ? Number(zoom) : 1.0;
  const mLeft = Math.max(0, Number(st.margin_left || 0) * z);
  const mRight = Math.max(0, Number(st.margin_right || 0) * z);
  const maxSlotW = Math.max(0, (Number(availableWidth) || 0) - mLeft - mRight);
  let w = maxSlotW;
  if (st.width !== null && st.width !== undefined && Number(st.width) > 0) {
    w = Math.min(maxSlotW, Number(st.width) * z);
  } else if (st.width_pct !== null && st.width_pct !== undefined && Number(st.width_pct) > 0) {
    w = maxSlotW * (Number(st.width_pct) / 100.0);
  }
  if (st.max_width !== null && st.max_width !== undefined && Number(st.max_width) > 0) {
    w = Math.min(w, Number(st.max_width) * z);
  }
  if (st.min_width !== null && st.min_width !== undefined && Number(st.min_width) > 0) {
    w = Math.max(w, Math.min(maxSlotW, Number(st.min_width) * z));
  }
  return Math.max(0, w);
}

/**
 * Resolves final box width from target width and strictly bottom-up natural box width.
 */
export function computeResolvedBoxWidth(targetBoxW, naturalBoxW, shrinkToFit) {
  const target = Math.max(0, Number(targetBoxW) || 0);
  if (shrinkToFit) {
    return Math.min(target, Math.max(0, Number(naturalBoxW) || 0));
  }
  return target;
}

/**
 * Computes unconstrained natural width for a horizontal flex container from its children's natural widths.
 */
export function computeFlexNaturalWidth(items, gap) {
  const list = toArray(items);
  if (list.length === 0) return 0;
  const g = Math.max(0, Number(gap) || 0);
  let sum = 0;
  for (let i = 0; i < list.length; i++) {
    const it = list[i];
    sum += Math.max(0, Number(it && it.naturalW) || 0);
  }
  return sum + (list.length > 1 ? g * (list.length - 1) : 0);
}

/**
 * Acyclic horizontal flex-row layout solver (handles flex-grow, shrink-to-fit, overflow shrink,
 * `margin-left: auto` / `margin-right: auto`, and justify-content alignment) using strictly
 * bottom-up `naturalW` values.
 */
export function computeFlexRowLayout(items, containerWidth, gap, justifyContent) {
  const list = toArray(items);
  const n = list.length;
  const cw = Math.max(0, Number(containerWidth) || 0);
  const g = Math.max(0, Number(gap) || 0);
  const jc = String(justifyContent || "flex-start");
  if (n === 0) {
    return {
      growTotal: 0,
      slotWidths: [],
      widths: [],
      positions: [],
      growFlags: [],
      actualSum: 0,
      spacing: g,
      offsetX: 0,
    };
  }

  const gapTotal = n > 1 ? g * (n - 1) : 0;
  const usable = Math.max(0, cw - gapTotal);

  let growTotal = 0;
  let sumNatural = 0;
  let nonGrowNaturalSum = 0;
  let autoMarginCount = 0;
  for (let i = 0; i < n; i++) {
    const it = list[i] || {};
    const nw = Math.max(0, Number(it.naturalW) || 0);
    const gr = Math.max(0, Number(it.grow) || 0);
    sumNatural += nw;
    if (gr > 0) {
      growTotal += gr;
    } else {
      nonGrowNaturalSum += nw;
    }
    if (it.marginLeftAuto) autoMarginCount += 1;
    if (it.marginRightAuto) autoMarginCount += 1;
  }

  const slotWidths = [];
  const widths = [];
  const growFlags = [];
  let actualSum = 0;
  for (let i = 0; i < n; i++) {
    const it = list[i] || {};
    const nw = Math.max(0, Number(it.naturalW) || 0);
    const gr = Math.max(0, Number(it.grow) || 0);
    if (growTotal > 0 && gr > 0) {
      const rem = Math.max(0, usable - Math.min(usable, nonGrowNaturalSum));
      const sw = Math.max(24, Math.floor(rem * (gr / growTotal)));
      slotWidths.push(sw);
      widths.push(sw);
      growFlags.push(true);
      actualSum += sw;
    } else if (growTotal > 0) {
      const sw = nonGrowNaturalSum > usable && nonGrowNaturalSum > 0 && nw > 0
        ? Math.max(24, Math.floor(usable * (nw / nonGrowNaturalSum)))
        : usable;
      const w = Math.min(sw, nw);
      slotWidths.push(sw);
      widths.push(w);
      growFlags.push(false);
      actualSum += w;
    } else if (sumNatural > usable && sumNatural > 0 && nw > 0) {
      const sw = Math.max(24, Math.floor(usable * (nw / sumNatural)));
      const w = Math.min(sw, nw);
      slotWidths.push(sw);
      widths.push(w);
      growFlags.push(false);
      actualSum += w;
    } else {
      const w = Math.min(usable, nw);
      slotWidths.push(usable);
      widths.push(w);
      growFlags.push(false);
      actualSum += w;
    }
  }

  let spacing = g;
  let offsetX = 0;
  const positions = [];

  if (growTotal <= 0 && autoMarginCount > 0) {
    // Per CSS Flexbox, auto margins on flex items consume all remaining free space on the line
    // and take precedence over justify-content.
    const freeForAuto = Math.max(0, cw - actualSum - gapTotal);
    const autoShare = freeForAuto / autoMarginCount;
    let curX = 0;
    for (let i = 0; i < n; i++) {
      const it = list[i] || {};
      if (i > 0) curX += g;
      if (it.marginLeftAuto) curX += autoShare;
      positions.push(curX);
      curX += widths[i];
      if (it.marginRightAuto) curX += autoShare;
    }
    offsetX = positions.length > 0 ? positions[0] : 0;
  } else {
    if (growTotal <= 0) {
      const freeRaw = cw - actualSum;
      if (n > 1 && freeRaw > 0) {
        if (jc === "space-between") {
          spacing = Math.max(g, freeRaw / (n - 1));
        } else if (jc === "space-evenly") {
          spacing = Math.max(g, freeRaw / (n + 1));
        } else if (jc === "space-around") {
          spacing = Math.max(g, freeRaw / n);
        }
      }
      const totalW = actualSum + Math.max(0, n - 1) * spacing;
      const free = Math.max(0, cw - totalW);
      if (jc === "center") {
        offsetX = free / 2;
      } else if (jc === "flex-end") {
        offsetX = free;
      } else if (jc === "space-evenly") {
        offsetX = Math.max(0, freeRaw / (n + 1));
      } else if (jc === "space-around") {
        offsetX = Math.max(0, freeRaw / (n * 2));
      }
    }
    let curX = offsetX;
    for (let i = 0; i < n; i++) {
      positions.push(curX);
      curX += widths[i] + spacing;
    }
  }

  return {
    growTotal: growTotal,
    slotWidths: slotWidths,
    widths: widths,
    positions: positions,
    growFlags: growFlags,
    actualSum: actualSum,
    spacing: spacing,
    offsetX: offsetX,
  };
}

/**
 * Pass 1 of horizontal flex layout (`flex-row` and `flex-wrap`): breaks items into lines when
 * `wrap` is true and computes acyclic `slotWidths`, `xs`, and `growFlags` per child.
 */
export function computeFlexHorizPass(items, containerWidth, colGap, wrap, justifyContent) {
  const list = toArray(items);
  const n = list.length;
  const cw = Math.max(0, Number(containerWidth) || 0);
  const g = Math.max(0, Number(colGap) || 0);
  if (n === 0) {
    return { lines: [], slotWidths: [], xs: [], widths: [], growFlags: [] };
  }

  const lines = [];
  if (!wrap) {
    const single = [];
    for (let i = 0; i < n; i++) single.push(i);
    lines.push(single);
  } else {
    let curLine = [];
    let curW = 0;
    for (let i = 0; i < n; i++) {
      const nw = Math.max(0, Number(list[i] && list[i].naturalW) || 0);
      const itemW = cw > 0 ? Math.min(cw, nw) : nw;
      if (curLine.length > 0 && cw > 0 && curW + g + itemW > cw + 0.5) {
        lines.push(curLine);
        curLine = [i];
        curW = itemW;
      } else {
        if (curLine.length > 0) curW += g;
        curLine.push(i);
        curW += itemW;
      }
    }
    if (curLine.length > 0) lines.push(curLine);
  }

  const slotWidths = new Array(n);
  const xs = new Array(n);
  const widths = new Array(n);
  const growFlags = new Array(n);

  for (let l = 0; l < lines.length; l++) {
    const idxs = lines[l];
    const lineItems = [];
    for (let j = 0; j < idxs.length; j++) {
      lineItems.push(list[idxs[j]]);
    }
    const rl = computeFlexRowLayout(lineItems, cw, g, justifyContent);
    for (let j = 0; j < idxs.length; j++) {
      const idx = idxs[j];
      slotWidths[idx] = rl.slotWidths[j];
      xs[idx] = rl.positions[j];
      widths[idx] = rl.widths[j];
      growFlags[idx] = rl.growFlags[j];
    }
  }

  return {
    lines: lines,
    slotWidths: slotWidths,
    xs: xs,
    widths: widths,
    growFlags: growFlags,
  };
}

/**
 * Pass 2 (bottom-up, never reads container height): computes natural line heights and baseline
 * ascents for a horizontal flex container.
 */
export function computeFlexNaturalLinesHeight(lines, vertItems, rowGap, alignItems) {
  const lineList = toArray(lines);
  const vList = toArray(vertItems);
  const rg = Math.max(0, Number(rowGap) || 0);
  const ai = String(alignItems || "stretch");
  const lineNaturalHeights = [];
  const lineMaxAscents = [];
  let totalNaturalHeight = 0;

  for (let l = 0; l < lineList.length; l++) {
    const idxs = toArray(lineList[l]);
    let maxH = 0;
    let maxAscent = 0;
    let maxDescent = 0;
    let hasBaseline = false;
    for (let j = 0; j < idxs.length; j++) {
      const it = vList[idxs[j]] || {};
      const nh = Math.max(0, Number(it.naturalH) || 0);
      if (nh > maxH) maxH = nh;
      const selfA = String(it.alignSelf || "auto");
      const effA = selfA !== "auto" ? selfA : ai;
      if (effA === "baseline" && !it.marginTopAuto && !it.marginBottomAuto) {
        hasBaseline = true;
        const base = Math.max(0, Math.min(nh, Number(it.baselineOffset !== undefined ? it.baselineOffset : nh) || 0));
        const desc = Math.max(0, nh - base);
        if (base > maxAscent) maxAscent = base;
        if (desc > maxDescent) maxDescent = desc;
      }
    }
    const lineH = hasBaseline ? Math.max(maxH, maxAscent + maxDescent) : maxH;
    lineNaturalHeights.push(lineH);
    lineMaxAscents.push(maxAscent);
    totalNaturalHeight += lineH;
  }
  if (lineList.length > 1) {
    totalNaturalHeight += rg * (lineList.length - 1);
  }

  return {
    lineNaturalHeights: lineNaturalHeights,
    lineMaxAscents: lineMaxAscents,
    totalNaturalHeight: totalNaturalHeight,
  };
}

/**
 * Pass 3 (top-down cross-axis placement): aligns flex lines inside `containerHeight` according to
 * `alignContent` (for wrapped flex containers) and aligns items inside each line according to
 * `alignItems`, `alignSelf`, and vertical auto margins.
 */
export function computeFlexVertPass(lines, vertItems, naturalLines, containerHeight, rowGap, wrap, alignItems, alignContent) {
  const lineList = toArray(lines);
  const vList = toArray(vertItems);
  const n = vList.length;
  const rg = Math.max(0, Number(rowGap) || 0);
  const ch = Math.max(0, Number(containerHeight) || 0);
  const ai = String(alignItems || "stretch");
  const ac = String(alignContent || "stretch");

  const ys = new Array(n);
  const forcedHeights = new Array(n);
  for (let i = 0; i < n; i++) {
    ys[i] = 0;
    forcedHeights[i] = -1;
  }

  const numLines = lineList.length;
  if (numLines === 0) {
    return { ys: ys, forcedHeights: forcedHeights, lineYs: [], lineCrossHeights: [] };
  }

  const natH = naturalLines ? toArray(naturalLines.lineNaturalHeights) : [];
  const natAsc = naturalLines ? toArray(naturalLines.lineMaxAscents) : [];
  const totalNat = naturalLines ? Math.max(0, Number(naturalLines.totalNaturalHeight) || 0) : 0;
  const freeCross = Math.max(0, ch - totalNat);

  const lineYs = [];
  const lineCrossHeights = [];

  if (!wrap) {
    const lh = Math.max(Number(natH[0]) || 0, ch);
    lineYs.push(0);
    lineCrossHeights.push(lh);
  } else {
    let curY = 0;
    let lineSpacing = rg;
    let extraPerLine = 0;
    if (ac === "stretch") {
      extraPerLine = freeCross / numLines;
    } else if (ac === "center") {
      curY = freeCross / 2;
    } else if (ac === "flex-end") {
      curY = freeCross;
    } else if (ac === "space-between") {
      if (numLines > 1) lineSpacing = rg + freeCross / (numLines - 1);
    } else if (ac === "space-around") {
      const per = freeCross / numLines;
      curY = per / 2;
      lineSpacing = rg + per;
    } else if (ac === "space-evenly") {
      const per = freeCross / (numLines + 1);
      curY = per;
      lineSpacing = rg + per;
    }
    for (let l = 0; l < numLines; l++) {
      const lh = (Number(natH[l]) || 0) + extraPerLine;
      lineYs.push(curY);
      lineCrossHeights.push(lh);
      curY += lh + lineSpacing;
    }
  }

  for (let l = 0; l < numLines; l++) {
    const idxs = toArray(lineList[l]);
    const ly = lineYs[l];
    const lch = lineCrossHeights[l];
    const maxAscent = Number(natAsc[l]) || 0;
    for (let j = 0; j < idxs.length; j++) {
      const idx = idxs[j];
      const it = vList[idx] || {};
      const nh = Math.max(0, Number(it.naturalH) || 0);
      if (it.marginTopAuto && it.marginBottomAuto) {
        ys[idx] = ly + Math.max(0, (lch - nh) / 2);
        forcedHeights[idx] = -1;
        continue;
      }
      if (it.marginTopAuto) {
        ys[idx] = ly + Math.max(0, lch - nh);
        forcedHeights[idx] = -1;
        continue;
      }
      if (it.marginBottomAuto) {
        ys[idx] = ly;
        forcedHeights[idx] = -1;
        continue;
      }
      const selfA = String(it.alignSelf || "auto");
      const effA = selfA !== "auto" ? selfA : ai;
      if (effA === "center") {
        ys[idx] = ly + Math.max(0, (lch - nh) / 2);
        forcedHeights[idx] = -1;
      } else if (effA === "flex-end") {
        ys[idx] = ly + Math.max(0, lch - nh);
        forcedHeights[idx] = -1;
      } else if (effA === "baseline") {
        const base = Math.max(0, Math.min(nh, Number(it.baselineOffset !== undefined ? it.baselineOffset : nh) || 0));
        ys[idx] = ly + Math.max(0, maxAscent - base);
        forcedHeights[idx] = -1;
      } else if (effA === "stretch") {
        ys[idx] = ly;
        forcedHeights[idx] = it.hasExplicitHeight ? -1 : lch;
      } else {
        ys[idx] = ly;
        forcedHeights[idx] = -1;
      }
    }
  }

  return {
    ys: ys,
    forcedHeights: forcedHeights,
    lineYs: lineYs,
    lineCrossHeights: lineCrossHeights,
  };
}

/**
 * Pure predicate deciding whether a flex-column child should shrink-to-fit horizontally
 * (independent of child measurements so QML bindings stay strictly acyclic).
 */
export function computeFlexColChildShrink(style, containerAlignItems) {
  const st = style || {};
  if ((st.width !== null && st.width !== undefined && Number(st.width) > 0) ||
      (st.width_pct !== null && st.width_pct !== undefined && Number(st.width_pct) > 0)) {
    return false;
  }
  if (st.margin_left_auto || st.margin_right_auto) {
    return true;
  }
  const selfA = String(st.align_self || "auto");
  const effA = selfA !== "auto" ? selfA : String(containerAlignItems || "stretch");
  return effA !== "stretch";
}

/**
 * Computes horizontal (cross-axis) x-offsets for children of a `flex-direction: column` container.
 */
export function computeFlexColHorizPass(items, containerWidth, alignItems) {
  const list = toArray(items);
  const n = list.length;
  const cw = Math.max(0, Number(containerWidth) || 0);
  const ai = String(alignItems || "stretch");
  const xs = [];
  for (let i = 0; i < n; i++) {
    const it = list[i] || {};
    const selfA = String(it.alignSelf || "auto");
    const effA = selfA !== "auto" ? selfA : ai;
    const hasExplicitW = !!it.hasExplicitWidth;
    const shrink = !!it.shrink;
    let w;
    if (shrink) {
      w = Math.min(cw, Math.max(0, Number(it.naturalW) || 0));
    } else if (hasExplicitW) {
      w = Math.min(cw, Math.max(0, Number(it.targetOuterW) || 0));
    } else {
      w = cw;
    }
    const freeX = Math.max(0, cw - w);
    if (it.marginLeftAuto && it.marginRightAuto) {
      xs.push(freeX / 2);
    } else if (it.marginLeftAuto) {
      xs.push(freeX);
    } else if (it.marginRightAuto) {
      xs.push(0);
    } else if (effA === "center") {
      xs.push(freeX / 2);
    } else if (effA === "flex-end") {
      xs.push(freeX);
    } else {
      xs.push(0);
    }
  }
  return { xs: xs };
}

/**
 * Bottom-up natural height of a `flex-direction: column` container (never reads containerHeight).
 */
export function computeFlexColNaturalHeight(items, rowGap) {
  const list = toArray(items);
  const n = list.length;
  const rg = Math.max(0, Number(rowGap) || 0);
  if (n === 0) return 0;
  let sum = 0;
  for (let i = 0; i < n; i++) {
    sum += Math.max(0, Number(list[i] && list[i].naturalH) || 0);
  }
  return sum + rg * (n - 1);
}

/**
 * Top-down main-axis layout for `flex-direction: column`: distributes free height to `flex-grow`
 * items first (e.g. `.dcard-body { flex: 1 0 auto }`), then vertical auto margins
 * (e.g. `.dcard .site-on { margin-top: auto }`), then `justify-content`.
 */
export function computeFlexColVertPass(items, containerHeight, rowGap, justifyContent) {
  const list = toArray(items);
  const n = list.length;
  const ch = Math.max(0, Number(containerHeight) || 0);
  const rg = Math.max(0, Number(rowGap) || 0);
  const jc = String(justifyContent || "flex-start");
  if (n === 0) {
    return { ys: [], forcedHeights: [], heights: [] };
  }

  const gapTotal = n > 1 ? rg * (n - 1) : 0;
  let sumNat = 0;
  let growTotal = 0;
  let autoCount = 0;
  for (let i = 0; i < n; i++) {
    const it = list[i] || {};
    sumNat += Math.max(0, Number(it.naturalH) || 0);
    const gr = Math.max(0, Number(it.grow) || 0);
    if (gr > 0) growTotal += gr;
    if (it.marginTopAuto) autoCount += 1;
    if (it.marginBottomAuto) autoCount += 1;
  }

  const totalNat = sumNat + gapTotal;
  const freeY = Math.max(0, ch - totalNat);

  const heights = [];
  const forcedHeights = [];
  let remFreeY = freeY;

  if (growTotal > 0 && freeY > 0) {
    for (let i = 0; i < n; i++) {
      const it = list[i] || {};
      const nh = Math.max(0, Number(it.naturalH) || 0);
      const gr = Math.max(0, Number(it.grow) || 0);
      if (gr > 0) {
        const h = nh + freeY * (gr / growTotal);
        heights.push(h);
        forcedHeights.push(h);
      } else {
        heights.push(nh);
        forcedHeights.push(-1);
      }
    }
    remFreeY = 0;
  } else {
    for (let i = 0; i < n; i++) {
      const nh = Math.max(0, Number(list[i] && list[i].naturalH) || 0);
      heights.push(nh);
      forcedHeights.push(-1);
    }
  }

  const ys = [];
  if (autoCount > 0 && remFreeY > 0) {
    const autoShare = remFreeY / autoCount;
    let curY = 0;
    for (let i = 0; i < n; i++) {
      const it = list[i] || {};
      if (i > 0) curY += rg;
      if (it.marginTopAuto) curY += autoShare;
      ys.push(curY);
      curY += heights[i];
      if (it.marginBottomAuto) curY += autoShare;
    }
  } else {
    let spacing = rg;
    let offsetY = 0;
    if (remFreeY > 0) {
      if (jc === "center") {
        offsetY = remFreeY / 2;
      } else if (jc === "flex-end") {
        offsetY = remFreeY;
      } else if (jc === "space-between" && n > 1) {
        spacing = rg + remFreeY / (n - 1);
      } else if (jc === "space-around") {
        spacing = rg + remFreeY / n;
        offsetY = remFreeY / (n * 2);
      } else if (jc === "space-evenly") {
        spacing = rg + remFreeY / (n + 1);
        offsetY = remFreeY / (n + 1);
      }
    }
    let curY = offsetY;
    for (let i = 0; i < n; i++) {
      ys.push(curY);
      curY += heights[i] + spacing;
    }
  }

  return {
    ys: ys,
    forcedHeights: forcedHeights,
    heights: heights,
  };
}

/**
 * Computes column pixel widths from `grid_cols` tracks (`px`, `fr`, `auto`).
 */
export function computeGridTrackWidths(gridCols, containerWidth, gap) {
  const tracks = toArray(gridCols);
  if (tracks.length === 0) return [];
  const g = Math.max(0, Number(gap) || 0);
  const totalW = Math.max(0, (Number(containerWidth) || 0) - g * Math.max(0, tracks.length - 1));
  let fixedSum = 0;
  let frSum = 0;
  for (let i = 0; i < tracks.length; i++) {
    const t = tracks[i];
    if (t && t.kind === "px") {
      fixedSum += Math.max(16, Number(t.value) || 0);
    } else {
      frSum += Math.max(0.1, Number(t && t.value) || 1);
    }
  }
  const rem = Math.max(0, totalW - fixedSum);
  const out = [];
  for (let i = 0; i < tracks.length; i++) {
    const t = tracks[i];
    if (t && t.kind === "px") {
      out.push(Math.max(16, Math.min(totalW, Number(t.value) || 0)));
    } else {
      const frac = Math.max(0.1, Number(t && t.value) || 1);
      out.push(frSum > 0 ? Math.max(24, Math.floor((rem * frac) / frSum)) : Math.max(24, Math.floor(totalW / tracks.length)));
    }
  }
  return out;
}

/**
 * Acyclic CSS Grid layout solver with per-row equal-height stretching (`align-items: stretch`
 * default) as well as `flex-start`, `center`, `flex-end`, and per-item `align-self`.
 */
export function computeGridLayout(gridCols, items, containerWidth, colGap, rowGap, alignItems) {
  const trackWidths = computeGridTrackWidths(gridCols, containerWidth, colGap);
  const cols = Math.max(1, trackWidths.length);
  const cg = Math.max(0, Number(colGap) || 0);
  const rg = Math.max(0, Number(rowGap) || 0);
  const ai = String(alignItems || "stretch");
  const list = toArray(items);
  const n = list.length;

  const colXs = [];
  let curX = 0;
  for (let c = 0; c < cols; c++) {
    colXs.push(curX);
    curX += (trackWidths[c] || 0) + cg;
  }

  const numRows = n > 0 ? Math.ceil(n / cols) : 0;
  const rowHeights = [];
  const rowYs = [];
  let curY = 0;
  for (let r = 0; r < numRows; r++) {
    let rh = 0;
    for (let c = 0; c < cols; c++) {
      const idx = r * cols + c;
      if (idx >= n) break;
      const nh = Math.max(0, Number(list[idx] && list[idx].naturalH) || 0);
      if (nh > rh) rh = nh;
    }
    rowHeights.push(rh);
    rowYs.push(curY);
    curY += rh + rg;
  }
  const totalHeight = numRows > 0 ? rowYs[numRows - 1] + rowHeights[numRows - 1] : 0;

  const xs = [];
  const ys = [];
  const forcedHeights = [];
  for (let i = 0; i < n; i++) {
    const r = Math.floor(i / cols);
    const c = i % cols;
    const it = list[i] || {};
    const nh = Math.max(0, Number(it.naturalH) || 0);
    const rh = rowHeights[r] || 0;
    const ry = rowYs[r] || 0;
    const selfA = String(it.alignSelf || "auto");
    const effA = selfA !== "auto" ? selfA : ai;
    xs.push(colXs[c] || 0);
    if (effA === "stretch" && !it.hasExplicitHeight) {
      ys.push(ry);
      forcedHeights.push(rh);
    } else if (effA === "center") {
      ys.push(ry + Math.max(0, (rh - nh) / 2));
      forcedHeights.push(-1);
    } else if (effA === "flex-end") {
      ys.push(ry + Math.max(0, rh - nh));
      forcedHeights.push(-1);
    } else {
      ys.push(ry);
      forcedHeights.push(-1);
    }
  }

  return {
    trackWidths: trackWidths,
    colXs: colXs,
    rowHeights: rowHeights,
    rowYs: rowYs,
    totalHeight: totalHeight,
    xs: xs,
    ys: ys,
    forcedHeights: forcedHeights,
  };
}

/**
 * Normalizes a resolved `bg_gradient` (`{ angle_deg, stops }`) for Qt Quick `Gradient`.
 */
export function computeGradientMeta(grad) {
  if (!grad || typeof grad !== "object") return null;
  const rawStops = toArray(grad.stops);
  if (rawStops.length < 2) return null;
  const angle = ((Number(grad.angle_deg !== undefined ? grad.angle_deg : 180) % 360) + 360) % 360;
  const horizontal = (angle >= 45 && angle < 135) || (angle >= 225 && angle < 315);
  const reversed = (angle >= 225 && angle < 315) || angle < 45 || angle >= 315;
  const stops = [];
  for (let i = 0; i < rawStops.length; i++) {
    const s = rawStops[i];
    if (!s || !s.color) continue;
    const rawPos = Math.max(0, Math.min(1, Number(s.pos !== undefined ? s.pos : (i / (rawStops.length - 1)))));
    stops.push({
      pos: reversed ? Math.max(0, Math.min(1, 1 - rawPos)) : rawPos,
      color: qtColor(s.color, "#000000"),
    });
  }
  if (stops.length < 2) return null;
  stops.sort(function (a, b) { return a.pos - b.pos; });
  return { horizontal: horizontal, stops: stops };
}

// Security (Round 2 New 6): Iterative pre-order walk with explicit stack + node/depth caps
// so deep render trees can never overflow the JS/QV4 call stack.
export function extractStaticTreeText(node) {
  if (!node || typeof node !== "object") return "";
  const parts = [];
  const stack = [{ node: node, depth: 0 }];
  let visited = 0;
  while (stack.length > 0 && visited < MAX_TREE_WALK_NODES) {
    const cur = stack.pop();
    const n = cur.node;
    if (!n || typeof n !== "object" || cur.depth > MAX_TREE_WALK_DEPTH) continue;
    visited += 1;
    if (n.kind === "text") {
      const runs = toArray(n.runs);
      for (let i = 0; i < runs.length; i++) {
        if (runs[i] && runs[i].text) parts.push(runs[i].text);
      }
    } else if (n.kind === "image" && n.alt) {
      parts.push(String(n.alt));
    }
    const kids = toArray(n.children);
    for (let i = kids.length - 1; i >= 0; i--) {
      if (kids[i]) stack.push({ node: kids[i], depth: cur.depth + 1 });
    }
    if (n.summary) {
      stack.push({ node: n.summary, depth: cur.depth + 1 });
    }
  }
  return parts.join(" ");
}

export function countStaticTreeMatches(doc, query) {
  const q = String(query || "").trim().toLowerCase();
  if (!q || !doc || !doc.root) return 0;
  const plain = extractStaticTreeText(doc.root).toLowerCase();
  let count = 0;
  let pos = 0;
  while (true) {
    const idx = plain.indexOf(q, pos);
    if (idx === -1) break;
    count += 1;
    pos = idx + q.length;
  }
  return count;
}

export function assetRefKey(ref) {
  if (!ref || typeof ref !== "object") return "";
  if (ref.src_path) return String(ref.src_path);
  if (ref.src_cid) return "cid://" + String(ref.src_cid);
  return "";
}

// Security (Round 2 New 6): Iterative post-order tree patcher with structural sharing and
// explicit depth/node caps so deep render trees can never overflow the JS/QV4 call stack.
export function patchStaticTreeImages(node, imageMap) {
  if (!node || typeof node !== "object" || !imageMap) return node;
  const frames = [{
    node: node,
    nextNode: node,
    changed: false,
    phase: 0,
    kids: null,
    nextKids: null,
    nextSummary: null,
    childIdx: 0,
    depth: 0,
    parentIdx: -1,
    slotKind: "",
    slotChildIdx: -1,
  }];
  let visited = 0;
  let rootResult = node;

  while (frames.length > 0) {
    const fIdx = frames.length - 1;
    const f = frames[fIdx];
    if (f.phase === 0) {
      f.phase = 1;
      visited += 1;
      const cur = f.node;
      let nextNode = cur;
      if (cur.kind === "image" && !cur.file_url) {
        const key = assetRefKey(cur);
        const mapped = key ? safeMapGet(imageMap, key) : undefined;
        if (mapped && typeof mapped === "object" && mapped.kind === "svg" && toArray(mapped.ops).length > 0) {
          nextNode = Object.assign({}, cur, {
            kind: "svg",
            file_url: null,
            data_uri: null,
            natural_width: cur.natural_width || mapped.natural_width || null,
            natural_height: cur.natural_height || mapped.natural_height || null,
            vb_x: mapped.vb_x !== undefined ? mapped.vb_x : 0,
            vb_y: mapped.vb_y !== undefined ? mapped.vb_y : 0,
            vb_w: mapped.vb_w !== undefined ? mapped.vb_w : 100,
            vb_h: mapped.vb_h !== undefined ? mapped.vb_h : 100,
            ops: toArray(mapped.ops),
          });
          f.changed = true;
        } else if (mapped && typeof mapped === "object" && typeof mapped.file_url === "string" && mapped.file_url.indexOf("file://") === 0) {
          nextNode = Object.assign({}, cur, {
            file_url: mapped.file_url,
            data_uri: null,
            natural_width: cur.natural_width || mapped.natural_width || null,
            natural_height: cur.natural_height || mapped.natural_height || null,
          });
          f.changed = true;
        } else if (typeof mapped === "string" && mapped.indexOf("file://") === 0) {
          nextNode = Object.assign({}, cur, {
            file_url: mapped,
            data_uri: null,
          });
          f.changed = true;
        }
      }
      f.nextNode = nextNode;
      f.nextSummary = nextNode.summary || null;
      f.kids = toArray(nextNode.children);
      f.nextKids = f.kids;
      if (f.depth < MAX_TREE_WALK_DEPTH && visited < MAX_TREE_WALK_NODES && f.nextSummary && typeof f.nextSummary === "object") {
        frames.push({
          node: f.nextSummary,
          nextNode: f.nextSummary,
          changed: false,
          phase: 0,
          kids: null,
          nextKids: null,
          nextSummary: null,
          childIdx: 0,
          depth: f.depth + 1,
          parentIdx: fIdx,
          slotKind: "summary",
          slotChildIdx: -1,
        });
        continue;
      }
    }
    if (f.phase === 1) {
      if (f.depth < MAX_TREE_WALK_DEPTH && visited < MAX_TREE_WALK_NODES && f.childIdx < f.kids.length) {
        const idx = f.childIdx++;
        const ch = f.kids[idx];
        if (ch && typeof ch === "object") {
          frames.push({
            node: ch,
            nextNode: ch,
            changed: false,
            phase: 0,
            kids: null,
            nextKids: null,
            nextSummary: null,
            childIdx: 0,
            depth: f.depth + 1,
            parentIdx: fIdx,
            slotKind: "child",
            slotChildIdx: idx,
          });
        }
        continue;
      }
      const res = f.changed
        ? Object.assign({}, f.nextNode, { summary: f.nextSummary, children: f.nextKids })
        : f.node;
      frames.pop();
      if (f.parentIdx >= 0) {
        const parent = frames[f.parentIdx];
        if (f.slotKind === "summary") {
          if (res !== parent.nextSummary) {
            parent.nextSummary = res;
            parent.changed = true;
          }
        } else if (f.slotKind === "child") {
          if (res !== parent.kids[f.slotChildIdx]) {
            if (parent.nextKids === parent.kids) {
              parent.nextKids = parent.kids.slice();
            }
            parent.nextKids[f.slotChildIdx] = res;
            parent.changed = true;
          }
        }
      } else {
        rootResult = res;
      }
    }
  }
  return rootResult;
}

/**
 * Extracts site-local `<link rel="stylesheet">` references from raw HTML for eager parallel fetch.
 */
export function extractHtmlStylesheetRefs(rawHtml, currentPath) {
  const src = String(rawHtml || "").slice(0, 524288);
  const cur = String(currentPath || "/");
  const out = [];
  const seen = createSafeMap();
  const re = /<link\b([^>]*)>/gi;
  let m;
  while ((m = re.exec(src)) !== null && out.length < 16) {
    const attrs = m[1] || "";
    const rel = String(getSvgAttr(attrs, "rel") || "").toLowerCase();
    if (!/\bstylesheet\b/.test(rel)) continue;
    const href = decodeHtmlEntities(String(getSvgAttr(attrs, "href") || "").trim());
    if (!href || CTRL_RE.test(href)) continue;
    const cidM = /^cid:\/\/([A-Za-z0-9]{8,128})(?:[/?#]|$)/i.exec(href);
    if (cidM) {
      const key = "cid://" + cidM[1];
      if (!safeMapGet(seen, key)) {
        safeMapSet(seen, key, true);
        out.push({ key: key, src_cid: cidM[1], src_path: "" });
      }
      continue;
    }
    if (href.indexOf(":") !== -1 || href.indexOf("//") === 0 || href.charAt(0) === "#") continue;
    const resolved = resolveRelativeSitePath(href, cur);
    if (!resolved) continue;
    const pathOnly = resolved.split(/[?#]/)[0];
    if (pathOnly && !safeMapGet(seen, pathOnly)) {
      safeMapSet(seen, pathOnly, true);
      out.push({ key: pathOnly, src_cid: "", src_path: pathOnly });
    }
  }
  return out;
}

/**
 * Extracts site-local `<img src="...">` references from raw HTML for eager parallel prefetch.
 */
export function extractHtmlImageRefs(rawHtml, currentPath) {
  const src = String(rawHtml || "").slice(0, 524288);
  const cur = String(currentPath || "/");
  const out = [];
  const seen = createSafeMap();
  const re = /<img\b([^>]*)>/gi;
  let m;
  while ((m = re.exec(src)) !== null && out.length < 64) {
    const attrs = m[1] || "";
    const rawSrc = decodeHtmlEntities(String(getSvgAttr(attrs, "src") || "").trim());
    if (!rawSrc || CTRL_RE.test(rawSrc)) continue;
    const cidM = /^cid:\/\/([A-Za-z0-9]{8,128})(?:[/?#]|$)/i.exec(rawSrc);
    if (cidM) {
      const key = "cid://" + cidM[1];
      if (!safeMapGet(seen, key)) {
        safeMapSet(seen, key, true);
        out.push({ key: key, src_cid: cidM[1], src_path: "" });
      }
      continue;
    }
    if (rawSrc.indexOf(":") !== -1 || rawSrc.indexOf("//") === 0 || rawSrc.charAt(0) === "#") continue;
    const resolved = resolveRelativeSitePath(rawSrc, cur);
    if (!resolved) continue;
    const pathOnly = resolved.split(/[?#]/)[0];
    if (pathOnly && !safeMapGet(seen, pathOnly)) {
      safeMapSet(seen, pathOnly, true);
      out.push({ key: pathOnly, src_cid: "", src_path: pathOnly });
    }
  }
  return out;
}

/**
 * Bounded parallel prefetch scheduler (default max 6 concurrent fetches).
 * Prioritizes CSS stylesheets ahead of fonts and images and deduplicates by `kind:key`.
 */
export function createPrefetchPool(maxConcurrent) {
  const cap = Math.max(1, Math.min(16, Number(maxConcurrent) || DEFAULT_MAX_CONCURRENT_PREFETCH));
  return {
    maxConcurrent: cap,
    pending: [],
    activeCount: 0,
    maxObserved: 0,
    knownKeys: createSafeMap(),
    activeKeys: createSafeMap(),
  };
}

export function resetPrefetchPool(pool) {
  if (!pool) return;
  pool.pending = [];
  pool.activeCount = 0;
  pool.knownKeys = createSafeMap();
  pool.activeKeys = createSafeMap();
}

export function enqueuePrefetchTask(pool, task) {
  if (!pool || !task || !task.kind || !task.key) return false;
  const id = String(task.kind) + ":" + String(task.key);
  if (safeMapGet(pool.knownKeys, id)) return false;
  safeMapSet(pool.knownKeys, id, true);
  const item = Object.assign({}, task, { taskId: id });
  if (task.kind === "css") {
    // Keep CSS stylesheets ahead of images/fonts so first styled paint is fastest
    let insertAt = 0;
    while (insertAt < pool.pending.length && pool.pending[insertAt].kind === "css") {
      insertAt += 1;
    }
    pool.pending.splice(insertAt, 0, item);
  } else {
    pool.pending.push(item);
  }
  return true;
}

export function takeNextPrefetchBatch(pool) {
  if (!pool) return [];
  const batch = [];
  while (pool.activeCount < pool.maxConcurrent && pool.pending.length > 0) {
    const next = pool.pending.shift();
    pool.activeCount += 1;
    if (pool.activeCount > pool.maxObserved) {
      pool.maxObserved = pool.activeCount;
    }
    safeMapSet(pool.activeKeys, next.taskId, true);
    batch.push(next);
  }
  return batch;
}

export function finishPrefetchTask(pool, taskId) {
  if (!pool || !taskId) return;
  if (safeMapGet(pool.activeKeys, taskId)) {
    delete pool.activeKeys[taskId];
    if (pool.activeCount > 0) pool.activeCount -= 1;
  }
}

export function patchStaticDocAssets(doc, imageMap, fontUrlMap) {
  if (!doc || typeof doc !== "object") return doc;
  const nextRoot = imageMap ? patchStaticTreeImages(doc.root, imageMap) : doc.root;
  const fonts = toArray(doc.fonts);
  let fontsChanged = false;
  const nextFonts = fonts.slice();
  if (fontUrlMap) {
    for (let i = 0; i < nextFonts.length; i++) {
      const f = nextFonts[i];
      if (!f || f.file_url) continue;
      const key = assetRefKey(f);
      const mapped = key ? safeMapGet(fontUrlMap, key) : undefined;
      if (mapped && typeof mapped === "object" && typeof mapped.file_url === "string" && mapped.file_url.indexOf("file://") === 0) {
        nextFonts[i] = Object.assign({}, f, {
          file_url: mapped.file_url,
          private_family: mapped.private_family || f.private_family || null,
        });
        fontsChanged = true;
      } else if (typeof mapped === "string" && mapped.indexOf("file://") === 0) {
        nextFonts[i] = Object.assign({}, f, { file_url: mapped });
        fontsChanged = true;
      }
    }
  }
  if (nextRoot === doc.root && !fontsChanged) return doc;
  return Object.assign({}, doc, {
    root: nextRoot,
    fonts: nextFonts,
  });
}

/**
 * Fallback static render tree builder when `lns_browser_core` does not yet expose `render_static_page`.
 */
export function buildFallbackStaticTree(rawHtml, siteBase, currentPath, colorScheme) {
  const clean = sanitizeHtmlFallback(rawHtml, siteBase, currentPath);
  const dark = String(colorScheme || "").toLowerCase() === "dark";
  const bg = clean.bg_color || (dark ? "#0f172a" : "#ffffff");
  const fg = clean.fg_color || (dark ? "#e6edf7" : "#18202c");
  const baseStyle = {
    display: "block",
    color: fg,
    bg_color: null,
    bg_gradient: null,
    font_family: "sans-serif",
    font_size: 15,
    font_weight: 400,
    font_style: "normal",
    line_height: 1.5,
    letter_spacing: 0,
    text_align: "left",
    text_decoration: "none",
    text_transform: "none",
    margin_top: 0,
    margin_right: 0,
    margin_bottom: 10,
    margin_left: 0,
    margin_auto_x: false,
    margin_top_auto: false,
    margin_right_auto: false,
    margin_bottom_auto: false,
    margin_left_auto: false,
    align_self: "auto",
    align_content: "stretch",
    padding_top: 0,
    padding_right: 0,
    padding_bottom: 0,
    padding_left: 0,
    border_width: 0,
    border_color: null,
    border_radius: 0,
    opacity: 1,
    object_fit: "contain",
    grid_cols: [],
    gap: 0,
    row_gap: 0,
    column_gap: 0,
  };
  const blocks = toArray(clean.blocks);
  const children = [];
  const images = [];
  for (let i = 0; i < blocks.length; i++) {
    const b = blocks[i];
    if (b.kind === "svg") {
      children.push({
        kind: "svg",
        tag: "svg",
        style: baseStyle,
        alt: b.alt || "",
        natural_width: b.width || null,
        natural_height: b.height || null,
        vb_x: b.vb_x || 0,
        vb_y: b.vb_y || 0,
        vb_w: b.vb_w || 100,
        vb_h: b.vb_h || 100,
        ops: toArray(b.ops),
        children: [],
        runs: [],
      });
    } else if (b.kind === "image") {
      if (b.src_path || b.src_cid) {
        images.push({ src_path: b.src_path || null, src_cid: b.src_cid || null });
      }
      children.push({
        kind: "image",
        tag: "img",
        style: baseStyle,
        file_url: null,
        data_uri: null,
        src_path: b.src_path || null,
        src_cid: b.src_cid || null,
        alt: b.alt || "",
        natural_width: b.width || null,
        natural_height: b.height || null,
        children: [],
        runs: [],
      });
    } else if (b.html) {
      children.push({
        kind: "text",
        tag: "div",
        style: baseStyle,
        rich_html: b.html,
        runs: [{ text: b.html.replace(/<[^>]*>/g, " "), color: fg, font_size: 15, font_weight: 400 }],
        children: [],
      });
    }
  }
  return {
    version: 1,
    title: clean.title || null,
    viewport_width: 960,
    color_scheme: dark ? "dark" : "light",
    truncated: false,
    page_bg: bg,
    page_bg_gradient: null,
    page_color: fg,
    stylesheets: [],
    fonts: [],
    images: images,
    downloads: toArray(clean.downloads),
    root: {
      kind: "box",
      tag: "body",
      style: Object.assign({}, baseStyle, {
        padding_top: 24,
        padding_right: 24,
        padding_bottom: 24,
        padding_left: 24,
        max_width: 820,
        margin_auto_x: true,
        margin_bottom: 0,
      }),
      children: children,
      runs: [],
    },
  };
}

// ── Round 3 security fixes (RECHECK3 section 2) ─────────────────────────

/**
 * Round 3 Finding 5: text shown in chrome (tab labels, window title, Favorites, History,
 * Back/Forward menus) never carries BiDi overrides, isolates, zero-width marks, or controls.
 * Whitespace runs collapse to one space; the result is trimmed and capped at `maxLen` chars.
 */
export function sanitizeDisplayText(raw, maxLen) {
  const limit = Number(maxLen) > 0 ? Math.floor(Number(maxLen)) : 200;
  const s = String(raw === undefined || raw === null ? "" : raw)
    .replace(BIDI_OR_CTRL_GLOBAL_RE, "")
    .replace(/\s+/g, " ")
    .trim();
  return s.length > limit ? s.slice(0, limit).trim() : s;
}

/** Round 3 Finding 5: entry `name` fields are LNS names or empty. */
export function sanitizeEntryName(raw) {
  const n = normalizeName(sanitizeDisplayText(raw || "", 128));
  return isValidName(n) ? n : "";
}

/**
 * Round 3 Finding 5: only a well-formed `lns://` or `cid://` URL (no BiDi/control chars) may be
 * stored in Favorites or History. Returns the canonical form, or "" when invalid.
 */
export function sanitizeStoredUrl(raw) {
  const s = String(raw === undefined || raw === null ? "" : raw).trim();
  if (!s || hasBidiOrControlChars(s)) return "";
  if (!/^(?:lns|cid):\/\//i.test(s)) return "";
  const parsed = parseUrl(s);
  if (!parsed.ok) return "";
  return parsed.canonical;
}

function sanitizeStoredEntry(item, tsField) {
  if (!item || typeof item !== "object") return null;
  const url = sanitizeStoredUrl(item.url);
  if (!url) return null;
  const rawTs = Number(item[tsField] !== undefined ? item[tsField] : item[tsField === "added_at" ? "addedAt" : "visitedAt"]);
  const out = {
    url: url,
    title: sanitizeDisplayText(item.title || "", 200) || url,
    name: sanitizeEntryName(item.name || ""),
  };
  out[tsField] = isFinite(rawTs) && rawTs > 0 ? Math.floor(rawTs) : 0;
  return out;
}

/** Round 3 Finding 5: re-validate Favorites loaded from disk (drops bad URLs, strips BiDi). */
export function sanitizeBookmarkList(list) {
  const arr = toArray(list);
  const out = [];
  const seen = createSafeMap();
  for (let i = 0; i < arr.length && out.length < 500; i++) {
    const e = sanitizeStoredEntry(arr[i], "added_at");
    if (!e || safeMapGet(seen, e.url)) continue;
    safeMapSet(seen, e.url, true);
    out.push(e);
  }
  return out;
}

/** Round 3 Finding 5: re-validate History loaded from disk (drops bad URLs, strips BiDi). */
export function sanitizeHistoryList(list) {
  const arr = toArray(list);
  const out = [];
  const seen = createSafeMap();
  for (let i = 0; i < arr.length && out.length < 500; i++) {
    const e = sanitizeStoredEntry(arr[i], "visited_at");
    if (!e || safeMapGet(seen, e.url)) continue;
    safeMapSet(seen, e.url, true);
    out.push(e);
  }
  return out;
}

/** Names that are Favorites (their avatars survive "Clear history"). */
export function favoriteNameSet(bookmarks) {
  const set = createSafeMap();
  const list = toArray(bookmarks);
  for (let i = 0; i < list.length; i++) {
    const b = list[i];
    if (!b) continue;
    const n = siteNameForUrl(b.url, b.name || "");
    if (n && isValidName(n)) safeMapSet(set, n, true);
  }
  return set;
}

/**
 * Round 3 Finding 3: what "Clear history" leaves in memory. Every last-verified site record is
 * dropped (the stale-version lookup must stop working at once), and only Favorites keep avatars.
 */
export function clearHistoryMemoryState(avatarMap, bookmarks) {
  const favs = favoriteNameSet(bookmarks);
  const keptAvatars = createSafeMap();
  if (avatarMap && typeof avatarMap === "object") {
    for (const k in avatarMap) {
      if (!Object.prototype.hasOwnProperty.call(avatarMap, k)) continue;
      if (safeMapGet(favs, k) && typeof avatarMap[k] === "string" && avatarMap[k].indexOf("file://") === 0) {
        safeMapSet(keptAvatars, k, avatarMap[k]);
      }
    }
  }
  return { lastVerifiedSites: createSafeMap(), avatarMap: keptAvatars };
}

/**
 * Round 3 Finding 3: after one History entry is removed, forget that site's last-verified record
 * (and its avatar unless it is a Favorite) once no History entry for that name remains.
 * Returns { name, forget, lastVerifiedSites, avatarMap } — `name` is "" when nothing applies.
 */
export function forgetSiteAfterHistoryRemove(lastVerifiedSites, avatarMap, historyAfter, bookmarks, removedUrl) {
  const name = siteNameForUrl(removedUrl, "");
  const sites = Object.assign(createSafeMap(), lastVerifiedSites || {});
  const avatars = Object.assign(createSafeMap(), avatarMap || {});
  if (!name || !isValidName(name)) {
    return { name: "", forget: false, lastVerifiedSites: sites, avatarMap: avatars };
  }
  const hist = toArray(historyAfter);
  for (let i = 0; i < hist.length; i++) {
    if (hist[i] && siteNameForUrl(hist[i].url, "") === name) {
      return { name: name, forget: false, lastVerifiedSites: sites, avatarMap: avatars };
    }
  }
  delete sites[name];
  if (!safeMapGet(favoriteNameSet(bookmarks), name)) delete avatars[name];
  return { name: name, forget: true, lastVerifiedSites: sites, avatarMap: avatars };
}

/**
 * Round 3 Finding 4: whether a navigation must (re)dial the Storage peers. Peers are dialed once
 * and reused across navigations; only a Storage failure, a settings change, or a Storage restart
 * clears `connectedKey` and forces a new dial.
 */
export function shouldDialStoragePeers(storageBackend, connectedKey, wantedKey, connectedAtMs, nowMs) {
  if (storageBackend !== "basecamp") return false;
  const want = String(wantedKey === undefined || wantedKey === null ? "" : wantedKey);
  const have = connectedKey === undefined || connectedKey === null ? null : String(connectedKey);
  if (have === null || have !== want) return true;
  // A dial older than STORAGE_PEER_REDIAL_MS is refreshed (the link may have dropped on sleep or a
  // network change); that is still at most one dial per few minutes, never one per navigation.
  const at = Number(connectedAtMs);
  const now = Number(nowMs);
  if (isFinite(at) && at > 0 && isFinite(now) && now - at > STORAGE_PEER_REDIAL_MS) return true;
  return false;
}

/** Stable key for a resolved peer set, so a settings change forces a redial. */
export function storagePeersKey(eff) {
  if (!eff || !eff.ok) return "";
  const lines = [];
  const peers = toArray(eff.peers);
  for (let i = 0; i < peers.length; i++) lines.push(String(peers[i].line || ""));
  return (eff.seedDisabled ? "noseed|" : (eff.usingDefault ? "seed|" : "custom|")) + lines.join("\n");
}

/**
 * Round 3 Finding 2: while a cached older version is drawn, it may only use sub-assets that are
 * already cached and verified locally; any network fetch for that navigation is refused unless it
 * belongs to the background fetch of the NEW version (`dl.bgUpdate`).
 */
export function isNetworkFetchBlockedForStale(cacheOnlyNav, dl) {
  if (!cacheOnlyNav || !dl) return false;
  if (dl.bgUpdate) return false;
  return cacheOnlyNav.tabId === dl.tabId && cacheOnlyNav.navSeq === dl.navSeq;
}

/**
 * Round 3 Findings 2 & 6: start a fresh navigation sequence for a tab that keeps its URL — used when
 * the verified new version replaces the cached older one, and when the tab switches to the Home or
 * History page. Everything keyed to the old sequence (late renders, in-flight downloads, CSS waits,
 * images, fonts) is then dropped, so nothing from the old version can draw into the new page.
 */
export function advanceTabNavSeq(tab, extraPatch) {
  if (!tab) return tab;
  return Object.assign({}, tab, extraPatch || {}, {
    navSeq: Number(tab.navSeq || 0) + 1,
    stylesheetsMap: createSafeMap(),
    imageDataMap: createSafeMap(),
    fontUrlMap: createSafeMap(),
    assetBudget: createPageAssetBudget(0, 0),
  });
}

/**
 * Round 3 Findings 2 & 6: a rendered page may attach to a tab only when the tab is still on the same
 * navigation, is a real site tab (not Home/History), and a cached older version never replaces a
 * verified current version drawn under the same sequence.
 */
export function canAttachPageToTab(tab, navSeq, meta) {
  if (!tab || tab.navSeq !== navSeq) return false;
  if (tab.kind === "internal" || tab.internalPage) return false;
  if (!tab.url) return false;
  const incomingStale = Boolean(meta && meta.staleVersion);
  if (incomingStale && tab.staticDoc && tab.verified && !tab.staleVersion) return false;
  return true;
}

/**
 * Round 3 Finding 7: a background update that hits a same-CID conflict must keep the cached older
 * version on screen (retryable failure), never wipe it with an error page.
 */
export function conflictActionForDownload(dl) {
  if (!dl) return "error";
  if (dl.purpose === "asset") return "fail_asset";
  if (dl.purpose === "asset_dir") return "fail_dir";
  if (dl.bgUpdate) return "bg_retry";
  return "error";
}

/**
 * Recheck-1 New #4 (finished in Round 3): seed the page image budget with the pixels the core
 * already spent on inline `data:` images, so inline + Storage images share one 64 MP cap.
 */
export function seedInlineImagePixels(budget, doc) {
  if (!budget || !doc) return budget;
  // RECHECK-FIXES3 N1: inline pixels are ADDED (once per page) to whatever decoded/cached images
  // already used, never max'ed, so inline + fetched images together stay within one 64 MP cap.
  if (budget.inlineImagePixelsSeeded) return budget;
  const px = Number(doc.inline_image_pixels || 0);
  budget.inlineImagePixelsSeeded = true;
  if (!isFinite(px) || px <= 0) return budget;
  const maxTotal = budget.maxImagePixels || MAX_PAGE_IMAGE_PIXELS;
  budget.imagePixels = Math.min((budget.imagePixels || 0) + Math.floor(px), maxTotal);
  return budget;
}

/**
 * RECHECK-FIXES3 N2: the built-in seed peer setting fails closed. Until settings are read the seed
 * is off, a failed read keeps it off, and only an explicit `use_default_seed_peer: false` from a
 * successful read turns it off (a missing field from an older core means the default, on).
 */
export function seedPeerSettingFromConfig(cfg, readOk) {
  if (!readOk || !cfg || typeof cfg !== "object") return false;
  return cfg.use_default_seed_peer !== false;
}
