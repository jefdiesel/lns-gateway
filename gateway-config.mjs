// Single source of truth for subdomain gateway configuration, read from environment variables
// with defaults and strict validation. Zero hard-coded domains outside DEFAULT_GATEWAY_DOMAIN.

import { DEFAULT_CONFIG } from "./derive.mjs";
import { normalizeStorageApiUrl } from "./storage.mjs";

export const DEFAULT_GATEWAY_DOMAIN = "nameswallet.app";
export const DEFAULT_MAX_INLINE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024; // 25 MiB

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Validates and normalizes the gateway apex domain (e.g. `nameswallet.app`).
 * Must be a bare lowercase multi-label hostname (no scheme, path, port, or wildcard).
 */
export function validateGatewayDomain(raw) {
  const s = String(raw ?? "").trim().toLowerCase();
  if (!s) {
    throw new Error("GATEWAY_DOMAIN must not be empty");
  }
  if (s.length > 220) {
    throw new Error(`GATEWAY_DOMAIN is too long (${s.length} chars; max 220)`);
  }
  if (/[\x00-\x20\x7f:/\\?#@*]/.test(s)) {
    throw new Error(`GATEWAY_DOMAIN must be a bare hostname without scheme, port, or path: ${JSON.stringify(raw)}`);
  }
  if (s.startsWith(".") || s.endsWith(".")) {
    throw new Error(`GATEWAY_DOMAIN must not start or end with a dot: ${JSON.stringify(raw)}`);
  }
  const labels = s.split(".");
  if (labels.length < 2) {
    throw new Error(`GATEWAY_DOMAIN must contain at least two DNS labels: ${JSON.stringify(raw)}`);
  }
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) {
      throw new Error(`GATEWAY_DOMAIN contains invalid DNS label ${JSON.stringify(label)}`);
    }
  }
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || !/^[a-z]/.test(tld)) {
    throw new Error(`GATEWAY_DOMAIN has invalid TLD ${JSON.stringify(tld)}`);
  }
  return s;
}

/**
 * Validates the abuse report URL (must be an https:// URL without credentials or control chars).
 */
export function validateAbuseUrl(raw) {
  const s = String(raw ?? "").trim();
  if (!s || s.length > 1024 || /[\x00-\x1f\x7f]/.test(s)) {
    throw new Error(`GATEWAY_ABUSE_URL is invalid: ${JSON.stringify(raw)}`);
  }
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error(`GATEWAY_ABUSE_URL must be a valid https:// URL: ${JSON.stringify(raw)}`);
  }
  if (u.protocol !== "https:" || u.username || u.password) {
    throw new Error(`GATEWAY_ABUSE_URL must be an https:// URL without credentials: ${JSON.stringify(raw)}`);
  }
  return u.toString();
}

/**
 * Validates the LEZ sequencer RPC URL taken from `LNS_SEQUENCER_URL` (or the built-in default).
 * It must be an https:// URL (plain http:// only for a loopback host) without credentials.
 * The gateway only ever talks to this one configured RPC: no request, record or page can change it,
 * and every RPC call refuses redirects.
 */
export function validateSequencerUrl(raw) {
  const s = String(raw ?? "").trim();
  if (!s || s.length > 2048 || /[\x00-\x20\x7f]/.test(s)) {
    throw new Error(`LNS_SEQUENCER_URL is invalid: ${JSON.stringify(raw)}`);
  }
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error(`LNS_SEQUENCER_URL must be a valid URL: ${JSON.stringify(raw)}`);
  }
  const loopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  if (!(u.protocol === "https:" || (u.protocol === "http:" && loopback))) {
    throw new Error(`LNS_SEQUENCER_URL must be https:// (http:// only on loopback): ${JSON.stringify(raw)}`);
  }
  if (u.username || u.password || u.hash) {
    throw new Error(`LNS_SEQUENCER_URL must not contain credentials or a fragment: ${JSON.stringify(raw)}`);
  }
  return u.toString();
}

function parseIntSetting(name, raw, fallback, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return fallback;
  }
  const str = String(raw).trim();
  if (!/^-?\d+$/.test(str)) {
    throw new Error(`${name} must be an integer (got ${JSON.stringify(raw)})`);
  }
  const n = Number.parseInt(str, 10);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be between ${min} and ${max} (got ${n})`);
  }
  return n;
}

function parsePositiveNumber(name, raw, fallback, { min = 0.1, max = 1_000_000 } = {}) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return fallback;
  }
  const n = Number(String(raw).trim());
  if (!Number.isFinite(n) || n < min || n > max) {
    throw new Error(`${name} must be a number between ${min} and ${max} (got ${JSON.stringify(raw)})`);
  }
  return n;
}

/**
 * Loads and validates all gateway settings from `env` and optional programmatic `overrides`.
 */
export function loadGatewayConfig(env = process.env, overrides = {}) {
  const pick = (overrideKey, envKey, fallback) => {
    if (overrides && overrides[overrideKey] !== undefined) return overrides[overrideKey];
    if (env && env[envKey] !== undefined && String(env[envKey]).trim() !== "") return env[envKey];
    return fallback;
  };

  const domain = validateGatewayDomain(pick("domain", "GATEWAY_DOMAIN", DEFAULT_GATEWAY_DOMAIN));
  const defaultAbuseUrl = `https://${domain}/abuse`;
  const abuseUrl = validateAbuseUrl(pick("abuseUrl", "GATEWAY_ABUSE_URL", defaultAbuseUrl));

  const host = String(pick("host", "GATEWAY_HOST", "127.0.0.1")).trim();
  if (!host) throw new Error("GATEWAY_HOST must not be empty");

  const port = parseIntSetting("GATEWAY_PORT", pick("port", "GATEWAY_PORT", 8787), 8787, {
    min: 0,
    max: 65535,
  });

  let sequencer = String(pick("sequencer", "LNS_SEQUENCER_URL", DEFAULT_CONFIG.sequencer)).trim();
  if (!sequencer) throw new Error("LNS_SEQUENCER_URL must not be empty");
  // Programmatic overrides (tests, embedding code) are trusted; env/default values are validated.
  if (!(overrides && overrides.sequencer !== undefined)) {
    sequencer = validateSequencerUrl(sequencer);
  }

  const registry = String(pick("registry", "LNS_REGISTRY", DEFAULT_CONFIG.registry)).trim();
  if (!registry) throw new Error("LNS_REGISTRY must not be empty");

  const rawStorageApi = String(pick("storageApi", "LOGOS_STORAGE_API", DEFAULT_CONFIG.storageApi || "")).trim();
  const storageApi = normalizeStorageApiUrl(rawStorageApi);

  const maxInlineBytes = parseIntSetting(
    "GATEWAY_MAX_INLINE",
    pick("maxInlineBytes", "GATEWAY_MAX_INLINE", DEFAULT_MAX_INLINE_BYTES),
    DEFAULT_MAX_INLINE_BYTES,
    { min: 1024, max: 512 * 1024 * 1024 },
  );
  const maxDownloadBytes = parseIntSetting(
    "GATEWAY_MAX_DOWNLOAD",
    pick("maxDownloadBytes", "GATEWAY_MAX_DOWNLOAD", DEFAULT_MAX_DOWNLOAD_BYTES),
    DEFAULT_MAX_DOWNLOAD_BYTES,
    { min: 1024, max: 1024 * 1024 * 1024 },
  );

  const blocklistPath = String(pick("blocklistPath", "GATEWAY_BLOCKLIST", "")).trim();
  const knownNamesPath = String(pick("knownNamesPath", "GATEWAY_KNOWN_NAMES_FILE", "")).trim();

  const cfZoneId = String(pick("cfZoneId", "GATEWAY_CF_ZONE", "")).trim();
  if (cfZoneId && !/^[A-Za-z0-9_-]{8,128}$/.test(cfZoneId)) {
    throw new Error(`GATEWAY_CF_ZONE has invalid format: ${JSON.stringify(cfZoneId)}`);
  }
  const cfTokenFile = String(pick("cfTokenFile", "GATEWAY_CF_TOKEN_FILE", "")).trim();
  const adminTokenFile = String(pick("adminTokenFile", "GATEWAY_ADMIN_TOKEN_FILE", "")).trim();

  // Keep at least one libuv threadpool worker free for fs/dns (default Node UV_THREADPOOL_SIZE is 4).
  const rawUvPool = Number.parseInt(String((env && env.UV_THREADPOOL_SIZE) ?? ""), 10);
  const uvThreadpoolSize = Number.isInteger(rawUvPool) && rawUvPool >= 4 ? Math.min(rawUvPool, 1024) : 4;
  const maxArgon2Concurrency = Math.min(16, Math.max(1, uvThreadpoolSize - 1));
  const argon2Concurrency = parseIntSetting(
    "GATEWAY_ARGON2_CONCURRENCY",
    pick("argon2Concurrency", "GATEWAY_ARGON2_CONCURRENCY", 2),
    2,
    { min: 1, max: maxArgon2Concurrency },
  );
  const argon2QueueMax = parseIntSetting(
    "GATEWAY_ARGON2_QUEUE",
    pick("argon2QueueMax", "GATEWAY_ARGON2_QUEUE", 16),
    16,
    { min: 0, max: 256 },
  );
  const unknownRpcRate = parsePositiveNumber(
    "GATEWAY_UNKNOWN_RPC_RATE",
    pick("unknownRpcRate", "GATEWAY_UNKNOWN_RPC_RATE", 20),
    20,
    { min: 0.1, max: 10_000 },
  );
  const unknownRpcBurst = parseIntSetting(
    "GATEWAY_UNKNOWN_RPC_BURST",
    pick("unknownRpcBurst", "GATEWAY_UNKNOWN_RPC_BURST", Math.max(1, Math.ceil(unknownRpcRate))),
    Math.max(1, Math.ceil(unknownRpcRate)),
    { min: 1, max: 10_000 },
  );
  const negativeCacheMax = parseIntSetting(
    "GATEWAY_NEGATIVE_CACHE_MAX",
    pick("negativeCacheMax", "GATEWAY_NEGATIVE_CACHE_MAX", 50_000),
    50_000,
    { min: 1, max: 1_000_000 },
  );
  const negativeCacheTtlMs = parseIntSetting(
    "GATEWAY_NEGATIVE_CACHE_TTL_MS",
    pick("negativeCacheTtlMs", "GATEWAY_NEGATIVE_CACHE_TTL_MS", 300_000),
    300_000,
    { min: 1000, max: 86_400_000 },
  );
  const nameCacheTtlMs = parseIntSetting(
    "GATEWAY_NAME_CACHE_TTL_MS",
    pick("nameCacheTtlMs", "GATEWAY_NAME_CACHE_TTL_MS", 60_000),
    60_000,
    { min: 0, max: 86_400_000 },
  );
  const nameCacheStaleMs = parseIntSetting(
    "GATEWAY_NAME_CACHE_STALE_MS",
    pick("nameCacheStaleMs", "GATEWAY_NAME_CACHE_STALE_MS", 86_400_000),
    86_400_000,
    { min: 0, max: 7 * 86_400_000 },
  );
  const folderCacheMax = parseIntSetting(
    "GATEWAY_FOLDER_CACHE_MAX",
    pick("folderCacheMax", "GATEWAY_FOLDER_CACHE_MAX", 2000),
    2000,
    { min: 1, max: 100_000 },
  );
  const folderCacheMaxBytes = parseIntSetting(
    "GATEWAY_FOLDER_CACHE_MAX_BYTES",
    pick("folderCacheMaxBytes", "GATEWAY_FOLDER_CACHE_MAX_BYTES", 16 * 1024 * 1024),
    16 * 1024 * 1024,
    { min: 0, max: 512 * 1024 * 1024 },
  );
  const blobCacheMaxBytes = parseIntSetting(
    "GATEWAY_BLOB_CACHE_MAX_BYTES",
    pick("blobCacheMaxBytes", "GATEWAY_BLOB_CACHE_MAX_BYTES", 64 * 1024 * 1024),
    64 * 1024 * 1024,
    { min: 0, max: 2 * 1024 * 1024 * 1024 },
  );
  const renderCacheMaxBytes = parseIntSetting(
    "GATEWAY_RENDER_CACHE_MAX_BYTES",
    pick("renderCacheMaxBytes", "GATEWAY_RENDER_CACHE_MAX_BYTES", 32 * 1024 * 1024),
    32 * 1024 * 1024,
    { min: 0, max: 512 * 1024 * 1024 },
  );
  const renderCacheMaxEntries = parseIntSetting(
    "GATEWAY_RENDER_CACHE_MAX_ENTRIES",
    pick("renderCacheMaxEntries", "GATEWAY_RENDER_CACHE_MAX_ENTRIES", 4096),
    4096,
    { min: 1, max: 1_000_000 },
  );
  const deriveCacheMax = parseIntSetting(
    "GATEWAY_DERIVE_CACHE_MAX",
    pick("deriveCacheMax", "GATEWAY_DERIVE_CACHE_MAX", 4096),
    4096,
    { min: 1, max: 200_000 },
  );
  const rpcTimeoutMs = parseIntSetting(
    "GATEWAY_RPC_TIMEOUT_MS",
    pick("rpcTimeoutMs", "GATEWAY_RPC_TIMEOUT_MS", 5000),
    5000,
    { min: 100, max: 60_000 },
  );
  const storageLocalTimeoutMs = parseIntSetting(
    "GATEWAY_STORAGE_LOCAL_TIMEOUT_MS",
    pick("storageLocalTimeoutMs", "GATEWAY_STORAGE_LOCAL_TIMEOUT_MS", 2000),
    2000,
    { min: 100, max: 60_000 },
  );
  const storageNetworkTimeoutMs = parseIntSetting(
    "GATEWAY_STORAGE_NETWORK_TIMEOUT_MS",
    pick("storageNetworkTimeoutMs", "GATEWAY_STORAGE_NETWORK_TIMEOUT_MS", 10_000),
    10_000,
    { min: 100, max: 120_000 },
  );
  const graceWindowMs = parseIntSetting(
    "GATEWAY_GRACE_WINDOW_MS",
    pick("graceWindowMs", "GATEWAY_GRACE_WINDOW_MS", 600_000),
    600_000,
    { min: 0, max: 86_400_000 },
  );

  const storageConcurrency = parseIntSetting(
    "GATEWAY_STORAGE_CONCURRENCY",
    pick("storageConcurrency", "GATEWAY_STORAGE_CONCURRENCY", 8),
    8,
    { min: 1, max: 256 },
  );
  const storageConcurrencyPerSite = parseIntSetting(
    "GATEWAY_STORAGE_CONCURRENCY_PER_SITE",
    pick("storageConcurrencyPerSite", "GATEWAY_STORAGE_CONCURRENCY_PER_SITE", 2),
    2,
    { min: 1, max: 256 },
  );
  const storageQueueMax = parseIntSetting(
    "GATEWAY_STORAGE_QUEUE",
    pick("storageQueueMax", "GATEWAY_STORAGE_QUEUE", 256),
    256,
    { min: 0, max: 4096 },
  );
  const storageQueuePerSite = parseIntSetting(
    "GATEWAY_STORAGE_QUEUE_PER_SITE",
    pick("storageQueuePerSite", "GATEWAY_STORAGE_QUEUE_PER_SITE", 16),
    16,
    { min: 0, max: 4096 },
  );
  const requestTimeoutMs = parseIntSetting(
    "GATEWAY_REQUEST_TIMEOUT_MS",
    pick("requestTimeoutMs", "GATEWAY_REQUEST_TIMEOUT_MS", 30_000),
    30_000,
    { min: 100, max: 600_000 },
  );
  const storageCooldownMs = parseIntSetting(
    "GATEWAY_STORAGE_COOLDOWN_MS",
    pick("storageCooldownMs", "GATEWAY_STORAGE_COOLDOWN_MS", 30_000),
    30_000,
    { min: 0, max: 3_600_000 },
  );
  const maxConnections = parseIntSetting(
    "GATEWAY_MAX_CONNECTIONS",
    pick("maxConnections", "GATEWAY_MAX_CONNECTIONS", 256),
    256,
    { min: 1, max: 100_000 },
  );

  return Object.freeze({
    domain,
    abuseUrl,
    host,
    port,
    sequencer,
    registry,
    storageApi,
    maxInlineBytes,
    maxDownloadBytes,
    blocklistPath,
    knownNamesPath,
    cfZoneId,
    cfTokenFile,
    adminTokenFile,
    argon2Concurrency,
    argon2QueueMax,
    unknownRpcRate,
    unknownRpcBurst,
    negativeCacheMax,
    negativeCacheTtlMs,
    nameCacheTtlMs,
    nameCacheStaleMs,
    folderCacheMax,
    folderCacheMaxBytes,
    blobCacheMaxBytes,
    renderCacheMaxBytes,
    renderCacheMaxEntries,
    deriveCacheMax,
    rpcTimeoutMs,
    storageLocalTimeoutMs,
    storageNetworkTimeoutMs,
    graceWindowMs,
    storageConcurrency,
    storageConcurrencyPerSite,
    storageQueueMax,
    storageQueuePerSite,
    requestTimeoutMs,
    storageCooldownMs,
    maxConnections,
  });
}
