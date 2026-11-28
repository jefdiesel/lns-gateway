// Cloudflare cache purge hook for one LNS subdomain host after publish.
// Uses Cloudflare's free exact-URL (`files`) purge endpoint (max 30 URLs per call).
// Reads the API token from `GATEWAY_CF_TOKEN_FILE` and NEVER logs or returns it.
// Complete no-op when `GATEWAY_CF_ZONE` or `GATEWAY_CF_TOKEN_FILE` is unset.

import { readFile } from "node:fs/promises";
import { canonicalizePathString, isValidName, nameToGatewaySubdomain, readJsonCapped } from "./derive.mjs";
import { DEFAULT_GATEWAY_DOMAIN, validateGatewayDomain, validateSequencerUrl } from "./gateway-config.mjs";

export const CLOUDFLARE_PURGE_BATCH_SIZE = 30;
export const MAX_PURGE_RESPONSE_BYTES = 64 * 1024;
const DEFAULT_CF_API_BASE = "https://api.cloudflare.com/client/v4";

function scrubSecret(text, secret) {
  const s = String(text ?? "");
  if (!secret) return s;
  return s.split(secret).join("[redacted]");
}

/**
 * Builds deduplicated exact HTTPS URLs to purge for `<name>.<domain>`.
 * Always includes the root URL (`https://<name>.<domain>/`).
 */
export function buildPurgeUrls(name, domain, paths = ["/"]) {
  const cleanName = String(name ?? "").trim().toLowerCase();
  if (!isValidName(cleanName)) {
    throw new Error(`Invalid LNS name for cache purge: ${name}`);
  }
  const cleanDomain = validateGatewayDomain(domain);
  const origin = `https://${nameToGatewaySubdomain(cleanName)}.${cleanDomain}`;
  const urls = new Set([`${origin}/`]);

  for (const rawPath of Array.isArray(paths) ? paths : ["/"]) {
    if (typeof rawPath !== "string") continue;
    let p = rawPath.split(/[?#]/)[0].trim();
    if (!p) continue;
    if (!p.startsWith("/")) p = `/${p}`;
    p = canonicalizePathString(p);
    urls.add(`${origin}${p}`);
    if (p === "/index.html") {
      urls.add(`${origin}/`);
    } else if (p.endsWith("/index.html")) {
      urls.add(`${origin}${p.slice(0, -("index.html".length))}`);
      const dirNoSlash = p.slice(0, -("/index.html".length));
      if (dirNoSlash) urls.add(`${origin}${dirNoSlash}`);
    } else if (p.length > 1 && p.endsWith("/")) {
      urls.add(`${origin}${p.slice(0, -1)}`);
    }
  }

  return Array.from(urls);
}

/**
 * Invalidates the gateway origin's in-memory `siteCache` for `name` via the loopback admin endpoint
 * (`POST <originUrl>/_admin/invalidate`) before purging Cloudflare, preventing stale re-caching.
 * Complete no-op when `originUrl` or `adminTokenFile` is unset.
 */
export async function invalidateOriginCache(
  name,
  {
    originUrl = process.env.GATEWAY_ORIGIN_URL || "",
    adminTokenFile = process.env.GATEWAY_ADMIN_TOKEN_FILE || "",
    fetchImpl = fetch,
    timeoutMs = 5_000,
  } = {},
) {
  const cleanOriginRaw = String(originUrl ?? "").trim();
  const cleanTokenFile = String(adminTokenFile ?? "").trim();
  if (!cleanOriginRaw || !cleanTokenFile) {
    return { ok: true, skipped: true, reason: "not_configured" };
  }

  const cleanName = String(name ?? "").trim().toLowerCase();
  if (cleanName !== "*" && !isValidName(cleanName)) {
    return { ok: false, skipped: false, reason: "invalid_name", error: `Invalid LNS name: ${name}` };
  }

  let cleanOrigin;
  try {
    cleanOrigin = validateSequencerUrl(cleanOriginRaw).replace(/\/+$/, "");
  } catch (err) {
    return { ok: false, skipped: false, reason: "invalid_origin", error: err.message };
  }

  let token = "";
  try {
    token = (await readFile(cleanTokenFile, "utf-8")).trim();
  } catch (err) {
    return {
      ok: false,
      skipped: false,
      reason: "token_read_error",
      error: `Could not read gateway admin token file (${err.code || "read error"})`,
    };
  }
  if (!token) {
    return { ok: true, skipped: true, reason: "empty_token" };
  }

  try {
    const res = await fetchImpl(`${cleanOrigin}/_admin/invalidate`, {
      method: "POST",
      redirect: "error",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: cleanName }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {});
      return {
        ok: false,
        skipped: false,
        reason: "http_error",
        error: `Origin cache invalidation returned HTTP ${res.status}`,
      };
    }
    await readJsonCapped(res, MAX_PURGE_RESPONSE_BYTES, "origin invalidate response").catch(() => null);
    return { ok: true, skipped: false, reason: null };
  } catch (err) {
    return {
      ok: false,
      skipped: false,
      reason: "network_error",
      error: scrubSecret(err?.message || "origin invalidation failed", token),
    };
  }
}

/**
 * Purges cached exact URLs for one LNS host (`https://<name>.<domain>`) from Cloudflare.
 * When `originUrl` and `adminTokenFile` are configured, invalidates the origin's `siteCache` FIRST
 * so subsequent requests do not immediately re-cache stale content at Cloudflare.
 * - No-op returning `{ ok: true, skipped: true }` when `zoneId` or `tokenFile` (and origin) are unset.
 * - Reads the Bearer token from `tokenFile`; NEVER logs, prints, or returns the token.
 */
export async function purgeGatewayHost(
  name,
  {
    paths = ["/"],
    zoneId = process.env.GATEWAY_CF_ZONE || "",
    tokenFile = process.env.GATEWAY_CF_TOKEN_FILE || "",
    domain = process.env.GATEWAY_DOMAIN || DEFAULT_GATEWAY_DOMAIN,
    originUrl = process.env.GATEWAY_ORIGIN_URL || "",
    adminTokenFile = process.env.GATEWAY_ADMIN_TOKEN_FILE || "",
    fetchImpl = fetch,
    timeoutMs = 10_000,
    apiBase = DEFAULT_CF_API_BASE,
  } = {},
) {
  const cleanZone = String(zoneId ?? "").trim();
  const cleanTokenFile = String(tokenFile ?? "").trim();
  const hasCf = Boolean(cleanZone && cleanTokenFile);
  const hasOrigin = Boolean(String(originUrl ?? "").trim() && String(adminTokenFile ?? "").trim());

  if (!hasCf && !hasOrigin) {
    return {
      ok: true,
      skipped: true,
      reason: "not_configured",
      host: null,
      purgedUrls: [],
      batches: 0,
      originInvalidated: false,
    };
  }

  const cleanName = String(name ?? "").trim().toLowerCase();
  if (!isValidName(cleanName)) {
    return {
      ok: false,
      skipped: false,
      reason: "invalid_name",
      host: null,
      purgedUrls: [],
      batches: 0,
      originInvalidated: false,
      error: `Invalid LNS name: ${name}`,
    };
  }

  let originInvalidated = false;
  let originError = null;
  if (hasOrigin) {
    const origRes = await invalidateOriginCache(cleanName, {
      originUrl,
      adminTokenFile,
      fetchImpl,
      timeoutMs: Math.min(timeoutMs, 5_000),
    });
    originInvalidated = Boolean(origRes.ok && !origRes.skipped);
    if (!origRes.ok) {
      originError = origRes.error || "origin invalidation failed";
    }
  }

  if (!hasCf) {
    return {
      ok: !originError,
      skipped: !originInvalidated && !originError,
      reason: originError ? "origin_error" : "not_configured",
      host: null,
      purgedUrls: [],
      batches: 0,
      originInvalidated,
      ...(originError ? { originError, error: originError } : {}),
    };
  }

  let cleanDomain;
  try {
    cleanDomain = validateGatewayDomain(domain);
  } catch (err) {
    return {
      ok: false,
      skipped: false,
      reason: "invalid_domain",
      host: null,
      purgedUrls: [],
      batches: 0,
      originInvalidated,
      ...(originError ? { originError } : {}),
      error: err.message,
    };
  }

  const host = `${nameToGatewaySubdomain(cleanName)}.${cleanDomain}`;
  let token = "";
  try {
    token = (await readFile(cleanTokenFile, "utf-8")).trim();
  } catch (err) {
    return {
      ok: false,
      skipped: false,
      reason: "token_read_error",
      host,
      purgedUrls: [],
      batches: 0,
      originInvalidated,
      ...(originError ? { originError } : {}),
      error: `Could not read Cloudflare token file (${err.code || "read error"})`,
    };
  }

  if (!token) {
    return {
      ok: true,
      skipped: !originInvalidated,
      reason: "empty_token",
      host,
      purgedUrls: [],
      batches: 0,
      originInvalidated,
      ...(originError ? { originError } : {}),
    };
  }

  const urls = buildPurgeUrls(cleanName, cleanDomain, paths);
  const endpoint = `${String(apiBase).replace(/\/+$/, "")}/zones/${encodeURIComponent(cleanZone)}/purge_cache`;
  let batches = 0;

  try {
    for (let i = 0; i < urls.length; i += CLOUDFLARE_PURGE_BATCH_SIZE) {
      const batch = urls.slice(i, i + CLOUDFLARE_PURGE_BATCH_SIZE);
      const res = await fetchImpl(endpoint, {
        method: "POST",
        // A redirect would re-send the Bearer token to another host; refuse it.
        redirect: "error",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ files: batch }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        await res.body?.cancel?.().catch(() => {});
        return {
          ok: false,
          skipped: false,
          reason: "http_error",
          host,
          purgedUrls: urls.slice(0, i),
          batches,
          originInvalidated,
          ...(originError ? { originError } : {}),
          error: `Cloudflare purge API returned HTTP ${res.status}`,
        };
      }
      let data = null;
      try {
        data = await readJsonCapped(res, MAX_PURGE_RESPONSE_BYTES, "Cloudflare purge response");
      } catch {
        data = null;
      }
      if (data && data.success === false) {
        const firstErr = Array.isArray(data.errors) && data.errors[0]?.message
          ? scrubSecret(data.errors[0].message, token)
          : "Cloudflare purge rejected request";
        return {
          ok: false,
          skipped: false,
          reason: "api_error",
          host,
          purgedUrls: urls.slice(0, i),
          batches,
          originInvalidated,
          ...(originError ? { originError } : {}),
          error: firstErr,
        };
      }
      batches += 1;
    }
    return {
      ok: true,
      skipped: false,
      reason: null,
      host,
      purgedUrls: urls,
      batches,
      originInvalidated,
      ...(originError ? { originError } : {}),
    };
  } catch (err) {
    return {
      ok: false,
      skipped: false,
      reason: "network_error",
      host,
      purgedUrls: [],
      batches,
      originInvalidated,
      ...(originError ? { originError } : {}),
      error: scrubSecret(err?.message || "purge request failed", token),
    };
  }
}
