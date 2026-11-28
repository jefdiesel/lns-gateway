// Reserved subdomain labels and Host header -> LNS name validation.
// Includes the plan's infrastructure/trust/auth/abuse labels plus every top-level
// path and host the main site uses today, and blocks Punycode (`xn--*`).

import { gatewaySubdomainToName } from "./derive.mjs";
import { validateGatewayDomain } from "./gateway-config.mjs";

const PLAN_INFRA_LABELS = [
  "www",
  "mail",
  "smtp",
  "imap",
  "pop",
  "mx",
  "ns",
  "ns1",
  "ns2",
  "dns",
  "ftp",
  "cdn",
  "static",
  "assets",
  "media",
  "proxy",
  "gateway",
  "gw",
  "tunnel",
  "origin",
  "edge",
  "cache",
  "api",
  "rpc",
  "ws",
  "status",
  "health",
  "metrics",
  "admin",
  "root",
  "system",
  "internal",
  "localhost",
  "autoconfig",
  "autodiscover",
  "wpad",
  "mta-sts",
  "bimi",
];

const PLAN_TRUST_AUTH_ABUSE_LABELS = [
  "abuse",
  "report",
  "legal",
  "dmca",
  "terms",
  "privacy",
  "security",
  "trust",
  "safety",
  "help",
  "support",
  "contact",
  "billing",
  "login",
  "signin",
  "auth",
  "oauth",
  "sso",
  "account",
  "verify",
  "official",
];

// Words phishing pages use to look official under nameswallet.app (re-check 2026-11-27, #8).
// None had a site when reserved (all 404 on 2026-11-27).
const PHISHING_LURE_LABELS = [
  "claim",
  "claims",
  "airdrop",
  "airdrops",
  "giveaway",
  "reward",
  "rewards",
  "bonus",
  "refund",
  "refunds",
  "download",
  "downloads",
  "recovery",
  "recover",
  "restore",
  "backup",
  "seed",
  "seedphrase",
  "unlock",
  "validate",
  "validation",
  "verification",
  "migrate",
  "migration",
  "sync",
  "connect",
  "walletconnect",
  "kyc",
  "presale",
  "whitelist",
  "allowlist",
  "update",
  "updates",
  "release",
  "releases",
  "storage",
  "files",
  "staging",
  "docs",
  "blog",
  "beta",
];

// Only `lez` (the chain RPC host) is reserved from the main site's words: every other one
// (wallet, explorer, bridge, registry, browser, ...) is locked in LNS (admin-only) or held by the
// site's owner, so no stranger can put a page at it, and the owner's own site may show there.
const MAIN_SITE_AND_HOST_LABELS = [
  "lez",
];

export const RESERVED_LABELS = new Set([
  ...PLAN_INFRA_LABELS,
  ...PLAN_TRUST_AUTH_ABUSE_LABELS,
  ...PHISHING_LURE_LABELS,
  ...MAIN_SITE_AND_HOST_LABELS,
]);

/**
 * Returns true if `rawLabel` is reserved or uses the Punycode IDN prefix (`xn--*`).
 */
export function isReservedLabel(rawLabel) {
  const label = String(rawLabel ?? "").trim().toLowerCase();
  if (!label) return true;
  if (label.startsWith("xn--")) return true;
  return RESERVED_LABELS.has(label);
}

/**
 * Parses an HTTP `Host` header against the configured `gatewayDomain`.
 *
 * Rejects:
 * - missing/malformed hosts, IP literals, control chars
 * - the apex domain itself (`<gatewayDomain>`)
 * - other domains
 * - multi-level subdomains (`a.b.<gatewayDomain>`)
 * - invalid LNS labels (>32 chars, non-[a-z0-9-], leading/trailing hyphen)
 * - Punycode (`xn--*`) and all reserved labels
 */
export function parseGatewayHost(hostHeader, gatewayDomain) {
  const domain = validateGatewayDomain(gatewayDomain);
  const raw = Array.isArray(hostHeader) ? hostHeader[0] : hostHeader;
  const trimmed = String(raw ?? "").trim();

  if (!trimmed || trimmed.length > 260) {
    return { ok: false, status: 404, reason: "invalid_host" };
  }
  if (/[\x00-\x20\x7f/\\?#@\[\]]/.test(trimmed)) {
    return { ok: false, status: 404, reason: "invalid_host" };
  }

  let hostname = trimmed;
  const colonIdx = hostname.indexOf(":");
  if (colonIdx !== -1) {
    if (hostname.indexOf(":", colonIdx + 1) !== -1) {
      return { ok: false, status: 404, reason: "invalid_host" };
    }
    const portStr = hostname.slice(colonIdx + 1);
    if (!/^[0-9]{1,5}$/.test(portStr)) {
      return { ok: false, status: 404, reason: "invalid_host" };
    }
    const portNum = Number.parseInt(portStr, 10);
    if (portNum < 1 || portNum > 65535) {
      return { ok: false, status: 404, reason: "invalid_host" };
    }
    hostname = hostname.slice(0, colonIdx);
  }

  hostname = hostname.toLowerCase();
  if (!hostname || hostname.startsWith(".") || hostname.endsWith(".")) {
    return { ok: false, status: 404, reason: "invalid_host" };
  }

  if (hostname === domain) {
    return { ok: false, status: 404, reason: "apex" };
  }

  const suffix = `.${domain}`;
  if (!hostname.endsWith(suffix)) {
    return { ok: false, status: 404, reason: "wrong_domain" };
  }

  const prefix = hostname.slice(0, hostname.length - suffix.length);
  if (!prefix) {
    return { ok: false, status: 404, reason: "invalid_host" };
  }
  if (prefix.includes(".")) {
    return { ok: false, status: 404, reason: "multi_level" };
  }
  if (prefix.startsWith("xn--")) {
    return { ok: false, status: 404, reason: "punycode" };
  }
  const parsed = gatewaySubdomainToName(prefix);
  if (!parsed) {
    return { ok: false, status: 404, reason: "invalid_label" };
  }
  if (parsed.isSubname) {
    // Subname `label--parent.<domain>` -> `label.parent`: check parent against reserved labels
    // (so `blog--alice` works even though `blog` is reserved as a top-level phishing lure).
    if (isReservedLabel(parsed.parent)) {
      return { ok: false, status: 404, reason: "reserved" };
    }
    return {
      ok: true,
      name: parsed.name,
      host: `${prefix}.${domain}`,
      subdomain: prefix,
      isSubname: true,
      label: parsed.label,
      parent: parsed.parent,
    };
  }
  if (isReservedLabel(parsed.name)) {
    return { ok: false, status: 404, reason: "reserved" };
  }

  return {
    ok: true,
    name: parsed.name,
    host: `${prefix}.${domain}`,
  };
}
