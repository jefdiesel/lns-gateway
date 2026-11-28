#!/usr/bin/env node
// Static, zero-JavaScript LNS sites directory generator for `sites.<GATEWAY_DOMAIN>` (e.g. sites.nameswallet.app) / `lns://sites`.
// Reads `SiteDirHeader` and `SiteBucket(0..15, page)` directly from the LEZ v0.4.0 JSON-RPC,
// verifies every claimed name with Argon2id (spoof-proof), checks live records to honour
// `discover=off` and `gateway=off` and skip blocked/no-site names, and writes a clean static
// HTML page with zero JavaScript and zero per-request server cost (designed to run from cron).
// Zero npm dependencies, Node 24+ built-ins only.

import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { Blocklist } from "./blocklist.mjs";
import {
  DEFAULT_CONFIG,
  GRACE_MS,
  SITE_BUCKETS,
  decodeSiteBucket,
  decodeSiteDirHeader,
  deriveName,
  isValidLabel,
  nameToGatewaySubdomain,
  priceTierForLen,
  readActorState,
  resolveNameWithDerived,
  resolveOnChainPageWithDerived,
  siteBucketAddress,
  siteDirHeaderAddress,
  tieredId,
} from "./derive.mjs";
import { DEFAULT_GATEWAY_DOMAIN, validateGatewayDomain } from "./gateway-config.mjs";
import { escapeHtml } from "./sanitize.mjs";

const toHex = (bytes) => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");

const CONTROL_AND_BIDI_RE = /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

/** Strips ASCII/C1 controls and Unicode BiDi override/isolate characters from untrusted directory text. */
export function sanitizeDisplayText(text, maxChars = 64) {
  return String(text ?? "").replace(CONTROL_AND_BIDI_RE, "").trim().slice(0, maxChars);
}

/**
 * Reads `SiteDirHeader` + `SiteBucket(0..15, page)` from the LEZ RPC, verifies every entry's
 * name against its on-chain `slot_id` with Argon2id (spoof-proof), filters out blocked names,
 * and (when `checkLiveRecord` is true) checks live records to drop `discover=off`, `gateway=off`,
 * past-grace, or no-site entries.
 */
export async function collectDirectorySites({
  rpc = DEFAULT_CONFIG.sequencer,
  registry = DEFAULT_CONFIG.registry,
  gatewayDomain = DEFAULT_GATEWAY_DOMAIN,
  now = Date.now(),
  fetchImpl = fetch,
  timeoutMs = 5000,
  blocklist = null,
  deriveFn = deriveName,
  checkLiveRecord = true,
  respectGatewayOff = true,
} = {}) {
  const cleanDomain = validateGatewayDomain(gatewayDomain);
  const headerBytes = await readActorState(rpc, registry, siteDirHeaderAddress(registry), fetchImpl, { timeoutMs });
  if (headerBytes.length === 0) {
    return { totalListed: 0, sites: [] };
  }
  const header = decodeSiteDirHeader(headerBytes);

  const bucketReads = [];
  for (let bucket = 0; bucket < SITE_BUCKETS; bucket += 1) {
    const maxPage = header.activePage[bucket] ?? 0;
    for (let page = 0; page <= maxPage; page += 1) {
      bucketReads.push({ bucket, page });
    }
  }

  const rawEntries = [];
  for (const { bucket, page } of bucketReads) {
    const bytes = await readActorState(rpc, registry, siteBucketAddress(registry, bucket, page), fetchImpl, { timeoutMs });
    if (bytes.length === 0) continue;
    try {
      rawEntries.push(...decodeSiteBucket(bytes).entries);
    } catch {
      // ignore damaged bucket
    }
  }

  // Deduplicate by slot id (keeping latest updatedAt) and drop past-grace entries.
  const byId = new Map();
  for (const entry of rawEntries) {
    if (!isValidLabel(entry.name)) continue;
    const permanent = entry.nameExpires >= Number.MAX_SAFE_INTEGER;
    if (!permanent && now >= entry.nameExpires + GRACE_MS) continue;
    const prev = byId.get(entry.id);
    if (!prev || entry.updatedAt > prev.updatedAt) byId.set(entry.id, entry);
  }

  const sites = [];
  for (const entry of byId.values()) {
    if (blocklist && blocklist.isNameBlocked(entry.name).blocked) continue;

    // Mandatory spoof check: verify Argon2id(entry.name) -> tieredId matches entry.id.
    const derived = await deriveFn(entry.name);
    const slotId =
      derived.slotId instanceof Uint8Array && derived.slotId.length === 32
        ? derived.slotId
        : tieredId(derived.id, priceTierForLen(entry.name.length));
    if (toHex(slotId) !== entry.id.toLowerCase()) continue;

    if (checkLiveRecord) {
      const live = await resolveNameWithDerived(rpc, registry, entry.name, { ...derived, slotId }, { now, fetchImpl, timeoutMs });
      if (!live) continue;
      const texts = live.texts || {};
      if (String(texts.discover || "").trim().toLowerCase() === "off") continue;
      if (respectGatewayOff && String(texts.gateway || "").trim().toLowerCase() === "off") continue;
      let hasSite = Boolean(live.cid);
      if (!hasSite) {
        const page = await resolveOnChainPageWithDerived(rpc, registry, entry.name, { ...derived, slotId }, { now, fetchImpl, timeoutMs });
        hasSite = Boolean(page && page.body && page.body.length > 0);
      }
      if (!hasSite) continue;
    }

    const title = sanitizeDisplayText(entry.title) || entry.name;
    sites.push({
      id: entry.id,
      name: entry.name,
      title,
      updatedAt: entry.updatedAt,
      expires: entry.nameExpires >= Number.MAX_SAFE_INTEGER ? null : entry.nameExpires,
      gatewayUrl: `https://${nameToGatewaySubdomain(entry.name)}.${cleanDomain}/`,
      lnsUrl: `lns://${entry.name}`,
    });
  }

  sites.sort((a, b) => (b.updatedAt - a.updatedAt) || a.name.localeCompare(b.name));
  return { totalListed: header.totalListed, sites };
}

function formatUtcDate(ms) {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  return new Date(ms).toISOString().slice(0, 10);
}

/**
 * Renders the static, zero-JavaScript HTML directory page for `sites.<GATEWAY_DOMAIN>` and `lns://sites`.
 */
export function renderSitesDirectoryHtml({
  sites = [],
  gatewayDomain = DEFAULT_GATEWAY_DOMAIN,
  generatedAt = Date.now(),
  abuseUrl = "",
} = {}) {
  const cleanDomain = validateGatewayDomain(gatewayDomain);
  const updatedStr = formatUtcDate(generatedAt);
  const rows =
    sites.length === 0
      ? `<p class="empty">No sites are listed in the directory yet.</p>`
      : `<ul class="sites">\n${sites
          .map((site) => {
            const safeTitle = escapeHtml(sanitizeDisplayText(site.title) || site.name);
            const safeName = escapeHtml(site.name);
            const safeUrl = escapeHtml(site.gatewayUrl || `https://${nameToGatewaySubdomain(site.name)}.${cleanDomain}/`);
            const safeLns = escapeHtml(site.lnsUrl || `lns://${site.name}`);
            const updated = site.updatedAt ? ` · Updated ${escapeHtml(formatUtcDate(site.updatedAt))}` : "";
            const report = abuseUrl
              ? ` · <a class="report" href="${escapeHtml(`${abuseUrl}${abuseUrl.includes("?") ? "&" : "?"}name=${encodeURIComponent(site.name)}`)}" rel="noopener noreferrer">Report</a>`
              : "";
            return (
              `  <li class="site">` +
              `<a class="site-link" href="${safeUrl}" rel="noopener noreferrer">${safeTitle}</a>` +
              `<span class="meta"><code>${safeLns}</code>${updated}${report}</span>` +
              `</li>`
            );
          })
          .join("\n")}\n</ul>`;

  const countText = `${sites.length} site${sites.length === 1 ? "" : "s"}`;
  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="referrer" content="no-referrer">',
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; base-uri 'none'">`,
    "<title>LNS Sites Directory</title>",
    "<style>",
    ":root{color-scheme:dark light;--bg:#171717;--raised:#242424;--fg:#e8e8e8;--muted:#a4a4a4;--line:#363636;--accent:#e0a030}",
    "@media(prefers-color-scheme:light){:root{--bg:#fbfaf7;--raised:#f2efe8;--fg:#1b1a17;--muted:#5d5a52;--line:#ded8cc;--accent:#c8460f}}",
    "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 ui-sans-serif,system-ui,-apple-system,sans-serif}",
    "main{max-width:44rem;margin:0 auto;padding:32px 16px 64px}h1{margin:0 0 6px;font-size:1.7rem}",
    ".lead,.foot,.empty{color:var(--muted)}.sites{list-style:none;margin:24px 0;padding:0;display:grid;gap:10px}",
    ".site{background:var(--raised);border:1px solid var(--line);border-radius:10px;padding:12px 14px}",
    ".site-link{display:block;font-weight:700;font-size:1.05rem;color:var(--accent);text-decoration:none;overflow-wrap:anywhere}",
    ".site-link:hover{text-decoration:underline}.meta{display:block;margin-top:4px;font-size:.86rem;color:var(--muted);overflow-wrap:anywhere}",
    "code{font:.9em ui-monospace,SFMono-Regular,Menlo,monospace}.report{color:var(--muted)}",
    "</style>",
    "</head>",
    "<body>",
    "<main>",
    "<h1>LNS Sites</h1>",
    `<p class="lead">Public sites listed in the on-chain LNS registry (${escapeHtml(countText)}). Static page with no scripts.</p>`,
    rows,
    `<p class="foot">Generated ${escapeHtml(updatedStr)} from on-chain <code>SiteBucket</code> records. Site owners can opt out by setting <code>discover=off</code> or publishing with <code>--no-discover</code>.</p>`,
    "</main>",
    "</body>",
    "</html>",
    "",
  ].join("\n");
}

/**
 * Generates and atomically writes the static directory HTML to `outPath` (either an `.html` file
 * or a directory, in which case `<outPath>/index.html` is written). Idempotent for cron runs.
 */
export async function writeSitesDirectory({
  outPath,
  rpc = DEFAULT_CONFIG.sequencer,
  registry = DEFAULT_CONFIG.registry,
  gatewayDomain = DEFAULT_GATEWAY_DOMAIN,
  blocklistPath = "",
  abuseUrl = "",
  now = Date.now(),
  fetchImpl = fetch,
  deriveFn = deriveName,
  checkLiveRecord = true,
  respectGatewayOff = true,
} = {}) {
  if (!outPath) throw new Error("outPath is required");
  let blocklist = null;
  if (blocklistPath) {
    blocklist = new Blocklist(blocklistPath, { now: () => now });
    await blocklist.reload();
  }
  const { totalListed, sites } = await collectDirectorySites({
    rpc,
    registry,
    gatewayDomain,
    now,
    fetchImpl,
    blocklist,
    deriveFn,
    checkLiveRecord,
    respectGatewayOff,
  });
  const html = renderSitesDirectoryHtml({ sites, gatewayDomain, generatedAt: now, abuseUrl });
  const targetFile = outPath.endsWith(".html") || outPath.endsWith(".htm")
    ? resolve(outPath)
    : join(resolve(outPath), "index.html");
  await mkdir(dirname(targetFile), { recursive: true });
  let unchanged = false;
  try {
    const prev = await readFile(targetFile, "utf-8");
    unchanged = prev === html;
  } catch {
    unchanged = false;
  }
  if (!unchanged) {
    const tmp = `${targetFile}.tmp.${process.pid}.${Date.now()}`;
    try {
      await writeFile(tmp, html, "utf-8");
      await rename(tmp, targetFile);
    } catch (err) {
      await unlink(tmp).catch(() => {});
      throw err;
    }
  }
  return { ok: true, file: targetFile, count: sites.length, totalListed, unchanged, sites };
}

function parseArgs(argv) {
  const opts = {
    outPath: "",
    rpc: process.env.LNS_SEQUENCER_URL || DEFAULT_CONFIG.sequencer,
    registry: process.env.LNS_REGISTRY || DEFAULT_CONFIG.registry,
    gatewayDomain: process.env.GATEWAY_DOMAIN || DEFAULT_GATEWAY_DOMAIN,
    blocklistPath: process.env.GATEWAY_BLOCKLIST_PATH || "",
    abuseUrl: process.env.GATEWAY_ABUSE_URL || "",
    checkLiveRecord: true,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--out" && argv[i + 1]) { opts.outPath = argv[++i]; }
    else if (a === "--rpc" && argv[i + 1]) { opts.rpc = argv[++i]; }
    else if (a === "--registry" && argv[i + 1]) { opts.registry = argv[++i]; }
    else if (a === "--domain" && argv[i + 1]) { opts.gatewayDomain = argv[++i]; }
    else if (a === "--blocklist" && argv[i + 1]) { opts.blocklistPath = argv[++i]; }
    else if (a === "--abuse-url" && argv[i + 1]) { opts.abuseUrl = argv[++i]; }
    else if (a === "--no-live-check") { opts.checkLiveRecord = false; }
    else if (a === "-h" || a === "--help") { opts.help = true; }
    else if (!a.startsWith("--") && !opts.outPath) { opts.outPath = a; }
    else { throw new Error(`Unknown argument: ${a}`); }
  }
  return opts;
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
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.outPath) {
    console.log("Usage: node sites-directory.mjs --out <dir-or-index.html> [--rpc <url>] [--registry <id>] [--domain <domain>] [--blocklist <path>] [--abuse-url <url>]");
    process.exit(opts.help ? 0 : 1);
  }
  const res = await writeSitesDirectory(opts);
  console.log(`Wrote ${res.file} (${res.count} site(s), ${res.unchanged ? "unchanged" : "updated"}).`);
}
