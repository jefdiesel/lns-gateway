#!/usr/bin/env node
// Single publish for https:// and lns:// (`lns publish`).
// Reads `lns.json` at the site repo root and runs:
//   1. Check (folder, valid lns-links/1 names, size limits, browser-stripped/refused warnings)
//   2. LNS upload (reuses `publishSite` in ./publish.mjs; incremental diff; honours `exclude`)
//   3. Proof (`<folder>/.well-known/lns.json` for https only; kept, never in LNS tree)
//   4. https (`https.command` in repo root with LNS_ROOT_CID & LNS_ROOT_SHA256)
//   5. Sign (user's `names` CLI; shows command + expected fee; asks confirmation unless --yes)
//   6. Verify (fetches `<https.url>/.well-known/lns.json` + one page and resolves name on chain)
// Zero npm dependencies, Node 24+.

import { spawn } from "node:child_process";
import { mkdir, readdir, readFile, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, extname, isAbsolute, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline/promises";

import {
  DEFAULT_CONFIG,
  isValidCid,
  isValidName,
  normalizeName,
  resolveName,
} from "./derive.mjs";
import {
  computeHeadCommitHex,
  computeHoldersFingerprint,
  DEFAULT_MAX_EPOCHS,
  deriveEpochKey,
  hexToBytes32,
  loadGateState,
  loadOrCreateGateSeed,
  normalizeGatePaths,
  saveGateState,
} from "./gate.mjs";
import { checkSiteAccessibility, formatA11yReport, offerAltFixes } from "./a11y-check.mjs";
import { readGateHolders } from "./gate-chain.mjs";
import {
  applyFaviconToSiteFolder,
  htmlHasScriptTag,
  resolveSiteIcon,
} from "./icon.mjs";
import {
  cmpCodePoint,
  isValidSegmentName,
  MAX_LINKS_DEPTH,
  MAX_LINKS_ENTRIES,
  MAX_LINKS_LIST_BYTES,
} from "./links.mjs";
import {
  compileExcludeMatcher,
  publishSite,
} from "./publish.mjs";
import { purgeGatewayHost } from "./purge.mjs";
import {
  MAX_FETCH_BYTES,
  normalizeStorageApiUrl,
  StorageClient,
} from "./storage.mjs";

export const PROOF_REL_PATH = ".well-known/lns.json";
export const EXPECTED_PROFILE_UPDATE_FEE = "~250,000 LEZ";
export const DEFAULT_MAX_SITE_FILES = 2000;
export const DEFAULT_MAX_SITE_BYTES = 200 * 1024 * 1024;
export const DEFAULT_MAX_FILE_BYTES = MAX_FETCH_BYTES; // 100 MiB

const MAX_SCAN_TEXT_BYTES = 5 * 1024 * 1024;

const REFUSED_ACTIVE_EXTENSIONS = new Set([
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

function parsePositiveInt(val, fallback) {
  if (val === undefined || val === null || val === "") return fallback;
  const n = Number(val);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

function shellQuoteArg(arg) {
  const s = String(arg);
  if (/^[A-Za-z0-9_./:=+-]+$/.test(s)) return s;
  return `"${s.replace(/["\\$`]/g, "\\$&")}"`;
}

export function formatNamesCliCommand(namesBin, args) {
  return [shellQuoteArg(namesBin), ...args.map(shellQuoteArg)].join(" ");
}

export function buildNamesProfileArgs(name, { rootCid, rootSha256, avatar = null, gate = null }) {
  const args = ["profile", name, "--cid", rootCid];
  if (rootSha256) {
    args.push("--set", `cid.sha256=${rootSha256}`);
  }
  args.push("--set", "cid.type=links");
  if (gate && gate.collection && Array.isArray(gate.paths) && gate.paths.length > 0) {
    args.push("--set", "gate=nft");
    args.push("--set", `gate.collection=${gate.collection}`);
    args.push("--set", `gate.paths=${gate.paths.join(",")}`);
  }
  if (avatar) {
    args.push("--avatar", avatar);
  }
  return args;
}

export function buildSetHeadCommitArgs({ collection, epoch, commit, nftProgram = null }) {
  const args = [
    "set-head-commit",
    "--collection",
    collection,
    "--epoch",
    String(epoch),
    "--commit",
    commit,
  ];
  if (nftProgram) {
    args.unshift("--program", nftProgram);
  }
  return args;
}

function isPathInsideDir(parentAbs, childAbs) {
  const rel = relative(parentAbs, childAbs);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

async function listFilesUnder(dirAbs, relPrefix, out) {
  let entries;
  try {
    entries = await readdir(dirAbs, { withFileTypes: true });
  } catch (err) {
    if (err.code === "ENOENT") return out;
    throw err;
  }
  for (const e of entries) {
    const rel = `${relPrefix}${e.name}`;
    if (e.isDirectory()) await listFilesUnder(join(dirAbs, e.name), `${rel}/`, out);
    else if (e.isFile()) out.push(rel);
  }
  return out;
}

/**
 * Fetches every members' file (and each gated folder URL) from the https host and reports any
 * that answers with the file's plain text. Used after `https.command`, so a gated site's https
 * copy is verified, not trusted. A 200 with other bytes (a notice page) is not a leak.
 */
export async function probeHttpsForGatedPlaintext(httpsUrl, folderAbs, gatePaths, { fetchImpl = fetch, timeoutMs = 10_000 } = {}) {
  const base = String(httpsUrl || "").replace(/\/+$/, "");
  const targets = [];
  for (const prefix of gatePaths) {
    const files = await listFilesUnder(join(folderAbs, ...prefix.split("/").filter(Boolean)), prefix, []);
    for (const rel of files) {
      const bytes = await readFile(join(folderAbs, ...rel.split("/")));
      const urls = [`${base}/${rel.split("/").map(encodeURIComponent).join("/")}`];
      if (/(^|\/)index\.html?$/i.test(rel)) urls.push(`${base}/${rel.replace(/index\.html?$/i, "")}`);
      for (const url of urls) targets.push({ url, bytes });
    }
  }
  const found = [];
  for (const { url, bytes } of targets) {
    let body;
    try {
      const res = await fetchImpl(url, { redirect: "follow", signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) continue;
      body = Buffer.from(await res.arrayBuffer());
    } catch {
      continue; // unreachable is not a leak
    }
    const head = bytes.subarray(0, Math.min(bytes.length, 256));
    if (body.equals(bytes) || (head.length >= 16 && body.includes(head))) found.push({ url });
  }
  return { checked: targets.length, found };
}

/**
 * Loads and validates `lns.json` from a file path or repo directory.
 */
export async function loadConfig(configPathOrDir, overrides = {}) {
  const rawTarget = resolve(configPathOrDir || process.cwd());
  let configPath = rawTarget;
  try {
    const st = await stat(rawTarget);
    if (st.isDirectory()) {
      configPath = join(rawTarget, "lns.json");
    }
  } catch (err) {
    if (err.code === "ENOENT" && !rawTarget.endsWith(".json")) {
      configPath = join(rawTarget, "lns.json");
    }
  }

  let rawText;
  try {
    rawText = await readFile(configPath, "utf-8");
  } catch (err) {
    if (err.code === "ENOENT") {
      throw new Error(
        `Config file not found: ${configPath}. Create lns.json at your site repo root (or pass --config <path>).`,
      );
    }
    throw new Error(`Failed to read config ${configPath}: ${err.message}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Invalid JSON in ${configPath}: ${err.message}`);
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${configPath}: config must be a JSON object`);
  }

  const repoDir = dirname(configPath);
  const rawName = overrides.name ?? parsed.name;
  const name = normalizeName(rawName);
  if (!rawName || !isValidName(name)) {
    throw new Error(`${configPath}: missing or invalid "name" (${JSON.stringify(rawName)})`);
  }

  const folder = overrides.folder ?? parsed.folder;
  if (typeof folder !== "string" || !folder.trim()) {
    throw new Error(`${configPath}: missing or invalid "folder"`);
  }
  const folderAbs = resolve(repoDir, folder);

  const exclude = parsed.exclude === undefined ? [] : parsed.exclude;
  if (!Array.isArray(exclude) || !exclude.every((item) => typeof item === "string")) {
    throw new Error(`${configPath}: "exclude" must be an array of strings`);
  }

  const rawStorage =
    overrides.storage ?? parsed.storage ?? process.env.LOGOS_STORAGE_API ?? DEFAULT_CONFIG.storageApi;
  const storage = normalizeStorageApiUrl(rawStorage);

  const rpc = String(
    overrides.rpc ??
      parsed.rpc ??
      parsed.sequencer ??
      process.env.LNS_SEQUENCER_URL ??
      DEFAULT_CONFIG.sequencer,
  ).trim();

  const registry = String(
    overrides.registry ?? parsed.registry ?? process.env.LNS_REGISTRY ?? DEFAULT_CONFIG.registry,
  ).trim();

  const names = String(overrides.names ?? parsed.names ?? "names").trim() || "names";

  let https = null;
  if (parsed.https !== undefined && parsed.https !== null) {
    if (typeof parsed.https !== "object" || Array.isArray(parsed.https)) {
      throw new Error(`${configPath}: "https" must be an object with "url" and "command"`);
    }
    const url = typeof parsed.https.url === "string" ? parsed.https.url.trim().replace(/\/+$/, "") : "";
    const command = typeof parsed.https.command === "string" ? parsed.https.command.trim() : "";
    https = { url, command };
  }

  const title = typeof parsed.title === "string" && parsed.title.trim() ? parsed.title.trim() : null;

  const rawIcon = overrides.icon !== undefined ? overrides.icon : parsed.icon;
  let icon = null;
  if (rawIcon !== undefined && rawIcon !== null) {
    if (typeof rawIcon !== "string" || !rawIcon.trim()) {
      throw new Error(`${configPath}: "icon" must be a non-empty file path string`);
    }
    icon = rawIcon.trim();
  }

  let lns = { replace: {}, excludeScripts: false };
  if (parsed.lns !== undefined && parsed.lns !== null) {
    if (typeof parsed.lns !== "object" || Array.isArray(parsed.lns)) {
      throw new Error(`${configPath}: "lns" must be an object`);
    }
    if (
      parsed.lns.excludeScripts !== undefined &&
      typeof parsed.lns.excludeScripts !== "boolean"
    ) {
      throw new Error(`${configPath}: "lns.excludeScripts" must be a boolean`);
    }
    const excludeScripts = Boolean(parsed.lns.excludeScripts);
    const replace = {};
    if (parsed.lns.replace !== undefined && parsed.lns.replace !== null) {
      if (typeof parsed.lns.replace !== "object" || Array.isArray(parsed.lns.replace)) {
        throw new Error(`${configPath}: "lns.replace" must be an object mapping site paths to { command, output }`);
      }
      const rawEntries = Object.entries(parsed.lns.replace).sort((a, b) => cmpCodePoint(a[0], b[0]));
      for (const [rawKey, spec] of rawEntries) {
        const cleanRel = String(rawKey || "")
          .trim()
          .replace(/\\/g, "/")
          .replace(/^\/+/, "");
        if (!cleanRel) {
          throw new Error(`${configPath}: "lns.replace" contains an empty site path`);
        }
        const segs = cleanRel.split("/");
        for (const seg of segs) {
          if (!seg || seg.startsWith(".") || !isValidSegmentName(seg)) {
            throw new Error(
              `${configPath}: invalid "lns.replace" target path ${JSON.stringify(rawKey)}`,
            );
          }
        }
        if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
          throw new Error(
            `${configPath}: lns.replace[${JSON.stringify(rawKey)}] must be an object with "output" (and optional "command")`,
          );
        }
        if (typeof spec.output !== "string" || !spec.output.trim()) {
          throw new Error(
            `${configPath}: lns.replace[${JSON.stringify(rawKey)}].output must be a non-empty file path string`,
          );
        }
        let command = null;
        if (spec.command !== undefined && spec.command !== null) {
          if (typeof spec.command !== "string" || !spec.command.trim()) {
            throw new Error(
              `${configPath}: lns.replace[${JSON.stringify(rawKey)}].command must be a non-empty string`,
            );
          }
          command = spec.command.trim();
        }
        const output = spec.output.trim();
        replace[cleanRel] = {
          command,
          output,
          outputAbs: resolve(repoDir, output),
        };
      }
    }
    lns = { replace, excludeScripts };
  }

  let gate = null;
  if (parsed.gate !== undefined && parsed.gate !== null) {
    if (typeof parsed.gate !== "object" || Array.isArray(parsed.gate)) {
      throw new Error(`${configPath}: "gate" must be an object with "collection" and "paths"`);
    }
    let collection;
    try {
      collection = hexToBytes32(parsed.gate.collection, "gate.collection").toString("hex");
    } catch (err) {
      throw new Error(`${configPath}: ${err.message}`);
    }
    let paths;
    try {
      paths = normalizeGatePaths(parsed.gate.paths);
    } catch (err) {
      throw new Error(`${configPath}: ${err.message}`);
    }
    // The seed opens every members' page ever published, so by default it lives outside the
    // repo (where it could be committed by accident): ~/.config/lns/gate/<collection>.seed.
    const seedFile =
      typeof parsed.gate.seedFile === "string" && parsed.gate.seedFile.trim()
        ? parsed.gate.seedFile.trim()
        : join(homedir(), ".config", "lns", "gate", `${collection}.seed`);
    const stateFile =
      typeof parsed.gate.stateFile === "string" && parsed.gate.stateFile.trim()
        ? parsed.gate.stateFile.trim()
        : ".lns-gate-state.json";
    if (parsed.gate.holdersFile !== undefined) {
      throw new Error(
        `${configPath}: "gate.holdersFile" is no longer read: lns publish reads the collection's tickets from chain (set "gate.nftProgram" and "rpc")`,
      );
    }
    const seedFileAbs = resolve(repoDir, seedFile);
    const stateFileAbs = resolve(repoDir, stateFile);
    if (isPathInsideDir(folderAbs, seedFileAbs)) {
      throw new Error(
        `${configPath}: "gate.seedFile" (${seedFile}) must not be placed inside the published site folder "${folder}"`,
      );
    }
    if (isPathInsideDir(folderAbs, stateFileAbs)) {
      throw new Error(
        `${configPath}: "gate.stateFile" (${stateFile}) must not be placed inside the published site folder "${folder}"`,
      );
    }
    const maxEpochs = parsePositiveInt(parsed.gate.maxEpochs, DEFAULT_MAX_EPOCHS);
    if (maxEpochs > 65536) {
      throw new Error(`${configPath}: "gate.maxEpochs" cannot exceed 65536`);
    }
    const nftProgram =
      typeof parsed.gate.nftProgram === "string" && parsed.gate.nftProgram.trim()
        ? parsed.gate.nftProgram.trim()
        : null;
    if (!nftProgram || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(nftProgram)) {
      throw new Error(`${configPath}: "gate.nftProgram" must be the lez_nft program id (base58), to read tickets from chain`);
    }
    const lezNft =
      typeof parsed.gate.lezNft === "string" && parsed.gate.lezNft.trim()
        ? parsed.gate.lezNft.trim()
        : "lez-nft";
    // `https.command` deploys the local folder as it is, members' pages in plain text included. On a gated
    // site it runs only when lns.json says the command leaves the gated folders out.
    const httpsExcludesGated = parsed.gate.httpsExcludesGated === true;
    gate = {
      collection,
      paths,
      httpsExcludesGated,
      seedFile,
      seedFileAbs,
      stateFile,
      stateFileAbs,
      maxEpochs,
      nftProgram,
      lezNft,
    };
  }

  return {
    configPath,
    repoDir,
    name,
    folder: folder.trim(),
    folderAbs,
    exclude,
    storage,
    rpc,
    registry,
    names,
    https,
    title,
    icon,
    lns,
    gate,
    maxFiles: parsePositiveInt(parsed.maxFiles, DEFAULT_MAX_SITE_FILES),
    maxBytes: parsePositiveInt(parsed.maxBytes, DEFAULT_MAX_SITE_BYTES),
    maxFileBytes: parsePositiveInt(parsed.maxFileBytes, DEFAULT_MAX_FILE_BYTES),
  };
}

/**
 * Inspects HTML, CSS, SVG, or JS content for elements/APIs that the LNS Browser
 * refuses, strips, or blocks via CSP.
 */
function inspectContentForBrowserWarnings(sitePath, ext, bytes) {
  const warnings = [];
  if (bytes.length > MAX_SCAN_TEXT_BYTES) return warnings;

  if (ext === ".html" || ext === ".htm") {
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (/<meta\b[^>]*\bhttp-equiv\s*=\s*["']?refresh\b/i.test(text)) {
      warnings.push({
        path: sitePath,
        code: "stripped-meta-refresh",
        message: `${sitePath}: <meta http-equiv="refresh"> is stripped by the LNS browser`,
      });
    }
    if (/<base\b/i.test(text)) {
      warnings.push({
        path: sitePath,
        code: "stripped-base-tag",
        message: `${sitePath}: <base> tag is stripped by the LNS browser`,
      });
    }
    if (/<(?:iframe|object|embed|applet)\b/i.test(text)) {
      warnings.push({
        path: sitePath,
        code: "blocked-embed-tag",
        message: `${sitePath}: <iframe>/<object>/<embed>/<applet> is blocked by LNS browser CSP`,
      });
    }
    if (/<form\b/i.test(text)) {
      warnings.push({
        path: sitePath,
        code: "blocked-form",
        message: `${sitePath}: <form> submissions are blocked by LNS browser CSP (form-action 'none')`,
      });
    }
    if (
      /<(?:script|img|audio|video|source|track)\b[^>]*\b(?:src|srcset|poster)\s*=\s*["']?(?:https?:)?\/\//i.test(
        text,
      ) ||
      /<link\b(?=[^>]*\brel\s*=\s*["']?[^"'>]*(?:stylesheet|icon|preload|modulepreload|preconnect|dns-prefetch))[^>]*\bhref\s*=\s*["']?(?:https?:)?\/\//i.test(
        text,
      )
    ) {
      warnings.push({
        path: sitePath,
        code: "blocked-external-subresource",
        message: `${sitePath}: external http(s):// subresource (script/img/stylesheet/media) is blocked by LNS browser CSP`,
      });
    }
    if (/\b(?:href|src)\s*=\s*["']?\s*javascript:/i.test(text)) {
      warnings.push({
        path: sitePath,
        code: "blocked-javascript-url",
        message: `${sitePath}: javascript: URL is blocked/stripped by the LNS browser`,
      });
    }
  } else if (ext === ".css") {
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (
      /@import\s+(?:url\(\s*)?["']?(?:https?:)?\/\//i.test(text) ||
      /url\(\s*["']?(?:https?:)?\/\//i.test(text)
    ) {
      warnings.push({
        path: sitePath,
        code: "blocked-external-css-url",
        message: `${sitePath}: external http(s):// CSS @import or url() is blocked by LNS browser CSP`,
      });
    }
  } else if (ext === ".svg") {
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (/<(?:script|foreignobject)\b/i.test(text) || /\son[a-z]+\s*=/i.test(text)) {
      warnings.push({
        path: sitePath,
        code: "stripped-svg-active",
        message: `${sitePath}: active SVG elements (<script>/<foreignObject>/event handlers) are stripped or blocked`,
      });
    }
  } else if (ext === ".js" || ext === ".mjs") {
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (/\b(?:localStorage|sessionStorage)\b/.test(text)) {
      warnings.push({
        path: sitePath,
        code: "disabled-web-storage",
        message: `${sitePath}: localStorage/sessionStorage is disabled in the LNS browser`,
      });
    }
    if (/\bdocument\.cookie\b/.test(text)) {
      warnings.push({
        path: sitePath,
        code: "disabled-cookies",
        message: `${sitePath}: document.cookie is stubbed/disabled in the LNS browser`,
      });
    }
    if (/\bwindow\.open\s*\(/.test(text)) {
      warnings.push({
        path: sitePath,
        code: "stubbed-window-open",
        message: `${sitePath}: window.open() is stubbed in the LNS browser`,
      });
    }
    if (
      /\bfetch\s*\(\s*["'`]https?:\/\//i.test(text) ||
      /\bnew\s+(?:WebSocket|EventSource)\s*\(/.test(text) ||
      /\bnavigator\.sendBeacon\s*\(/.test(text)
    ) {
      warnings.push({
        path: sitePath,
        code: "blocked-external-connect",
        message: `${sitePath}: external network calls (fetch/WebSocket/EventSource/sendBeacon) are blocked by LNS browser CSP`,
      });
    }
  }

  return warnings;
}

/**
 * Step 1: Checks the local site folder before uploading or deploying.
 * Verifies folder existence, valid `lns-links/1` segment names, symlink refusal,
 * file/folder/byte limits, and reports browser-refused/stripped patterns as warnings
 * (or blocking errors when `strict: true`).
 */
export async function checkSiteFolder(
  folderPath,
  {
    exclude = [],
    maxFiles = DEFAULT_MAX_SITE_FILES,
    maxBytes = DEFAULT_MAX_SITE_BYTES,
    maxFileBytes = DEFAULT_MAX_FILE_BYTES,
    strict = false,
    replacePaths = [],
    excludeScripts = false,
  } = {},
) {
  const errors = [];
  const warnings = [];
  let totalFiles = 0;
  let totalFolders = 0;
  let totalBytes = 0;
  let excludedCount = 0;
  let samplePagePath = null;
  let firstFilePath = null;

  const replacedSet = new Set(
    Array.from(replacePaths instanceof Set ? replacePaths : Array.isArray(replacePaths) ? replacePaths : []).map(
      (p) => String(p || "").trim().replace(/\\/g, "/").replace(/^\/+/, ""),
    ),
  );

  let rootStat;
  try {
    rootStat = await stat(folderPath);
  } catch (err) {
    return {
      ok: false,
      errors: [`Site folder does not exist: ${folderPath} (${err.code || err.message})`],
      warnings: [],
      totalFiles: 0,
      totalFolders: 0,
      totalBytes: 0,
      excludedCount: 0,
      samplePagePath: null,
    };
  }
  if (!rootStat.isDirectory()) {
    return {
      ok: false,
      errors: [`Site folder path is not a directory: ${folderPath}`],
      warnings: [],
      totalFiles: 0,
      totalFolders: 0,
      totalBytes: 0,
      excludedCount: 0,
      samplePagePath: null,
    };
  }

  const isExcluded = compileExcludeMatcher(exclude);

  async function walk(relPath, depth) {
    if (depth > MAX_LINKS_DEPTH) {
      errors.push(`Folder nesting exceeds limit (${MAX_LINKS_DEPTH}) at /${relPath}`);
      return false;
    }

    const absDir = relPath ? join(folderPath, relPath) : folderPath;
    const entries = await readdir(absDir, { withFileTypes: true });
    entries.sort((a, b) => cmpCodePoint(a.name, b.name));

    let dirEntryCount = 0;
    let estimatedListBytes = 64;
    let hasPublishableContent = false;

    for (const entry of entries) {
      if (entry.name.startsWith(".")) continue;
      const childRel = relPath ? `${relPath}/${entry.name}` : entry.name;
      const isDir = entry.isDirectory();
      if (isExcluded(childRel, entry.name, isDir)) {
        excludedCount += 1;
        continue;
      }

      if (!isValidSegmentName(entry.name)) {
        errors.push(`Invalid lns-links/1 name at /${childRel}: ${JSON.stringify(entry.name)}`);
        continue;
      }

      if (entry.isSymbolicLink()) {
        errors.push(
          `Refused symlink /${childRel} (replace with a regular file/directory or add to "exclude")`,
        );
        continue;
      }

      if (isDir) {
        const childHasContent = await walk(childRel, depth + 1);
        if (childHasContent) {
          dirEntryCount += 1;
          estimatedListBytes += Buffer.byteLength(entry.name, "utf-8") + 130;
          hasPublishableContent = true;
        }
      } else if (entry.isFile()) {
        const ext = extname(entry.name).toLowerCase();
        if (excludeScripts && (ext === ".js" || ext === ".mjs")) {
          excludedCount += 1;
          continue;
        }

        const childAbs = join(absDir, entry.name);
        const st = await stat(childAbs);
        const sitePath = "/" + childRel;
        totalFiles += 1;
        totalBytes += st.size;
        dirEntryCount += 1;
        estimatedListBytes += Buffer.byteLength(entry.name, "utf-8") + 130;
        hasPublishableContent = true;

        if (!firstFilePath) firstFilePath = sitePath;
        if (sitePath === "/index.html") {
          samplePagePath = "/index.html";
        } else if (!samplePagePath && /\.html?$/i.test(entry.name)) {
          samplePagePath = sitePath;
        }

        if (st.size > maxFileBytes) {
          errors.push(
            `File ${sitePath} is ${st.size} bytes, exceeding the per-file limit of ${maxFileBytes} bytes`,
          );
        }

        if (replacedSet.has(childRel)) {
          // Replaced by a static LNS version in `lns.replace`; https-only page warnings do not apply.
          continue;
        }

        if (REFUSED_ACTIVE_EXTENSIONS.has(ext)) {
          warnings.push({
            path: sitePath,
            code: "refused-extension",
            message: `${sitePath}: active XML/compressed-SVG (${ext}) is refused or neutralized by the LNS browser and static gateway`,
          });
        } else if (
          ext === ".html" ||
          ext === ".htm" ||
          ext === ".css" ||
          ext === ".svg" ||
          ext === ".js" ||
          ext === ".mjs"
        ) {
          if (st.size <= MAX_SCAN_TEXT_BYTES) {
            const bytes = await readFile(childAbs);
            warnings.push(...inspectContentForBrowserWarnings(sitePath, ext, bytes));
            if (ext === ".html" || ext === ".htm") {
              const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
              if (htmlHasScriptTag(text)) {
                warnings.push({
                  path: sitePath,
                  code: "page-has-script",
                  message: `${sitePath}: shows without its scripts on LNS`,
                });
              }
            }
          }
        }
      } else {
        errors.push(`Unsupported filesystem entry at /${childRel}`);
      }
    }

    if (dirEntryCount > MAX_LINKS_ENTRIES) {
      errors.push(`Folder /${relPath} has ${dirEntryCount} entries, exceeding limit of ${MAX_LINKS_ENTRIES}`);
    }
    if (estimatedListBytes > MAX_LINKS_LIST_BYTES) {
      errors.push(`Folder /${relPath} list size exceeds ${MAX_LINKS_LIST_BYTES} bytes`);
    }
    if (hasPublishableContent) {
      totalFolders += 1;
    }
    return hasPublishableContent;
  }

  await walk("", 0);

  if (totalFiles === 0 && replacedSet.size === 0 && errors.length === 0) {
    errors.push(`Folder contains no publishable files (after dotfiles and exclude): ${folderPath}`);
  }
  if (totalFiles > maxFiles) {
    errors.push(`Site has ${totalFiles} files, exceeding limit of ${maxFiles} files`);
  }
  if (totalBytes > maxBytes) {
    errors.push(`Site total size is ${totalBytes} bytes, exceeding limit of ${maxBytes} bytes`);
  }

  if (!samplePagePath) {
    samplePagePath = firstFilePath;
  }

  const ok = errors.length === 0 && (!strict || warnings.length === 0);
  return {
    ok,
    errors,
    warnings,
    totalFiles,
    totalFolders,
    totalBytes,
    excludedCount,
    samplePagePath,
  };
}

/**
 * Reads an existing local `<folder>/.well-known/lns.json` if present and valid.
 */
export async function readLocalProof(folderPath) {
  const proofPath = join(folderPath, ".well-known", "lns.json");
  try {
    const raw = await readFile(proofPath, "utf-8");
    const parsed = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed === "object" &&
      parsed.version === 1 &&
      typeof parsed.name === "string" &&
      typeof parsed.rootCid === "string" &&
      typeof parsed.rootSha256 === "string"
    ) {
      return { exists: true, path: proofPath, proof: parsed };
    }
    return { exists: true, path: proofPath, proof: null };
  } catch (err) {
    if (err.code === "ENOENT") {
      return { exists: false, path: proofPath, proof: null };
    }
    throw err;
  }
}

/**
 * Step 3: Writes `<folder>/.well-known/lns.json` for the https copy only.
 * Leaves the file untouched if it already matches `{ version: 1, name, rootCid, rootSha256 }`.
 * Never removes it afterwards; dotfiles never enter the LNS tree.
 */
export async function writeProofFile(
  folderPath,
  { name, rootCid, rootSha256, publishedAt = new Date().toISOString(), dryRun = false },
) {
  const existing = await readLocalProof(folderPath);
  const matches =
    existing.proof !== null &&
    existing.proof.version === 1 &&
    existing.proof.name === name &&
    existing.proof.rootCid === rootCid &&
    existing.proof.rootSha256 === rootSha256;

  if (matches) {
    return {
      path: existing.path,
      written: false,
      unchanged: true,
      dryRun,
      proof: existing.proof,
    };
  }

  const proof = {
    version: 1,
    name,
    rootCid,
    rootSha256,
    publishedAt,
  };

  if (dryRun) {
    return {
      path: existing.path,
      written: false,
      unchanged: false,
      dryRun: true,
      proof,
    };
  }

  await mkdir(dirname(existing.path), { recursive: true });
  await writeFile(existing.path, JSON.stringify(proof, null, 2) + "\n", "utf-8");
  return {
    path: existing.path,
    written: true,
    unchanged: false,
    dryRun: false,
    proof,
  };
}

/**
 * Fetches `<https.url>/.well-known/lns.json` from the live https host.
 */
export async function readRemoteProof(httpsUrl, { fetchImpl = fetch, timeoutMs = 15_000 } = {}) {
  const base = String(httpsUrl || "").trim().replace(/\/+$/, "");
  const url = `${base}/.well-known/lns.json`;
  let res;
  try {
    res = await fetchImpl(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    return { ok: false, url, status: 0, proof: null, error: `network error: ${err.message}` };
  }
  if (!res.ok) {
    return { ok: false, url, status: res.status, proof: null, error: `HTTP ${res.status}` };
  }
  let parsed;
  try {
    parsed = await res.json();
  } catch (err) {
    return { ok: false, url, status: res.status, proof: null, error: `invalid JSON: ${err.message}` };
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    parsed.version !== 1 ||
    typeof parsed.name !== "string" ||
    typeof parsed.rootCid !== "string" ||
    typeof parsed.rootSha256 !== "string"
  ) {
    return { ok: false, url, status: res.status, proof: null, error: "malformed .well-known/lns.json" };
  }
  return { ok: true, url, status: res.status, proof: parsed, error: null };
}

function defaultExecShellCommand(command, { cwd, env, capture = false } = {}) {
  return new Promise((resolvePromise) => {
    const child = spawn(command, {
      cwd,
      env,
      shell: true,
      stdio: capture ? ["ignore", "pipe", "pipe"] : "inherit",
    });
    let stdout = "";
    let stderr = "";
    if (capture && child.stdout) {
      child.stdout.on("data", (chunk) => {
        stdout += chunk.toString("utf-8");
      });
    }
    if (capture && child.stderr) {
      child.stderr.on("data", (chunk) => {
        stderr += chunk.toString("utf-8");
      });
    }
    child.on("error", (err) => {
      resolvePromise({ code: 1, signal: null, stdout, stderr, error: err.message });
    });
    child.on("close", (code, signal) => {
      resolvePromise({
        code: typeof code === "number" ? code : 1,
        signal: signal || null,
        stdout,
        stderr,
        error: null,
      });
    });
  });
}

function resolveExecutable(bin, cwd) {
  const trimmed = String(bin || "").trim();
  if (trimmed === "~" || trimmed.startsWith("~/")) {
    return join(homedir(), trimmed.slice(2));
  }
  if (trimmed.includes("/") || trimmed.includes("\\")) {
    return resolve(cwd, trimmed);
  }
  return trimmed;
}

function defaultExecNamesCli(namesBin, args, { cwd, env, capture = false } = {}) {
  return new Promise((resolvePromise) => {
    const resolvedBin = resolveExecutable(namesBin, cwd);
    const child = spawn(resolvedBin, args, {
      cwd,
      env,
      shell: false,
      stdio: capture ? ["ignore", "pipe", "pipe"] : "inherit",
    });
    let stdout = "";
    let stderr = "";
    if (capture && child.stdout) {
      child.stdout.on("data", (chunk) => {
        stdout += chunk.toString("utf-8");
      });
    }
    if (capture && child.stderr) {
      child.stderr.on("data", (chunk) => {
        stderr += chunk.toString("utf-8");
      });
    }
    child.on("error", (err) => {
      resolvePromise({ code: 1, signal: null, stdout, stderr, error: err.message });
    });
    child.on("close", (code, signal) => {
      resolvePromise({
        code: typeof code === "number" ? code : 1,
        signal: signal || null,
        stdout,
        stderr,
        error: null,
      });
    });
  });
}

/** Readline prompts for the interactive alt fixer (TTY only). */
function defaultAltFixPrompts() {
  const askLine = async (question) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try {
      return await rl.question(question);
    } finally {
      rl.close();
    }
  };
  return {
    ask: askLine,
    confirm: async (question) => /^y(es)?$/i.test(String(await askLine(question)).trim()),
  };
}

async function defaultConfirmPrompt({ displayCommand, expectedFee, log }) {
  if (!process.stdin.isTTY) {
    log("Non-interactive shell: refusing to sign without --yes.");
    return false;
  }
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question(
      `Sign on-chain update (${expectedFee}) with:\n  ${displayCommand}\nProceed? [y/N] `,
    );
    return /^y(?:es)?$/i.test(String(answer || "").trim());
  } finally {
    rl.close();
  }
}

async function fetchOneHttpsPage(httpsUrl, samplePagePath, { fetchImpl = fetch, timeoutMs = 15_000 } = {}) {
  const base = String(httpsUrl || "").trim().replace(/\/+$/, "");
  const cleanSample = samplePagePath && samplePagePath.startsWith("/") ? samplePagePath : "/index.html";
  const candidates =
    cleanSample === "/index.html" ? [`${base}/`, `${base}/index.html`] : [`${base}${cleanSample}`];

  let lastStatus = 0;
  let lastError = null;
  let lastUrl = candidates[0];

  for (const url of candidates) {
    lastUrl = url;
    try {
      const res = await fetchImpl(url, {
        method: "GET",
        signal: AbortSignal.timeout(timeoutMs),
      });
      lastStatus = res.status;
      if (res.ok) {
        const body = new Uint8Array(await res.arrayBuffer());
        return { ok: true, url, status: res.status, bytes: body.length, error: null };
      }
      lastError = `HTTP ${res.status}`;
      if (res.status !== 404) break;
    } catch (err) {
      lastError = `network error: ${err.message}`;
      break;
    }
  }
  return { ok: false, url: lastUrl, status: lastStatus, bytes: 0, error: lastError || "page fetch failed" };
}

/**
 * Step 6: Verifies that https (`<https.url>/.well-known/lns.json` + one page) and
 * `lns://<name>` on chain both serve the expected root CID & SHA-256.
 */
export async function verifyPublishedSite({
  name,
  httpsUrl = null,
  expectedCid = null,
  expectedSha256 = null,
  samplePagePath = "/index.html",
  rpc = DEFAULT_CONFIG.sequencer,
  registry = DEFAULT_CONFIG.registry,
  namesDisplayCommand = null,
  httpsCommand = null,
  fetchImpl = fetch,
  now = Date.now(),
  lnsOnly = false,
  httpsOnly = false,
} = {}) {
  let httpsInfo = null;
  let lnsInfo = null;

  if (!lnsOnly && httpsUrl) {
    const remote = await readRemoteProof(httpsUrl, { fetchImpl });
    const page = await fetchOneHttpsPage(httpsUrl, samplePagePath, { fetchImpl });
    const proofOptional = httpsOnly && !expectedCid;
    const proofMatchesName = remote.ok && remote.proof.name === name;
    const proofMatchesCid = remote.ok && (!expectedCid || remote.proof.rootCid === expectedCid);
    const proofMatchesSha = remote.ok && (!expectedSha256 || remote.proof.rootSha256 === expectedSha256);
    const proofOk = proofOptional
      ? !remote.ok || proofMatchesName
      : remote.ok && proofMatchesName && proofMatchesCid && proofMatchesSha;
    const httpsOk = proofOk && page.ok;

    let reason = null;
    if (!proofOptional && !remote.ok) {
      reason = `${remote.url} failed (${remote.error})`;
    } else if (remote.ok && !proofMatchesName) {
      reason = `${remote.url} reports name "${remote.proof.name}", expected "${name}"`;
    } else if (!proofOptional && !proofMatchesCid) {
      reason = `${remote.url} serves root ${remote.proof.rootCid}, expected ${expectedCid}`;
    } else if (!proofOptional && !proofMatchesSha) {
      reason = `${remote.url} sha256 mismatch (${remote.proof.rootSha256} != ${expectedSha256})`;
    } else if (!page.ok) {
      reason = `page check ${page.url} failed (${page.error})`;
    }

    httpsInfo = {
      ok: httpsOk,
      url: remote.url,
      pageUrl: page.url,
      pageStatus: page.status,
      rootCid: remote.proof ? remote.proof.rootCid : null,
      rootSha256: remote.proof ? remote.proof.rootSha256 : null,
      reason,
    };
  }

  if (!httpsOnly) {
    let record = null;
    let chainError = null;
    try {
      record = await resolveName(rpc, registry, name, { now, fetchImpl });
    } catch (err) {
      chainError = err.message;
    }

    const cidMatches = Boolean(record && record.cid && (!expectedCid || record.cid === expectedCid));
    const shaMatches = Boolean(
      record && (!expectedSha256 || (record.cidSha256 && record.cidSha256.toLowerCase() === expectedSha256.toLowerCase())),
    );
    const typeMatches = Boolean(record && record.cidType === "links");
    const lnsOk = !chainError && cidMatches && shaMatches && typeMatches;

    let reason = null;
    if (chainError) {
      reason = `chain resolve failed (${chainError})`;
    } else if (!record) {
      reason = `name "${name}" is not registered on chain`;
    } else if (!record.cid) {
      reason = `name "${name}" has no CID set on chain`;
    } else if (!cidMatches) {
      reason = `on-chain root is ${record.cid}, expected ${expectedCid}`;
    } else if (!shaMatches) {
      reason = `on-chain cid.sha256 is ${record.cidSha256 || "missing"}, expected ${expectedSha256}`;
    } else if (!typeMatches) {
      reason = `on-chain cid.type is ${JSON.stringify(record.cidType)}, expected "links"`;
    }

    lnsInfo = {
      ok: lnsOk,
      rootCid: record ? record.cid : null,
      rootSha256: record ? record.cidSha256 : null,
      cidType: record ? record.cidType : null,
      reason,
    };
  }

  const targetCid = expectedCid || lnsInfo?.rootCid || httpsInfo?.rootCid || "<unknown>";

  if (lnsOnly) {
    if (lnsInfo?.ok) {
      return {
        ok: true,
        status: "lns_synced",
        ahead: null,
        message: `lns:// serves root ${targetCid} (--lns-only; https skipped)`,
        finishCommand: null,
        https: null,
        lns: lnsInfo,
      };
    }
    return {
      ok: false,
      status: "lns_behind",
      ahead: null,
      message: `lns:// is behind: ${lnsInfo?.reason || "unknown error"}`,
      finishCommand: namesDisplayCommand || "lns publish --lns-only",
      https: null,
      lns: lnsInfo,
    };
  }

  if (httpsOnly) {
    if (httpsInfo?.ok) {
      const cidNote = targetCid !== "<unknown>" ? ` root ${targetCid}` : "";
      return {
        ok: true,
        status: "https_synced",
        ahead: null,
        message: `https serves${cidNote} (--https-only; lns:// skipped)`,
        finishCommand: null,
        https: httpsInfo,
        lns: null,
      };
    }
    return {
      ok: false,
      status: "https_behind",
      ahead: null,
      message: `https is behind: ${httpsInfo?.reason || "unknown error"}`,
      finishCommand: httpsCommand || "lns publish --https-only",
      https: httpsInfo,
      lns: null,
    };
  }

  if (httpsInfo?.ok && lnsInfo?.ok) {
    return {
      ok: true,
      status: "synced",
      ahead: null,
      message: `https and lns:// both serve root ${targetCid}`,
      finishCommand: null,
      https: httpsInfo,
      lns: lnsInfo,
    };
  }
  if (lnsInfo?.ok && !httpsInfo?.ok) {
    return {
      ok: false,
      status: "lns_ahead",
      ahead: "lns",
      message: `lns:// is ahead (serves root ${targetCid}); https is behind (${httpsInfo?.reason})`,
      finishCommand: "lns publish --https-only",
      https: httpsInfo,
      lns: lnsInfo,
    };
  }
  if (httpsInfo?.ok && !lnsInfo?.ok) {
    return {
      ok: false,
      status: "https_ahead",
      ahead: "https",
      message: `https is ahead (serves root ${targetCid}); lns:// is behind (${lnsInfo?.reason})`,
      finishCommand: namesDisplayCommand || "lns publish --lns-only",
      https: httpsInfo,
      lns: lnsInfo,
    };
  }
  return {
    ok: false,
    status: "both_behind",
    ahead: null,
    message: `Neither https nor lns:// serves root ${targetCid} (https: ${httpsInfo?.reason}; lns://: ${lnsInfo?.reason})`,
    finishCommand: "lns publish",
    https: httpsInfo,
    lns: lnsInfo,
  };
}

/**
 * Orchestrates the 6-step single publish flow for https:// and lns://.
 */
export async function singlePublish({
  configPath = null,
  cwd = process.cwd(),
  dryRun = false,
  lnsOnly = false,
  httpsOnly = false,
  yes = false,
  strict = false,
  noAvatar = false,
  a11y = true,
  altFix = null,
  overrides = {},
  fetchImpl = fetch,
  storage = null,
  runCommand = null,
  runNames = null,
  runLezNft = null,
  confirm = null,
  gateHolders = null,
  gateSeed = null,
  gateKem = undefined,
  captureOutput = false,
  log = (line) => console.log(line),
  now = () => Date.now(),
  nodeVersion = process.versions.node,
  cryptoMod = undefined,
} = {}) {
  if (lnsOnly && httpsOnly) {
    throw new Error("Cannot combine --lns-only and --https-only.");
  }

  const nowMs = typeof now === "function" ? now() : now;
  const publishedAt = new Date(nowMs).toISOString();
  const cfg = await loadConfig(configPath || cwd, overrides);

  if (!lnsOnly) {
    if (!cfg.https || !cfg.https.url) {
      throw new Error(`${cfg.configPath}: missing "https.url" (or pass --lns-only)`);
    }
    if (!cfg.https.command) {
      throw new Error(`${cfg.configPath}: missing "https.command" (or pass --lns-only)`);
    }
  }

  if (!lnsOnly && cfg.gate && !cfg.gate.httpsExcludesGated) {
    throw new Error(
      `${cfg.configPath}: this site has members-only folders (${cfg.gate.paths.map((p) => `/${p}`).join(", ")}), ` +
        `and "https.command" would deploy them to ${cfg.https.url} in plain text. ` +
        `Leave those folders out of the https deploy and set "gate": { "httpsExcludesGated": true }, ` +
        `or publish with --lns-only. Nothing was uploaded.`,
    );
  }

  const steps = {
    check: null,
    a11y: null,
    icon: null,
    favicon: null,
    lnsReplace: null,
    gate: null,
    lnsUpload: null,
    proof: null,
    https: null,
    sign: null,
    verify: null,
  };

  // ---------------------------------------------------------------------------
  // Step 1: Check (folder, names, limits, browser warnings, icon/avatar checks)
  // ---------------------------------------------------------------------------
  const replaceKeys = Object.keys(cfg.lns.replace);
  log(`[1/6] Check: scanning ${cfg.folderAbs}`);
  const check = await checkSiteFolder(cfg.folderAbs, {
    exclude: cfg.exclude,
    maxFiles: cfg.maxFiles,
    maxBytes: cfg.maxBytes,
    maxFileBytes: cfg.maxFileBytes,
    strict,
    replacePaths: replaceKeys,
    excludeScripts: cfg.lns.excludeScripts,
  });
  steps.check = check;

  for (const w of check.warnings) {
    log(`  WARN [${w.code}]: ${w.message}`);
  }
  if (check.errors.length > 0) {
    for (const e of check.errors) {
      log(`  ERROR: ${e}`);
    }
    const message = `Check failed with ${check.errors.length} error(s): ${check.errors[0]}`;
    return {
      ok: false,
      dryRun,
      name: cfg.name,
      failedStep: "check",
      ahead: null,
      rootCid: null,
      rootSha256: null,
      message,
      finishCommand: null,
      steps,
    };
  }

  // Validate configured icon (hard stop on failure) or resolve fallback icon (warn on failure)
  const iconRes = await resolveSiteIcon({
    folderAbs: cfg.folderAbs,
    repoDir: cfg.repoDir,
    configuredIcon: cfg.icon,
    noAvatar,
  });
  steps.icon = iconRes;
  if (!iconRes.ok && iconRes.blocking) {
    log(`  ERROR: ${iconRes.reason}`);
    return {
      ok: false,
      dryRun,
      name: cfg.name,
      failedStep: "check",
      ahead: null,
      rootCid: null,
      rootSha256: null,
      message: iconRes.reason,
      finishCommand: null,
      steps,
    };
  }
  if (iconRes.warning) {
    log(`  WARN [icon-fallback]: ${iconRes.warning}`);
  } else if (iconRes.avatarArg) {
    log(
      `  Icon: ${iconRes.avatarArg} (${iconRes.format.toUpperCase()} ${iconRes.width}x${iconRes.height}, ${iconRes.size} bytes; source: ${iconRes.source})`,
    );
  } else if (iconRes.avatarDisabled) {
    log("  Icon: LNS avatar disabled (--no-avatar); any existing on-chain avatar will be kept.");
  }

  // Accessibility checks (a11y-check.mjs). Warnings only unless --strict, where any
  // accessibility error stops the run here, before anything is written or uploaded.
  let a11yErrors = 0;
  if (a11y) {
    const a11yRes = await checkSiteAccessibility(cfg.folderAbs, { exclude: cfg.exclude });
    for (const line of formatA11yReport(a11yRes, { displayBase: cwd })) log(line);
    // Interactive alt fixes only when the CLI passes a TTY prompt (never with --yes or --dry-run).
    if (altFix && !dryRun && !yes && a11yRes.files.some((f) => f.findings.some((x) => x.code === "a11y-img-alt"))) {
      const fixed = await offerAltFixes(a11yRes, { ...altFix, log, displayBase: cwd });
      if (fixed.edited > 0) {
        log(`  Accessibility after alt fixes (${fixed.edited} image(s) changed), checked again:`);
        for (const line of formatA11yReport(a11yRes, { displayBase: cwd })) log(line);
      }
    }
    steps.a11y = a11yRes;
    a11yErrors = a11yRes.errors;
  } else {
    steps.a11y = { skipped: true };
    log("  Accessibility: skipped (--no-a11y)");
  }

  if (strict && (check.warnings.length > 0 || a11yErrors > 0)) {
    const parts = [];
    if (check.warnings.length > 0) parts.push(`${check.warnings.length} browser warning(s)`);
    if (a11yErrors > 0) parts.push(`${a11yErrors} accessibility error(s)`);
    const message = `Check aborted due to --strict (${parts.join(", ")}).`;
    log(`  ERROR: ${message}`);
    return {
      ok: false,
      dryRun,
      name: cfg.name,
      failedStep: "check",
      ahead: null,
      rootCid: null,
      rootSha256: null,
      message,
      finishCommand: null,
      steps,
    };
  }
  log(
    `  OK: ${check.totalFiles} files, ${check.totalFolders} folders, ${check.totalBytes} bytes` +
      (check.excludedCount > 0 ? ` (${check.excludedCount} excluded)` : "") +
      (check.warnings.length > 0 ? `, ${check.warnings.length} warning(s)` : ""),
  );

  // Inject `<link rel="icon" href="...">` for the https build when `icon` is configured
  // (added only where a page has none of its own; never writes on `--dry-run` or `--lns-only`).
  let faviconsInjected = 0;
  if (!lnsOnly && iconRes.injectFavicon && iconRes.siteHref) {
    const isExcluded = compileExcludeMatcher(cfg.exclude);
    const faviconRes = await applyFaviconToSiteFolder(cfg.folderAbs, iconRes.siteHref, {
      isExcluded,
      dryRun,
    });
    steps.favicon = faviconRes;
    if (dryRun) {
      if (faviconRes.updatedFiles.length > 0) {
        log(
          `  [dry-run] Would add <link rel="icon" href="${iconRes.siteHref}"> to ${faviconRes.updatedFiles.length} page(s).`,
        );
      }
    } else if (faviconRes.updatedFiles.length > 0) {
      faviconsInjected = faviconRes.updatedFiles.length;
      log(
        `  Favicon: added <link rel="icon" href="${iconRes.siteHref}"> to ${faviconsInjected} page(s) (${faviconRes.skippedFiles.length} already had one).`,
      );
    }
  }

  // Resolve current on-chain record once so we know whether signing is needed and support --https-only.
  let currentOnChain = null;
  if (cfg.rpc) {
    try {
      currentOnChain = await resolveName(cfg.rpc, cfg.registry, cfg.name, { now: nowMs, fetchImpl });
    } catch {
      currentOnChain = null;
    }
  }

  let rootCid = null;
  let rootSha256 = null;
  let lnsUnchanged = false;
  const avatarArg = iconRes.avatarArg || null;

  // ---------------------------------------------------------------------------
  // Step 2: LNS Upload (with optional `lns.replace` generators & `lns.excludeScripts`)
  // ---------------------------------------------------------------------------
  if (httpsOnly) {
    log("[2/6] LNS upload: skipped (--https-only)");
    steps.lnsUpload = { skipped: true };
    if (currentOnChain && currentOnChain.cid && isValidCid(currentOnChain.cid)) {
      rootCid = currentOnChain.cid;
      rootSha256 = currentOnChain.cidSha256 || null;
    } else {
      const localProof = await readLocalProof(cfg.folderAbs);
      if (localProof.proof) {
        rootCid = localProof.proof.rootCid;
        rootSha256 = localProof.proof.rootSha256;
      }
    }
  } else {
    log(`[2/6] LNS upload: publishing ${cfg.folderAbs} -> lns://${cfg.name}${dryRun ? " (dry run)" : ""}`);

    const replacements = new Map();
    if (replaceKeys.length > 0) {
      const replaceEntries = [];
      const execFn = runCommand || defaultExecShellCommand;
      for (const relPath of replaceKeys) {
        const spec = cfg.lns.replace[relPath];
        if (dryRun) {
          if (spec.command) {
            log(
              `  [dry-run] Would run LNS replacement for ${relPath} in ${cfg.repoDir}:\n` +
                `    LNS_NAME=${cfg.name} LNS_RPC=${cfg.rpc} ${spec.command} -> ${spec.output}`,
            );
          } else {
            log(`  [dry-run] Would replace ${relPath} in LNS tree from ${spec.output}`);
          }
          try {
            const existingBytes = await readFile(spec.outputAbs);
            replacements.set(relPath, existingBytes);
          } catch {
            replacements.set(relPath, { dryRunPlaceholder: true });
          }
          replaceEntries.push({
            path: relPath,
            command: spec.command,
            output: spec.output,
            dryRun: true,
          });
          continue;
        }

        if (spec.command) {
          log(`  Running LNS replacement for ${relPath}: ${spec.command}`);
          const cmdRes = await execFn(spec.command, {
            cwd: cfg.repoDir,
            env: {
              ...process.env,
              LNS_NAME: cfg.name,
              LNS_RPC: cfg.rpc,
            },
            capture: captureOutput,
          });
          if (cmdRes.code !== 0) {
            const detail = cmdRes.error ? cmdRes.error : `exit code ${cmdRes.code}`;
            const message =
              `LNS replacement command for "${relPath}" failed (${detail}). ` +
              `Neither LNS nor https was updated.`;
            log(`  ERROR: ${message}`);
            replaceEntries.push({
              path: relPath,
              command: spec.command,
              output: spec.output,
              code: cmdRes.code,
              error: cmdRes.error || null,
              ok: false,
            });
            steps.lnsReplace = { entries: replaceEntries };
            return {
              ok: false,
              dryRun,
              name: cfg.name,
              failedStep: "lns_replace",
              ahead: null,
              rootCid: null,
              rootSha256: null,
              message,
              finishCommand: "lns publish",
              steps,
            };
          }
        }

        let outputBytes;
        try {
          outputBytes = await readFile(spec.outputAbs);
        } catch (err) {
          const message =
            `LNS replacement output for "${relPath}" could not be read (${spec.outputAbs}: ${err.code || err.message}). ` +
            `Neither LNS nor https was updated.`;
          log(`  ERROR: ${message}`);
          replaceEntries.push({
            path: relPath,
            command: spec.command,
            output: spec.output,
            ok: false,
            error: err.message,
          });
          steps.lnsReplace = { entries: replaceEntries };
          return {
            ok: false,
            dryRun,
            name: cfg.name,
            failedStep: "lns_replace",
            ahead: null,
            rootCid: null,
            rootSha256: null,
            message,
            finishCommand: "lns publish",
            steps,
          };
        }
        replacements.set(relPath, outputBytes);
        replaceEntries.push({
          path: relPath,
          command: spec.command,
          output: spec.output,
          size: outputBytes.length,
          ok: true,
        });
        log(`  Replaced /${relPath} in LNS tree with ${spec.output} (${outputBytes.length} bytes; https copy untouched).`);
      }
      steps.lnsReplace = { entries: replaceEntries };
    }

    const client = storage || new StorageClient(cfg.storage, { fetchImpl });
    let gatePublishOpts = null;
    let gateStateToSave = null;
    let setHeadCommitDisplayCommand = null;
    let setHeadCommitArgs = null;
    if (cfg.gate) {
      // Live tickets come from chain (collection -> ticket index -> ticket). `gateHolders` is
      // only an offline test fixture.
      const holders =
        gateHolders !== null
          ? gateHolders
          : (
              await readGateHolders({
                rpcUrl: cfg.rpc,
                nftProgram: cfg.gate.nftProgram,
                collectionId: cfg.gate.collection,
                fetchImpl,
              })
            ).holders;
      log(
        `  Gate: ${holders.length} ticket(s) of ${cfg.gate.collection.slice(0, 16)}... ` +
          (gateHolders !== null ? "(test fixture)" : "read from chain"),
      );
      const { seed } =
        gateSeed !== null
          ? { seed: hexToBytes32(gateSeed, "gateSeed") }
          : await loadOrCreateGateSeed(cfg.gate.seedFileAbs, { dryRun });
      const prevState = await loadGateState(cfg.gate.stateFileAbs);
      const holdersFingerprint = computeHoldersFingerprint(holders, nowMs);
      const maxEpochs =
        prevState &&
        prevState.collection === cfg.gate.collection &&
        Number.isInteger(prevState.maxEpochs)
          ? prevState.maxEpochs
          : cfg.gate.maxEpochs;
      let epoch = 1;
      let epochAdvanced = true;
      if (prevState && prevState.collection === cfg.gate.collection && Number.isInteger(prevState.epoch)) {
        if (prevState.holdersFingerprint !== holdersFingerprint) {
          epoch = prevState.epoch + 1;
          epochAdvanced = true;
        } else {
          epoch = prevState.epoch;
          epochAdvanced = false;
        }
      }
      const epochKey = deriveEpochKey(cfg.gate.collection, seed, epoch, maxEpochs);
      const headCommit = computeHeadCommitHex(epochKey);
      gatePublishOpts = {
        collection: cfg.gate.collection,
        paths: cfg.gate.paths,
        epoch,
        epochKey,
        holders,
        nowMs,
        kem: gateKem,
      };
      setHeadCommitArgs = buildSetHeadCommitArgs({
        collection: cfg.gate.collection,
        epoch,
        commit: headCommit,
        nftProgram: cfg.gate.nftProgram,
      });
      setHeadCommitDisplayCommand = formatNamesCliCommand(cfg.gate.lezNft, setHeadCommitArgs);
      gateStateToSave = {
        version: 1,
        collection: cfg.gate.collection,
        maxEpochs,
        epoch,
        headCommit,
        holdersFingerprint,
        epochAdvanced,
        updatedAt: publishedAt,
      };
    }

    try {
      const pubRes = await publishSite(cfg.folderAbs, cfg.name, {
        storage: client,
        storageApi: cfg.storage,
        sequencer: cfg.rpc,
        registry: cfg.registry,
        fetchImpl,
        dryRun,
        title: cfg.title,
        exclude: cfg.exclude,
        excludeScripts: cfg.lns.excludeScripts,
        replacements: replacements.size > 0 ? replacements : null,
        gate: gatePublishOpts,
        avatar: avatarArg,
        now: nowMs,
        nodeVersion,
        cryptoMod,
      });
      steps.lnsUpload = pubRes;
      if (pubRes.gate) {
        steps.gate = {
          ...pubRes.gate,
          epochAdvanced: gateStateToSave?.epochAdvanced ?? true,
          setHeadCommitCommand: setHeadCommitDisplayCommand,
          setHeadCommitArgs,
        };
        if (!dryRun && gateStateToSave) {
          await saveGateState(cfg.gate.stateFileAbs, {
            version: gateStateToSave.version,
            collection: gateStateToSave.collection,
            maxEpochs: gateStateToSave.maxEpochs,
            epoch: gateStateToSave.epoch,
            headCommit: gateStateToSave.headCommit,
            holdersFingerprint: gateStateToSave.holdersFingerprint,
            updatedAt: gateStateToSave.updatedAt,
          });
        }
        log(
          `  Gate: encrypted ${pubRes.gate.encryptedFiles.length} file(s) under ${pubRes.gate.paths.join(", ")} ` +
            `(epoch ${pubRes.gate.epoch}, ${pubRes.gate.liveTickets} live ticket(s), ` +
            `${pubRes.gate.skippedExpiredTickets} expired skipped, head_commit=${pubRes.gate.headCommit.slice(0, 16)}...)`,
        );
      }
      rootCid = pubRes.rootCid;
      rootSha256 = pubRes.rootSha256;
      lnsUnchanged = pubRes.unchanged;

      if (dryRun) {
        log(
          `  [dry-run] Would upload ${pubRes.uploadedFiles.length} file(s) and ${pubRes.uploadedFolders.length} folder list(s)` +
            ` (${pubRes.reusedFiles.length} file(s) and ${pubRes.reusedFolders.length} folder(s) reused).`,
        );
      } else if (pubRes.unchanged) {
        log(`  No LNS changes (0 uploads; existing root ${rootCid} reused).`);
      } else {
        log(
          `  Uploaded ${pubRes.uploadedFiles.length} file(s) and ${pubRes.uploadedFolders.length} folder list(s);` +
            ` reused ${pubRes.reusedFiles.length} file(s) and ${pubRes.reusedFolders.length} folder(s).`,
        );
        log(`  Root CID: ${rootCid} (sha256=${rootSha256})`);
      }
    } catch (err) {
      const message = `LNS upload failed: ${err.message}. Neither https nor on-chain lns:// was updated.`;
      log(`  ERROR: ${message}`);
      return {
        ok: false,
        dryRun,
        name: cfg.name,
        failedStep: "lns_upload",
        ahead: null,
        rootCid: null,
        rootSha256: null,
        message,
        finishCommand: "lns publish",
        steps,
      };
    }
  }

  const displayCid = rootCid || "<CID-computed-on-real-publish>";
  const displaySha = rootSha256 || "<SHA256-computed-on-real-publish>";
  const namesArgs = buildNamesProfileArgs(cfg.name, {
    rootCid: displayCid,
    rootSha256: displaySha,
    avatar: avatarArg,
    gate: cfg.gate ? { collection: cfg.gate.collection, paths: cfg.gate.paths } : null,
  });
  const namesDisplayCommand = formatNamesCliCommand(cfg.names, namesArgs);

  // ---------------------------------------------------------------------------
  // Step 3: Proof (<folder>/.well-known/lns.json)
  // ---------------------------------------------------------------------------
  if (lnsOnly) {
    log("[3/6] Proof: skipped (--lns-only)");
    steps.proof = { skipped: true };
  } else if (!rootCid && !dryRun) {
    log("[3/6] Proof: skipped (no LNS root CID available for --https-only)");
    steps.proof = { skipped: true, reason: "no root CID" };
  } else {
    log(`[3/6] Proof: ${join(cfg.folderAbs, PROOF_REL_PATH)}`);
    try {
      const proofRes = await writeProofFile(cfg.folderAbs, {
        name: cfg.name,
        rootCid: displayCid,
        rootSha256: displaySha,
        publishedAt,
        dryRun,
      });
      steps.proof = proofRes;
      if (dryRun) {
        if (proofRes.unchanged) {
          log(`  [dry-run] Proof already up to date for root ${displayCid}.`);
        } else {
          log(`  [dry-run] Would write ${proofRes.path} for root ${displayCid}.`);
        }
      } else if (proofRes.unchanged) {
        log(`  Proof already up to date for root ${rootCid}.`);
      } else {
        log(`  Wrote ${proofRes.path} (kept for https; never enters LNS tree).`);
      }
    } catch (err) {
      const ahead = !httpsOnly && steps.lnsUpload && !steps.lnsUpload.unchanged ? "lns" : null;
      const message =
        `Failed to write ${PROOF_REL_PATH}: ${err.message}.` +
        (ahead === "lns" ? ` LNS Storage is ahead (uploaded root ${rootCid}); https and chain were not updated.` : "");
      log(`  ERROR: ${message}`);
      return {
        ok: false,
        dryRun,
        name: cfg.name,
        failedStep: "proof",
        ahead,
        rootCid,
        rootSha256,
        message,
        finishCommand: "lns publish",
        steps,
      };
    }
  }

  // ---------------------------------------------------------------------------
  // Step 4: HTTPS deploy (`https.command`)
  // ---------------------------------------------------------------------------
  if (lnsOnly) {
    log("[4/6] https: skipped (--lns-only)");
    steps.https = { skipped: true };
  } else {
    // On a normal dual publish where LNS is unchanged, no favicons were injected, and remote https
    // ALREADY serves this exact root, skip running `https.command` so a second run does nothing.
    let remoteAlreadyMatches = false;
    if (!httpsOnly && lnsUnchanged && faviconsInjected === 0 && rootCid && rootSha256) {
      const remoteBefore = await readRemoteProof(cfg.https.url, { fetchImpl });
      if (
        remoteBefore.ok &&
        remoteBefore.proof.version === 1 &&
        remoteBefore.proof.name === cfg.name &&
        remoteBefore.proof.rootCid === rootCid &&
        remoteBefore.proof.rootSha256 === rootSha256
      ) {
        remoteAlreadyMatches = true;
      }
    }

    if (remoteAlreadyMatches) {
      log(`[4/6] https: already serves root ${rootCid}; skipping "${cfg.https.command}".`);
      steps.https = { skipped: true, unchanged: true, command: cfg.https.command };
    } else if (dryRun) {
      log(
        `[4/6] https: [dry-run] Would run in ${cfg.repoDir}:\n` +
          `  LNS_ROOT_CID=${displayCid} LNS_ROOT_SHA256=${displaySha} ${cfg.https.command}`,
      );
      steps.https = {
        dryRun: true,
        skipped: false,
        command: cfg.https.command,
        env: { LNS_ROOT_CID: displayCid, LNS_ROOT_SHA256: displaySha },
      };
    } else {
      log(`[4/6] https: running "${cfg.https.command}" in ${cfg.repoDir}`);
      const cmdEnv = {
        ...process.env,
        LNS_ROOT_CID: rootCid || "",
        LNS_ROOT_SHA256: rootSha256 || "",
      };
      const execFn = runCommand || defaultExecShellCommand;
      const res = await execFn(cfg.https.command, {
        cwd: cfg.repoDir,
        env: cmdEnv,
        capture: captureOutput,
      });
      steps.https = {
        skipped: false,
        command: cfg.https.command,
        code: res.code,
        signal: res.signal || null,
        error: res.error || null,
      };

      if (res.code !== 0) {
        const detail = res.error ? res.error : `exit code ${res.code}`;
        const ahead = httpsOnly ? null : "lns";
        const finishCommand = httpsOnly
          ? "lns publish --https-only"
          : lnsUnchanged
            ? "lns publish --https-only"
            : "lns publish";
        const message = httpsOnly
          ? `https command failed (${detail}).`
          : lnsUnchanged
            ? `https command failed (${detail}). ` +
              `LNS is ahead (lns://${cfg.name} already serves root ${rootCid}; https deploy failed). ` +
              `To finish: fix https.command and re-run \`${finishCommand}\`.`
            : `https command failed (${detail}). Stopped before on-chain signing. ` +
              `LNS is ahead (root ${rootCid} is uploaded to Logos Storage; https failed and on-chain lns://${cfg.name} was not updated). ` +
              `To finish: fix https.command and re-run \`${finishCommand}\`.`;
        log(`  ERROR: ${message}`);
        return {
          ok: false,
          dryRun,
          name: cfg.name,
          failedStep: "https",
          ahead,
          rootCid,
          rootSha256,
          message,
          finishCommand,
          steps,
        };
      }
      log("  OK: https command succeeded.");

      // `httpsExcludesGated` is checked, not trusted: every members' file must be unreachable
      // as plain text on the https host after the deploy.
      if (cfg.gate) {
        const leaks = await probeHttpsForGatedPlaintext(cfg.https.url, cfg.folderAbs, cfg.gate.paths, { fetchImpl });
        steps.https.gateProbe = { checked: leaks.checked, leaks: leaks.found.map((l) => l.url) };
        if (leaks.found.length > 0) {
          const message =
            `https serves members' pages in plain text: ${leaks.found.map((l) => l.url).join(", ")}. ` +
            `Take them down now (remove the gated folders from the https deploy), then re-run \`lns publish\`. ` +
            `Stopped before on-chain signing.`;
          log(`  ERROR: ${message}`);
          return {
            ok: false,
            dryRun,
            name: cfg.name,
            failedStep: "https",
            ahead: httpsOnly ? null : "lns",
            rootCid,
            rootSha256,
            message,
            finishCommand: "lns publish",
            steps,
          };
        }
        log(`  OK: none of the ${leaks.checked} members' URLs serve plain text on ${cfg.https.url}.`);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Step 5: Sign (`names` CLI)
  // ---------------------------------------------------------------------------
  if (httpsOnly) {
    log("[5/6] Sign: skipped (--https-only)");
    steps.sign = { skipped: true };
  } else {
    const avatarAlreadyMatches =
      !avatarArg ||
      Boolean(
        currentOnChain &&
          currentOnChain.texts &&
          typeof currentOnChain.texts.avatar === "string" &&
          currentOnChain.texts.avatar === iconRes.dataUrl,
      );
    const gateAlreadyMatches =
      !cfg.gate ||
      Boolean(
        currentOnChain &&
          currentOnChain.texts &&
          currentOnChain.texts.gate === "nft" &&
          String(currentOnChain.texts["gate.collection"] || "").toLowerCase() === cfg.gate.collection &&
          currentOnChain.texts["gate.paths"] === cfg.gate.paths.join(","),
      );
    const chainAlreadyMatches = Boolean(
      !dryRun &&
        rootCid &&
        rootSha256 &&
        currentOnChain &&
        currentOnChain.cid === rootCid &&
        currentOnChain.cidSha256 &&
        currentOnChain.cidSha256.toLowerCase() === rootSha256.toLowerCase() &&
        currentOnChain.cidType === "links" &&
        avatarAlreadyMatches &&
        gateAlreadyMatches,
    );
    const dryRunAlreadyMatches = Boolean(
      dryRun &&
        lnsUnchanged &&
        rootCid &&
        rootSha256 &&
        currentOnChain &&
        currentOnChain.cid === rootCid &&
        currentOnChain.cidSha256 &&
        currentOnChain.cidSha256.toLowerCase() === rootSha256.toLowerCase() &&
        currentOnChain.cidType === "links" &&
        avatarAlreadyMatches &&
        gateAlreadyMatches,
    );

    if (chainAlreadyMatches || dryRunAlreadyMatches) {
      log(`[5/6] Sign: on-chain lns://${cfg.name} already points to root ${rootCid}; no transaction needed.`);
      steps.sign = { skipped: true, unchanged: true, command: namesDisplayCommand };
    } else if (dryRun) {
      log(
        `[5/6] Sign: [dry-run] Would run (expected fee ${EXPECTED_PROFILE_UPDATE_FEE}):\n` +
          `  ${namesDisplayCommand}`,
      );
      steps.sign = {
        dryRun: true,
        skipped: false,
        command: namesDisplayCommand,
        args: namesArgs,
        expectedFee: EXPECTED_PROFILE_UPDATE_FEE,
      };
    } else {
      log(`[5/6] Sign: updating lns://${cfg.name} on chain (expected fee ${EXPECTED_PROFILE_UPDATE_FEE})`);
      log(`  Command: ${namesDisplayCommand}`);

      let approved = Boolean(yes);
      if (!approved) {
        const ask = confirm || ((info) => defaultConfirmPrompt({ ...info, log }));
        approved = Boolean(
          await ask({
            command: cfg.names,
            args: namesArgs,
            displayCommand: namesDisplayCommand,
            expectedFee: EXPECTED_PROFILE_UPDATE_FEE,
            name: cfg.name,
            rootCid,
            rootSha256,
            avatar: avatarArg,
          }),
        );
      }

      if (!approved) {
        const ahead = lnsOnly ? "lns_storage" : "https";
        const message = lnsOnly
          ? `Signing cancelled by user. LNS Storage holds root ${rootCid}, but on-chain lns://${cfg.name} was not updated. To finish: ${namesDisplayCommand}`
          : `Signing cancelled by user. https is ahead (serves root ${rootCid}; on-chain lns://${cfg.name} was not updated). To finish: ${namesDisplayCommand}`;
        log(`  STOPPED: ${message}`);
        steps.sign = {
          skipped: true,
          declined: true,
          command: namesDisplayCommand,
          args: namesArgs,
          expectedFee: EXPECTED_PROFILE_UPDATE_FEE,
        };
        return {
          ok: false,
          dryRun,
          name: cfg.name,
          failedStep: "sign",
          ahead,
          rootCid,
          rootSha256,
          message,
          finishCommand: namesDisplayCommand,
          steps,
        };
      }

      const execNames = runNames || defaultExecNamesCli;
      const res = await execNames(cfg.names, namesArgs, {
        cwd: cfg.repoDir,
        env: process.env,
        capture: captureOutput,
      });
      steps.sign = {
        skipped: false,
        command: namesDisplayCommand,
        args: namesArgs,
        expectedFee: EXPECTED_PROFILE_UPDATE_FEE,
        code: res.code,
        signal: res.signal || null,
        error: res.error || null,
      };

      if (res.code !== 0) {
        const detail = res.error ? res.error : `exit code ${res.code}`;
        const ahead = lnsOnly ? "lns_storage" : "https";
        const message = lnsOnly
          ? `names CLI failed (${detail}). LNS Storage holds root ${rootCid}, but on-chain lns://${cfg.name} was not updated. To finish: ${namesDisplayCommand}`
          : `names CLI failed (${detail}). https is ahead (serves root ${rootCid}; on-chain lns://${cfg.name} was not updated). To finish: ${namesDisplayCommand}`;
        log(`  ERROR: ${message}`);
        return {
          ok: false,
          dryRun,
          name: cfg.name,
          failedStep: "sign",
          ahead,
          rootCid,
          rootSha256,
          message,
          finishCommand: namesDisplayCommand,
          steps,
        };
      }
      log("  OK: names CLI succeeded.");
      if (steps.gate && steps.gate.setHeadCommitCommand) {
        if (runLezNft) {
          const headRes = await runLezNft(cfg.gate.lezNft, steps.gate.setHeadCommitArgs, {
            cwd: cfg.repoDir,
            env: process.env,
            capture: captureOutput,
          });
          steps.gate.setHeadCommitResult = {
            code: headRes.code,
            error: headRes.error || null,
          };
          if (headRes.code !== 0) {
            const detail = headRes.error ? headRes.error : `exit code ${headRes.code}`;
            log(
              `  WARN [gate-head-commit]: SetHeadCommit failed (${detail}). Run manually: ${steps.gate.setHeadCommitCommand}`,
            );
          } else {
            log(`  OK: SetHeadCommit updated on chain (epoch ${steps.gate.epoch}).`);
          }
        } else {
          log(`  Gate head commit (run with collection creator key): ${steps.gate.setHeadCommitCommand}`);
        }
      }

      // Optional origin siteCache invalidation + Cloudflare cache purge for the subdomain gateway
      // (no-op when GATEWAY_ORIGIN_URL / GATEWAY_CF_ZONE / token files are unset)
      const changedPaths = ["/"];
      if (steps.lnsUpload && Array.isArray(steps.lnsUpload.uploadedFiles)) {
        for (const f of steps.lnsUpload.uploadedFiles) {
          if (f && typeof f.path === "string") changedPaths.push(f.path);
        }
      }
      if (steps.lnsUpload && Array.isArray(steps.lnsUpload.uploadedFolders)) {
        for (const d of steps.lnsUpload.uploadedFolders) {
          if (d && typeof d.path === "string") {
            changedPaths.push(d.path === "/" ? "/" : `${d.path.replace(/\/+$/, "")}/`);
          }
        }
      }
      const purgeRes = await purgeGatewayHost(cfg.name, {
        paths: changedPaths,
        fetchImpl,
      });
      steps.gatewayPurge = purgeRes;
      if (!purgeRes.skipped) {
        if (purgeRes.originError) {
          log(`  WARN [gateway-purge]: Origin siteCache invalidation failed for ${cfg.name}: ${purgeRes.originError}`);
        }
        if (purgeRes.ok) {
          const originNote = purgeRes.originInvalidated ? " (origin cache invalidated)" : "";
          if (purgeRes.host) {
            log(`  Gateway cache purged for ${purgeRes.host} (${purgeRes.purgedUrls.length} URL(s))${originNote}.`);
          } else if (purgeRes.originInvalidated) {
            log(`  Gateway origin cache invalidated for ${cfg.name}.`);
          }
        } else {
          log(`  WARN [gateway-purge]: Cloudflare cache purge failed for ${purgeRes.host || cfg.name}: ${purgeRes.error}`);
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Step 6: Verify
  // ---------------------------------------------------------------------------
  if (dryRun) {
    const verifyTargets = [];
    if (!lnsOnly) {
      verifyTargets.push(`${cfg.https.url}/.well-known/lns.json`);
      const pageUrl =
        check.samplePagePath === "/index.html"
          ? `${cfg.https.url}/`
          : `${cfg.https.url}${check.samplePagePath || "/"}`;
      verifyTargets.push(pageUrl);
    }
    if (!httpsOnly) {
      verifyTargets.push(`lns://${cfg.name} on ${cfg.rpc}`);
    }
    log(`[6/6] Verify: [dry-run] Would verify ${verifyTargets.join(", ")}.`);
    steps.verify = { dryRun: true, targets: verifyTargets };
    const message = lnsUnchanged
      ? `Dry run complete for ${cfg.name} (no changes; root ${displayCid}).`
      : `Dry run complete for ${cfg.name} (nothing uploaded, written, deployed, or signed).`;
    log(message);
    return {
      ok: true,
      dryRun: true,
      name: cfg.name,
      failedStep: null,
      ahead: null,
      rootCid,
      rootSha256,
      message,
      finishCommand: null,
      steps,
    };
  }

  log("[6/6] Verify: checking live https and on-chain lns://...");
  const verify = await verifyPublishedSite({
    name: cfg.name,
    httpsUrl: cfg.https?.url || null,
    expectedCid: rootCid,
    expectedSha256: rootSha256,
    samplePagePath: check.samplePagePath || "/index.html",
    rpc: cfg.rpc,
    registry: cfg.registry,
    namesDisplayCommand,
    httpsCommand: cfg.https?.command || null,
    fetchImpl,
    now: typeof now === "function" ? now() : now,
    lnsOnly,
    httpsOnly,
  });
  steps.verify = verify;

  if (!verify.ok) {
    log(`  ERROR: ${verify.message}`);
    if (verify.finishCommand) {
      log(`  To finish: ${verify.finishCommand}`);
    }
    return {
      ok: false,
      dryRun: false,
      name: cfg.name,
      failedStep: "verify",
      ahead: verify.ahead,
      rootCid,
      rootSha256,
      message: verify.message,
      finishCommand: verify.finishCommand,
      steps,
    };
  }

  log(`  OK: ${verify.message}`);
  return {
    ok: true,
    dryRun: false,
    name: cfg.name,
    failedStep: null,
    ahead: null,
    rootCid,
    rootSha256,
    message: verify.message,
    finishCommand: null,
    steps,
  };
}

export function parseSinglePublishArgs(argv) {
  const positional = [];
  const flags = {
    dryRun: false,
    lnsOnly: false,
    httpsOnly: false,
    yes: false,
    strict: false,
    noAvatar: false,
    noA11y: false,
    json: false,
    help: false,
    config: null,
    storage: undefined,
    rpc: undefined,
    registry: undefined,
    names: undefined,
    icon: undefined,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const rawArg = argv[i];
    let arg = rawArg;
    let inlineVal;
    if (rawArg.startsWith("--") && rawArg.includes("=")) {
      const eq = rawArg.indexOf("=");
      arg = rawArg.slice(0, eq);
      inlineVal = rawArg.slice(eq + 1);
    }

    const readValue = (flagName) => {
      if (inlineVal !== undefined) {
        if (!inlineVal) throw new Error(`Missing value for ${flagName}`);
        return inlineVal;
      }
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) {
        throw new Error(`Missing value for ${flagName}`);
      }
      i += 1;
      return next;
    };

    if (arg === "-y" || arg === "--yes") {
      flags.yes = true;
    } else if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "--dry-run") {
      flags.dryRun = true;
    } else if (arg === "--lns-only") {
      flags.lnsOnly = true;
    } else if (arg === "--https-only") {
      flags.httpsOnly = true;
    } else if (arg === "--strict") {
      flags.strict = true;
    } else if (arg === "--no-avatar") {
      flags.noAvatar = true;
    } else if (arg === "--no-a11y") {
      flags.noA11y = true;
    } else if (arg === "--json") {
      flags.json = true;
    } else if (arg === "--config") {
      flags.config = readValue("--config");
    } else if (arg === "--storage") {
      flags.storage = readValue("--storage");
    } else if (arg === "--rpc" || arg === "--sequencer") {
      flags.rpc = readValue(arg);
    } else if (arg === "--registry") {
      flags.registry = readValue("--registry");
    } else if (arg === "--names") {
      flags.names = readValue("--names");
    } else if (arg === "--icon") {
      flags.icon = readValue("--icon");
    } else if (arg.startsWith("--")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      positional.push(rawArg);
    }
  }

  return { positional, flags };
}

export function formatSinglePublishUsage() {
  return [
    "Usage: lns publish [options]",
    "",
    "Publishes the same site folder (configured in lns.json) to https:// and lns://.",
    "",
    "Options:",
    "  --dry-run          Print every step and command without uploading, writing, deploying, or signing",
    "  --lns-only         Upload to Logos Storage, sign on chain, and verify lns:// only",
    "  --https-only       Write proof (if known), run https.command, and verify https:// only",
    "  --yes, -y          Skip confirmation prompt before running the names CLI",
    "  --strict           Treat LNS browser compatibility warnings and accessibility errors as blocking",
    "  --no-a11y          Skip the accessibility checks (contrast, headings, names, lang/title/zoom)",
    "  --no-avatar        Disable setting --avatar on the names profile update (keeps existing avatar)",
    "  --icon <PATH>      Override site icon path (used as https favicon and LNS avatar)",
    "  --config <PATH>    Path to lns.json (default: ./lns.json)",
    "  --storage <URL>    Override Logos Storage API URL (with or without /api/storage/v1)",
    "  --rpc <URL>        Override LEZ 0.4 RPC URL",
    "  --registry <ID>    Override LNS registry program ID",
    "  --names <CMD>      Override names CLI command or path",
    "  --json             Print machine-readable JSON result",
    "  --help, -h         Show this help",
  ].join("\n");
}

export async function runSinglePublishCli(
  argv,
  { cwd = process.cwd(), fetchImpl = fetch, log = console.log, errLog = console.error } = {},
) {
  let parsed;
  try {
    parsed = parseSinglePublishArgs(argv);
  } catch (err) {
    errLog(err.message);
    errLog("");
    errLog(formatSinglePublishUsage());
    return 1;
  }

  const { positional, flags } = parsed;
  if (flags.help) {
    log(formatSinglePublishUsage());
    return 0;
  }
  if (positional.length > 0) {
    errLog(
      `Unexpected positional argument(s): ${positional.join(" ")} (use \`lns publish\` with lns.json, or \`lns publish <folder> <name>\`).`,
    );
    errLog("");
    errLog(formatSinglePublishUsage());
    return 1;
  }

  const overrides = {};
  if (flags.storage !== undefined) overrides.storage = flags.storage;
  if (flags.rpc !== undefined) overrides.rpc = flags.rpc;
  if (flags.registry !== undefined) overrides.registry = flags.registry;
  if (flags.names !== undefined) overrides.names = flags.names;
  if (flags.icon !== undefined) overrides.icon = flags.icon;

  const lines = [];
  const collectLog = flags.json ? (line) => lines.push(line) : log;

  try {
    const result = await singlePublish({
      configPath: flags.config || null,
      cwd,
      dryRun: flags.dryRun,
      lnsOnly: flags.lnsOnly,
      httpsOnly: flags.httpsOnly,
      yes: flags.yes,
      strict: flags.strict,
      noAvatar: flags.noAvatar,
      a11y: !flags.noA11y,
      altFix:
        !flags.yes && !flags.json && !flags.dryRun && process.stdin.isTTY && process.stdout.isTTY
          ? defaultAltFixPrompts()
          : null,
      overrides,
      fetchImpl,
      log: collectLog,
    });
    if (flags.json) {
      log(JSON.stringify(result, null, 2));
    }
    return result.ok ? 0 : 1;
  } catch (err) {
    if (flags.json) {
      log(JSON.stringify({ ok: false, error: err.message }, null, 2));
    } else {
      errLog(`Error: ${err.message}`);
    }
    return 1;
  }
}
