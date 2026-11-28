// Hot-reloaded blocklist of LNS names and SHA-256 roots/blobs (`GATEWAY_BLOCKLIST`).
// Supports JSON (`{ names, roots, blobs }`) and line-based text formats.
// Blocked names are rejected with HTTP 451 before Argon2id or LEZ lookup.

import { readFile, stat } from "node:fs/promises";
import { isValidName } from "./derive.mjs";

const SHA256_RE = /^[0-9a-f]{64}$/i;
const KNOWN_JSON_KEYS = new Set(["names", "roots", "blobs", "version", "updatedAt", "comment"]);

function parseBlockMap(section, validator, targetMap, sectionName, warnings) {
  if (section === undefined || section === null) return;
  if (Array.isArray(section)) {
    for (const item of section) {
      if (typeof item === "string") {
        const key = item.trim().toLowerCase();
        if (validator(key)) targetMap.set(key, { reason: "" });
        else warnings.push(`invalid ${sectionName} entry ${JSON.stringify(item)}`);
      } else if (item && typeof item === "object" && typeof item.id === "string") {
        const key = item.id.trim().toLowerCase();
        if (validator(key)) targetMap.set(key, { reason: String(item.reason || "") });
        else warnings.push(`invalid ${sectionName} entry ${JSON.stringify(item.id)}`);
      } else {
        warnings.push(`unrecognized ${sectionName} entry ${JSON.stringify(item)}`);
      }
    }
    return;
  }
  if (typeof section === "object") {
    for (const [rawKey, val] of Object.entries(section)) {
      const key = rawKey.trim().toLowerCase();
      if (!validator(key)) {
        warnings.push(`invalid ${sectionName} key ${JSON.stringify(rawKey)}`);
        continue;
      }
      if (typeof val === "string") {
        targetMap.set(key, { reason: val });
      } else if (val && typeof val === "object") {
        targetMap.set(key, { reason: String(val.reason || "") });
      } else if (val) {
        targetMap.set(key, { reason: "" });
      }
    }
    return;
  }
  warnings.push(`invalid ${sectionName} section (expected object or array)`);
}

export function parseBlocklistContent(rawText) {
  const names = new Map();
  const hashes = new Map();
  const warnings = [];
  const text = String(rawText ?? "").trim();
  if (!text) return { names, hashes, warnings };

  if (text.startsWith("{")) {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Blocklist JSON must be an object");
    }
    for (const k of Object.keys(parsed)) {
      if (!KNOWN_JSON_KEYS.has(k)) {
        warnings.push(`unknown top-level blocklist key ${JSON.stringify(k)}`);
      }
    }
    parseBlockMap(parsed.names, isValidName, names, "names", warnings);
    parseBlockMap(parsed.roots, (k) => SHA256_RE.test(k), hashes, "roots", warnings);
    parseBlockMap(parsed.blobs, (k) => SHA256_RE.test(k), hashes, "blobs", warnings);
    return { names, hashes, warnings };
  }

  // Plain text format: one entry per line (`<name>`, `name:<name>`, `root:<sha256>`, `sha256:<sha256>`, or `<64-hex>`)
  const rawLines = text.split(/\r?\n/);
  for (let i = 0; i < rawLines.length; i += 1) {
    const lineNo = i + 1;
    const line = rawLines[i].trim();
    if (!line || line.startsWith("#")) continue;
    const [token, ...rest] = line.split(/\s+/);
    const reason = rest.join(" ").trim();
    const low = token.toLowerCase();
    if (low.startsWith("sha256:") || low.startsWith("root:") || low.startsWith("blob:")) {
      const hash = low.slice(low.indexOf(":") + 1);
      if (SHA256_RE.test(hash)) hashes.set(hash, { reason });
      else warnings.push(`line ${lineNo}: invalid hash entry ${JSON.stringify(token)}`);
    } else if (low.startsWith("name:")) {
      const n = low.slice(5);
      if (isValidName(n)) names.set(n, { reason });
      else warnings.push(`line ${lineNo}: invalid name entry ${JSON.stringify(token)}`);
    } else if (SHA256_RE.test(low)) {
      hashes.set(low, { reason });
    } else if (isValidName(low)) {
      names.set(low, { reason });
    } else {
      warnings.push(`line ${lineNo}: unrecognized blocklist entry ${JSON.stringify(token)}`);
    }
  }
  return { names, hashes, warnings };
}

function diffKeys(prevMap, nextMap) {
  const added = [];
  const removed = [];
  for (const k of nextMap.keys()) {
    if (!prevMap.has(k)) added.push(k);
  }
  for (const k of prevMap.keys()) {
    if (!nextMap.has(k)) removed.push(k);
  }
  return { added, removed };
}

export class Blocklist {
  constructor(
    filePath = "",
    {
      recheckIntervalMs = 1000,
      enoentGraceMs = 10_000,
      now = () => Date.now(),
      logError = (msg) => console.error(msg),
      onChange = null,
    } = {},
  ) {
    this.filePath = String(filePath || "").trim();
    this.recheckIntervalMs = Math.max(0, Number(recheckIntervalMs) || 0);
    this.enoentGraceMs = Math.max(0, Number(enoentGraceMs) || 0);
    this._now = now;
    this._logError = typeof logError === "function" ? logError : (msg) => console.error(msg);
    this._onChange = typeof onChange === "function" ? onChange : null;
    this._names = new Map();
    this._hashes = new Map();
    this._lastMtimeMs = -1;
    this._lastSize = -1;
    this._lastCheckMs = 0;
    this._missingSinceMs = null;
    this._loadedOnce = false;
  }

  _notifyChange(prevNames, prevHashes, nextNames, nextHashes) {
    if (!this._onChange) return;
    const nameDiff = diffKeys(prevNames, nextNames);
    const hashDiff = diffKeys(prevHashes, nextHashes);
    if (
      nameDiff.added.length === 0 &&
      nameDiff.removed.length === 0 &&
      hashDiff.added.length === 0 &&
      hashDiff.removed.length === 0
    ) {
      return;
    }
    try {
      this._onChange({
        addedNames: nameDiff.added,
        removedNames: nameDiff.removed,
        addedHashes: hashDiff.added,
        removedHashes: hashDiff.removed,
      });
    } catch (err) {
      this._logError(`blocklist onChange callback failed: ${err?.message || err}`);
    }
  }

  _handleMissingFile() {
    if (this._names.size === 0 && this._hashes.size === 0) {
      this._lastMtimeMs = -1;
      this._lastSize = -1;
      this._missingSinceMs = null;
      this._loadedOnce = true;
      return;
    }
    const now = this._now();
    if (this._missingSinceMs === null) {
      this._missingSinceMs = now;
      this._logError(
        `blocklist file missing (preserving ${this._names.size} name(s) and ${this._hashes.size} hash(es) during grace window): ${this.filePath}`,
      );
      this._loadedOnce = true;
      return;
    }
    if (this.enoentGraceMs > 0 && now - this._missingSinceMs < this.enoentGraceMs) {
      return;
    }
    // Missing longer than the transient-edit grace window: treat as intentionally deleted.
    const prevNames = this._names;
    const prevHashes = this._hashes;
    this._names = new Map();
    this._hashes = new Map();
    this._lastMtimeMs = -1;
    this._lastSize = -1;
    this._missingSinceMs = null;
    this._loadedOnce = true;
    this._notifyChange(prevNames, prevHashes, this._names, this._hashes);
  }

  async reload() {
    if (!this.filePath) {
      this._names = new Map();
      this._hashes = new Map();
      this._missingSinceMs = null;
      this._loadedOnce = true;
      return;
    }
    let st;
    try {
      st = await stat(this.filePath);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        this._handleMissingFile();
        return;
      }
      this._logError(`blocklist stat failed for ${this.filePath} (keeping previous entries): ${err?.message || err}`);
      return;
    }

    try {
      const raw = await readFile(this.filePath, "utf-8");
      const parsed = parseBlocklistContent(raw);
      for (const w of parsed.warnings) {
        this._logError(`blocklist warning (${this.filePath}): ${w}`);
      }
      const prevNames = this._names;
      const prevHashes = this._hashes;
      const wasLoaded = this._loadedOnce;
      this._names = parsed.names;
      this._hashes = parsed.hashes;
      this._lastMtimeMs = st.mtimeMs;
      this._lastSize = st.size;
      this._missingSinceMs = null;
      this._loadedOnce = true;
      if (wasLoaded) {
        this._notifyChange(prevNames, prevHashes, this._names, this._hashes);
      }
    } catch (err) {
      if (err && err.code === "ENOENT") {
        this._handleMissingFile();
        return;
      }
      // Preserve last known valid blocklist if file is mid-edit or momentarily malformed.
      this._logError(`blocklist reload failed for ${this.filePath} (keeping previous entries): ${err?.message || err}`);
      this._loadedOnce = true;
    }
  }

  async maybeReload() {
    if (!this.filePath) return;
    const now = this._now();
    if (this._loadedOnce && this.recheckIntervalMs > 0 && now - this._lastCheckMs < this.recheckIntervalMs) {
      return;
    }
    this._lastCheckMs = now;
    let st;
    try {
      st = await stat(this.filePath);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        this._handleMissingFile();
        return;
      }
      this._logError(`blocklist stat failed for ${this.filePath} (keeping previous entries): ${err?.message || err}`);
      return;
    }
    if (
      !this._loadedOnce ||
      this._missingSinceMs !== null ||
      st.mtimeMs !== this._lastMtimeMs ||
      st.size !== this._lastSize
    ) {
      await this.reload();
    }
  }

  isNameBlocked(name) {
    const clean = String(name ?? "").trim().toLowerCase();
    const hit = this._names.get(clean);
    return hit ? { blocked: true, reason: hit.reason || "" } : { blocked: false, reason: "" };
  }

  isHashBlocked(sha256) {
    const clean = String(sha256 ?? "").trim().toLowerCase();
    if (!clean) return { blocked: false, reason: "" };
    const hit = this._hashes.get(clean);
    return hit ? { blocked: true, reason: hit.reason || "" } : { blocked: false, reason: "" };
  }
}
