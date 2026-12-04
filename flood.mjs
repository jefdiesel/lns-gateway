// Flood survival primitives for the LNS subdomain gateway:
// - Bounded LRU cache (with optional per-entry TTL)
// - Strict Argon2id concurrency semaphore with bounded wait queue
// - Unknown-name LEZ RPC token bucket
// - Persistent known-names index on disk (bypassing Argon2id forever for real names)
// - Single-flight deduplication and FloodGuard orchestration

import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { dirname } from "node:path";

import { isValidName } from "./derive.mjs";

const HEX64_RE = /^[0-9a-f]{64}$/i;

function bytesToHex(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
}

function hexToBytes(hex) {
  const buf = Buffer.from(hex, "hex");
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

/**
 * Bounded LRU cache backed by JS Map insertion order, with optional TTL.
 */
export class LruCache {
  constructor(maxEntries = 1000) {
    this.maxEntries = Math.max(1, Number(maxEntries) || 1000);
    this._map = new Map();
  }

  get size() {
    return this._map.size;
  }

  get(key, now = Date.now()) {
    const entry = this._map.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt !== null && now >= entry.expiresAt) {
      this._map.delete(key);
      return undefined;
    }
    this._map.delete(key);
    this._map.set(key, entry);
    return entry.value;
  }

  peek(key, now = Date.now()) {
    const entry = this._map.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt !== null && now >= entry.expiresAt) {
      this._map.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key, value, ttlMs = null, now = Date.now()) {
    if (this._map.has(key)) {
      this._map.delete(key);
    } else {
      while (this._map.size >= this.maxEntries) {
        const oldest = this._map.keys().next().value;
        this._map.delete(oldest);
      }
    }
    const expiresAt = Number.isFinite(ttlMs) && ttlMs > 0 ? now + ttlMs : null;
    this._map.set(key, { value, expiresAt });
    return this;
  }

  has(key, now = Date.now()) {
    return this.get(key, now) !== undefined;
  }

  delete(key) {
    return this._map.delete(key);
  }

  clear() {
    this._map.clear();
  }

  values() {
    return Array.from(this._map.values(), (entry) => entry.value);
  }
}

export class FloodBusyError extends Error {
  constructor(message = "Gateway is busy", { retryAfterSeconds = 5, reason = "busy" } = {}) {
    super(message);
    this.name = "FloodBusyError";
    this.code = "GATEWAY_BUSY";
    this.status = 503;
    this.retryAfterSeconds = retryAfterSeconds;
    this.reason = reason;
  }
}

/**
 * Concurrency semaphore with a small bounded wait queue.
 * Rejects overflow immediately with FloodBusyError so Argon2id memory stays flat under floods.
 */
export class Argon2Semaphore {
  constructor({ maxConcurrent = 2, maxQueue = 16, retryAfterSeconds = 5 } = {}) {
    this.maxConcurrent = Math.max(1, Number(maxConcurrent) || 2);
    this.maxQueue = Math.max(0, Number(maxQueue) ?? 16);
    this.retryAfterSeconds = Math.max(1, Number(retryAfterSeconds) || 5);
    this.active = 0;
    this.peakActive = 0;
    this._queue = [];
  }

  get queued() {
    return this._queue.length;
  }

  acquire() {
    if (this.active < this.maxConcurrent) {
      this.active += 1;
      if (this.active > this.peakActive) this.peakActive = this.active;
      return Promise.resolve(this._makeRelease());
    }
    if (this._queue.length >= this.maxQueue) {
      return Promise.reject(
        new FloodBusyError("Too many new-name lookups in progress; please retry shortly.", {
          retryAfterSeconds: this.retryAfterSeconds,
          reason: "semaphore_full",
        }),
      );
    }
    return new Promise((resolve) => {
      this._queue.push(resolve);
    });
  }

  _makeRelease() {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this._queue.shift();
      if (next) {
        next(this._makeRelease());
      } else {
        this.active = Math.max(0, this.active - 1);
      }
    };
  }
}

/**
 * Token bucket rate limiter for unknown-name LEZ RPC lookups.
 */
export class TokenBucket {
  constructor({ ratePerSec = 20, burst = 20, now = Date.now() } = {}) {
    this.ratePerSec = Math.max(0.1, Number(ratePerSec) || 20);
    this.burst = Math.max(1, Number(burst) || Math.ceil(this.ratePerSec));
    this.tokens = this.burst;
    this.lastRefillMs = now;
  }

  take(now = Date.now()) {
    const elapsedSec = Math.max(0, (now - this.lastRefillMs) / 1000);
    if (elapsedSec > 0) {
      this.tokens = Math.min(this.burst, this.tokens + elapsedSec * this.ratePerSec);
      this.lastRefillMs = now;
    }
    if (this.tokens >= 1) {
      this.tokens -= 1;
      return true;
    }
    return false;
  }
}

/**
 * Deduplicates concurrent identical async operations by key.
 */
export class SingleFlight {
  constructor() {
    this._inflight = new Map();
  }

  get size() {
    return this._inflight.size;
  }

  run(key, fn) {
    if (this._inflight.has(key)) {
      return this._inflight.get(key);
    }
    const promise = Promise.resolve()
      .then(fn)
      .finally(() => {
        if (this._inflight.get(key) === promise) {
          this._inflight.delete(key);
        }
      });
    this._inflight.set(key, promise);
    return promise;
  }
}

/**
 * Persistent index of known, real on-chain LNS names and their deterministic Argon2id `{ id, key }`.
 * Known names bypass Argon2id and unknown-name rate limits completely, even during a flood.
 */
export class KnownNamesIndex {
  constructor({ filePath = "", maxEntries = 100_000, logError = (msg) => console.error(msg) } = {}) {
    this.filePath = String(filePath || "").trim();
    this.maxEntries = Math.max(1, Number(maxEntries) || 100_000);
    this._logError = typeof logError === "function" ? logError : (msg) => console.error(msg);
    this._map = new Map();
    this._loaded = false;
    this._savePromise = null;
    this._dirty = false;
  }

  get size() {
    return this._map.size;
  }

  async load() {
    this._loaded = true;
    if (!this.filePath) return;
    let raw;
    try {
      raw = await readFile(this.filePath, "utf-8");
    } catch (err) {
      if (err && err.code === "ENOENT") return;
      throw err;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    const entries = parsed && typeof parsed === "object" && parsed.names && typeof parsed.names === "object"
      ? parsed.names
      : parsed;
    if (!entries || typeof entries !== "object" || Array.isArray(entries)) return;

    for (const [name, rec] of Object.entries(entries)) {
      if (!isValidName(name)) continue;
      if (!rec || typeof rec !== "object") continue;
      const idHex = typeof rec.id === "string" ? rec.id.trim().toLowerCase() : "";
      const keyHex = typeof rec.key === "string" ? rec.key.trim().toLowerCase() : "";
      if (!HEX64_RE.test(idHex) || !HEX64_RE.test(keyHex)) continue;
      const slotHex = typeof rec.slotId === "string" ? rec.slotId.trim().toLowerCase() : "";
      const parentSlotHex = typeof rec.parentSlotId === "string" ? rec.parentSlotId.trim().toLowerCase() : "";
      this._setMemory(name, {
        id: hexToBytes(idHex),
        key: hexToBytes(keyHex),
        ...(HEX64_RE.test(slotHex) ? { slotId: hexToBytes(slotHex) } : {}),
        ...(HEX64_RE.test(parentSlotHex) ? { parentSlotId: hexToBytes(parentSlotHex) } : {}),
      });
    }
  }

  _setMemory(name, derived) {
    if (this._map.has(name)) {
      this._map.delete(name);
    } else {
      while (this._map.size >= this.maxEntries) {
        const oldest = this._map.keys().next().value;
        this._map.delete(oldest);
      }
    }
    this._map.set(name, {
      id: derived.id instanceof Uint8Array ? derived.id : new Uint8Array(derived.id),
      key: derived.key instanceof Uint8Array ? derived.key : new Uint8Array(derived.key),
      ...(derived.slotId ? { slotId: derived.slotId instanceof Uint8Array ? derived.slotId : new Uint8Array(derived.slotId) } : {}),
      ...(derived.parentSlotId ? { parentSlotId: derived.parentSlotId instanceof Uint8Array ? derived.parentSlotId : new Uint8Array(derived.parentSlotId) } : {}),
    });
  }

  get(name) {
    const val = this._map.get(name);
    if (!val) return null;
    // Touch LRU recency
    this._map.delete(name);
    this._map.set(name, val);
    return val;
  }

  has(name) {
    return this._map.has(name);
  }

  add(name, derived) {
    if (!isValidName(name) || !derived?.id || !derived?.key) return;
    const existed = this._map.has(name);
    this._setMemory(name, derived);
    if (!existed && this.filePath) {
      this._dirty = true;
      this._scheduleSave();
    }
  }

  delete(name) {
    const deleted = this._map.delete(name);
    if (deleted && this.filePath) {
      this._dirty = true;
      this._scheduleSave();
    }
    return deleted;
  }

  _scheduleSave() {
    if (this._savePromise) return;
    this._savePromise = this._flushLoop()
      .catch((err) => {
        this._logError(`known-names flush failed: ${err?.message || err}`);
      })
      .finally(() => {
        this._savePromise = null;
        if (this._dirty) this._scheduleSave();
      });
  }

  async _flushLoop() {
    while (this._dirty && this.filePath) {
      this._dirty = false;
      const names = {};
      for (const [name, { id, key, slotId, parentSlotId }] of this._map.entries()) {
        names[name] = {
          id: bytesToHex(id),
          key: bytesToHex(key),
          ...(slotId ? { slotId: bytesToHex(slotId) } : {}),
          ...(parentSlotId ? { parentSlotId: bytesToHex(parentSlotId) } : {}),
        };
      }
      const payload = JSON.stringify({ version: 1, names }, null, 2) + "\n";
      let tmpPath = "";
      try {
        await mkdir(dirname(this.filePath), { recursive: true });
        tmpPath = `${this.filePath}.tmp.${process.pid}.${Date.now()}`;
        await writeFile(tmpPath, payload, "utf-8");
        await rename(tmpPath, this.filePath);
      } catch (err) {
        if (tmpPath) {
          await unlink(tmpPath).catch(() => {});
        }
        throw err;
      }
    }
  }

  async flush() {
    if (this._dirty && this.filePath) {
      this._scheduleSave();
    }
    if (this._savePromise) {
      await this._savePromise;
    }
  }
}

/**
 * Coordinates two-tier name resolution under flood pressure:
 * 1. Known names bypass Argon2id and the unknown-name token bucket completely.
 * 2. Recently checked nonexistent names hit the bounded negative LRU (zero Argon2id, zero RPC).
 * 3. Unknown names pass single-flight dedup -> token bucket -> bounded Argon2id semaphore -> LEZ lookup.
 */
export class FloodGuard {
  constructor({
    argon2Concurrency = 2,
    argon2QueueMax = 16,
    unknownRpcRate = 20,
    unknownRpcBurst = 20,
    negativeCacheMax = 50_000,
    // 30 s: repeats of the same missing name stay free, and a name registered just now shows within half a minute.
    negativeCacheTtlMs = 30_000,
    knownNamesPath = "",
    knownNamesMax = 100_000,
    now = () => Date.now(),
    logError = undefined,
  } = {}) {
    this._now = now;
    this.negativeCacheTtlMs = negativeCacheTtlMs;
    this.semaphore = new Argon2Semaphore({
      maxConcurrent: argon2Concurrency,
      maxQueue: argon2QueueMax,
    });
    this.tokenBucket = new TokenBucket({
      ratePerSec: unknownRpcRate,
      burst: unknownRpcBurst,
      now: this._now(),
    });
    this.negativeCache = new LruCache(negativeCacheMax);
    this.knownNames = new KnownNamesIndex({
      filePath: knownNamesPath,
      maxEntries: knownNamesMax,
      ...(logError ? { logError } : {}),
    });
    this.singleFlight = new SingleFlight();
    this.stats = {
      argon2Runs: 0,
      knownBypasses: 0,
      negativeHits: 0,
      busyRejections: 0,
      tokenBucketRejections: 0,
    };
  }

  async init() {
    await this.knownNames.load();
  }

  async flush() {
    await this.knownNames.flush();
  }

  getStats() {
    return {
      ...this.stats,
      argon2Active: this.semaphore.active,
      argon2PeakActive: this.semaphore.peakActive,
      argon2Queued: this.semaphore.queued,
      knownCount: this.knownNames.size,
      negativeCount: this.negativeCache.size,
    };
  }

  /**
   * Resolves a valid bare LNS name using flood controls.
   * `deriveFn(name)` computes `{ id, key }` (Argon2id).
   * `lookupOnChainFn(derived)` queries LEZ and returns `record` or `null`.
   */
  async resolveName(name, { deriveFn, lookupOnChainFn }) {
    const now = this._now();

    // Tier 1: Known name bypasses Argon2id and unknown-name token bucket completely.
    const knownDerived = this.knownNames.get(name);
    if (knownDerived) {
      this.stats.knownBypasses += 1;
      return this.singleFlight.run(`known:${name}`, async () => {
        const record = await lookupOnChainFn(knownDerived);
        if (record) {
          this.negativeCache.delete(name);
          return { found: true, record, derived: knownDerived, knownBypass: true, negativeHit: false };
        }
        // Previously known name expired/removed on chain
        this.knownNames.delete(name);
        this.negativeCache.set(name, true, this.negativeCacheTtlMs, this._now());
        return { found: false, record: null, derived: knownDerived, knownBypass: true, negativeHit: false };
      });
    }

    // Tier 2: Bounded negative LRU stops repeats of nonexistent names with zero CPU/RPC.
    if (this.negativeCache.get(name, now) !== undefined) {
      this.stats.negativeHits += 1;
      return { found: false, record: null, derived: null, knownBypass: false, negativeHit: true };
    }

    // Tier 3: Unknown name — single-flight, token bucket, bounded Argon2id semaphore.
    return this.singleFlight.run(`unknown:${name}`, async () => {
      if (!this.tokenBucket.take(this._now())) {
        this.stats.busyRejections += 1;
        this.stats.tokenBucketRejections += 1;
        throw new FloodBusyError("Rate limit exceeded for new-name lookups; please retry shortly.", {
          retryAfterSeconds: 5,
          reason: "token_bucket",
        });
      }

      let release;
      try {
        release = await this.semaphore.acquire();
      } catch (err) {
        if (err instanceof FloodBusyError) {
          this.stats.busyRejections += 1;
        }
        throw err;
      }

      let derived;
      try {
        this.stats.argon2Runs += 1;
        derived = await deriveFn(name);
      } finally {
        release();
      }

      const record = await lookupOnChainFn(derived);
      if (record) {
        this.knownNames.add(name, derived);
        this.negativeCache.delete(name);
        return { found: true, record, derived, knownBypass: false, negativeHit: false };
      }

      this.negativeCache.set(name, true, this.negativeCacheTtlMs, this._now());
      return { found: false, record: null, derived, knownBypass: false, negativeHit: false };
    });
  }
}
