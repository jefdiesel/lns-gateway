// LNS v5–v8 name derivation, AES-256-GCM sealing, SHA-256, binary codecs, and LEZ 0.4 resolver.
// Uses only Node 24+ built-in `node:crypto` (argon2, sha256, aes-256-gcm) and package-free helpers
// from `lns-browser/basecamp/qml/logic.mjs`. Zero npm dependencies.

import crypto from "node:crypto";
import { extractSiteInfo } from "./browser-logic/logic.mjs";

const utf8 = new TextEncoder();

export const MIN_NODE_MAJOR = 24;

export const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export const DERIVE_SALT = "logos-names/v5";
export const DERIVE_PARAMS = Object.freeze({
  t: 3,
  m: 65536,
  p: 1,
  dkLen: 32,
  version: 0x13,
});
export const ID_DOMAIN = "logos-names/v5/id";
export const KEY_DOMAIN = "logos-names/v5/key";
export const NAME_SEED_DOMAIN = "logos-names/v5/name/";
export const PAGE_SEED_DOMAIN = "logos-names/v5/page/";
export const TIER_DOMAIN = "logos-names/v7/tier/";
export const SUBNAME_SEED_DOMAIN = "logos-names/v7/subname/";
export const SUBPAGE_SEED_DOMAIN = "logos-names/v7/subpage/";
export const SITE_DIR_HEADER_DOMAIN = "logos-names/v8/sites-meta";
export const SITE_BUCKET_DOMAIN = "logos-names/v8/sites/";
export const ASSOCIATED_DATA = Object.freeze({
  record: "logos-names/v5/record",
  page: "logos-names/v5/page",
});
export const PDA_PREFIX_TEXT = "/LEE/v0.2/AccountId/PDA/";
export const PDA_PREFIX = pad32(PDA_PREFIX_TEXT);
export const NONCE_LENGTH = 12;
export const TAG_LENGTH = 16;
export const PROFILE_BLOCK = 256;
export const CID_PATTERN = /^[A-Za-z0-9]{8,128}$/;
export const GRACE_MS = 2_592_000_000;
export const MAX_SUBNAME_LEN = 62;
export const LABEL_PATTERN = /^(?!-)[a-z0-9-]{1,32}(?<!-)$/;
export const PRICE_TIER_5 = 0;
export const PRICE_TIER_6_7 = 1;
export const PRICE_TIER_8_PLUS = 2;
export const SITE_BUCKETS = 16;
export const SITE_BUCKET_MAX = 32;

export const DEFAULT_CONFIG = Object.freeze({
  sequencer: "https://testnet.lez.logos.co/",
  registry: "7UDc3BkLYFtZnzrztiui4zZidXAcGYg1LVGbk3xqTB3U",
  storageApi: process.env.LOGOS_STORAGE_API || "",
  network: "lez-testnet",
  // lez-chunk program ids this gateway reads files from (lezchunk.mjs). A file's manifest must be sent
  // to one of these, and its pieces to the same one. Any id here may carry format v1 or v2 files.
  lezChunkPrograms: Object.freeze([
    "G6P3usoP91WiTi8ZnvtMLfPgayK5z8wCtoXqC4uJmCHE", // lez-chunk v1 program (LEZ 0.4.1 testnet)
    // TODO(chunk-v2): add the v2 lez-chunk program id here once it is deployed, e.g.
    // "<v2 program id>", // lez-chunk v2 program (zstd, pieces up to 448 KiB)
  ]),
});

export const DEFAULT_DERIVE_CACHE_MAX = 4096;

class BoundedLruMap {
  constructor(maxEntries = DEFAULT_DERIVE_CACHE_MAX) {
    this.maxEntries = Math.max(1, Number(maxEntries) || DEFAULT_DERIVE_CACHE_MAX);
    this._map = new Map();
  }
  get size() {
    return this._map.size;
  }
  get(key) {
    if (!this._map.has(key)) return undefined;
    const val = this._map.get(key);
    this._map.delete(key);
    this._map.set(key, val);
    return val;
  }
  set(key, val) {
    if (this._map.has(key)) {
      this._map.delete(key);
    } else {
      while (this._map.size >= this.maxEntries) {
        const oldest = this._map.keys().next().value;
        this._map.delete(oldest);
      }
    }
    this._map.set(key, val);
    return this;
  }
  has(key) {
    return this._map.has(key);
  }
  delete(key) {
    return this._map.delete(key);
  }
  clear() {
    this._map.clear();
  }
  setMaxEntries(maxEntries) {
    const cap = Math.max(1, Number(maxEntries) || DEFAULT_DERIVE_CACHE_MAX);
    this.maxEntries = cap;
    while (this._map.size > this.maxEntries) {
      const oldest = this._map.keys().next().value;
      this._map.delete(oldest);
    }
  }
}

// Bounded LRU cache for Argon2id derivations in memory per process.
const deriveCache = new BoundedLruMap(DEFAULT_DERIVE_CACHE_MAX);

export function configureDeriveCache({ maxEntries } = {}) {
  if (maxEntries !== undefined) {
    deriveCache.setMaxEntries(maxEntries);
  }
  return { maxEntries: deriveCache.maxEntries, size: deriveCache.size };
}

export function clearDeriveCache() {
  deriveCache.clear();
}

export function getDeriveCacheSize() {
  return deriveCache.size;
}

/**
 * Checks that the runtime is Node 24 or newer and provides built-in `crypto.argon2`.
 * Never falls back to npm packages.
 */
export function checkNodeVersion(versionString = process.versions.node, cryptoMod = crypto) {
  const raw = String(versionString || "").trim().replace(/^v/i, "");
  const major = Number.parseInt(raw.split(".")[0], 10);
  if (!Number.isInteger(major) || major < MIN_NODE_MAJOR) {
    return {
      ok: false,
      major: Number.isInteger(major) ? major : 0,
      version: raw || "unknown",
      message:
        `lns-gateway requires Node ${MIN_NODE_MAJOR} or newer (built-in node:crypto argon2). ` +
        `Found Node ${raw || "unknown"}. Upgrade Node; do not install npm dependencies.`,
    };
  }
  if (!cryptoMod || typeof cryptoMod.argon2 !== "function") {
    return {
      ok: false,
      major,
      version: raw,
      message:
        `lns-gateway requires Node ${MIN_NODE_MAJOR} or newer with built-in crypto.argon2 (Node 24.7+). ` +
        `Found Node ${raw} without crypto.argon2. Upgrade Node; do not install npm dependencies.`,
    };
  }
  return { ok: true, major, version: raw, message: "" };
}

export function assertSupportedNode(versionString = process.versions.node, cryptoMod = crypto) {
  const status = checkNodeVersion(versionString, cryptoMod);
  if (!status.ok) {
    throw new Error(status.message);
  }
  return status;
}

function pad32(text) {
  const bytes = new Uint8Array(32);
  bytes.set(utf8.encode(text));
  return bytes;
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function sha256Bytes(bytes) {
  const digest = crypto.createHash("sha256").update(bytes).digest();
  return new Uint8Array(digest.buffer, digest.byteOffset, digest.byteLength);
}

export function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

export function base58Encode(bytes) {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  let text = "";
  while (value > 0n) {
    text = BASE58[Number(value % 58n)] + text;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    text = "1" + text;
  }
  return text;
}

export function base58Decode(text) {
  let value = 0n;
  for (const char of text) {
    const digit = BASE58.indexOf(char);
    if (digit < 0) throw new Error(`invalid base58 character: ${char}`);
    value = value * 58n + BigInt(digit);
  }
  const bytes = [];
  while (value > 0n) {
    bytes.unshift(Number(value & 0xffn));
    value >>= 8n;
  }
  for (const char of text) {
    if (char !== "1") break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}

function accountIdBytes(accountId) {
  const bytes = base58Decode(accountId);
  if (bytes.length !== 32) throw new Error(`account ID must be 32 bytes: ${accountId}`);
  return bytes;
}

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

function fromHex(text) {
  if (!/^([0-9a-f]{2})*$/i.test(text)) throw new Error(`invalid hex: ${text}`);
  return Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

/** Normalizes a typed LNS name: trims, ASCII-lowercases, strips `lns://`, `lns:`, `@`, and trailing `.lez`. */
export function normalizeName(input) {
  const lowered = String(input ?? "")
    .trim()
    .replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  let bare = lowered.startsWith("lns://")
    ? lowered.slice(6)
    : lowered.startsWith("lns:")
      ? lowered.slice(4)
      : lowered;
  if (bare.startsWith("@")) bare = bare.slice(1);
  return bare.endsWith(".lez") ? bare.slice(0, -4) : bare;
}

/** Single LNS label: 1–32 chars of `[a-z0-9-]`, no leading/trailing `-`, no `--` anywhere. */
export function isValidLabel(label) {
  return typeof label === "string" && LABEL_PATTERN.test(label) && !label.includes("--");
}

/** Splits a one-level subname `label.parent` (total <= 62 chars), or returns `null`. */
export function splitSubname(name) {
  if (typeof name !== "string" || name.length > MAX_SUBNAME_LEN) return null;
  const dot = name.indexOf(".");
  if (dot < 0 || name.indexOf(".", dot + 1) >= 0) return null;
  const label = name.slice(0, dot);
  const parent = name.slice(dot + 1);
  return isValidLabel(label) && isValidLabel(parent) ? { label, parent } : null;
}

/** Valid top-level LNS label or one-level subname (`label.parent`, max 62 chars, no `--`). */
export function isValidName(name) {
  return isValidLabel(name) || splitSubname(name) !== null;
}

/** Length-based pricing tier for a top-level name: 0 (<=5), 1 (6–7), 2 (8+). */
export function priceTierForLen(len) {
  if (len <= 5) return PRICE_TIER_5;
  if (len <= 7) return PRICE_TIER_6_7;
  return PRICE_TIER_8_PLUS;
}

/** Maps a canonical LNS name (`alice` or `blog.alice`) to its single-label gateway subdomain (`alice` or `blog--alice`). */
export function nameToGatewaySubdomain(name) {
  const clean = normalizeName(name);
  if (!isValidName(clean)) throw new Error(`invalid LNS name: ${name}`);
  const sub = splitSubname(clean);
  return sub ? `${sub.label}--${sub.parent}` : clean;
}

/**
 * Maps a single gateway subdomain label (`alice` or `blog--alice`) to its canonical LNS name.
 * Returns `{ name, label, parent, isSubname }` or `null` if invalid (e.g. `xn--*`, multiple `--`, > 63 chars).
 */
export function gatewaySubdomainToName(rawLabel) {
  const label = String(rawLabel ?? "").trim().toLowerCase();
  if (!label || label.length > 63 || label.includes(".") || label.startsWith("xn--")) return null;
  if (!label.includes("--")) {
    return isValidLabel(label) ? { name: label, label, parent: null, isSubname: false } : null;
  }
  const parts = label.split("--");
  if (parts.length !== 2) return null;
  const [subLabel, parent] = parts;
  if (!isValidLabel(subLabel) || !isValidLabel(parent)) return null;
  const name = `${subLabel}.${parent}`;
  if (name.length > MAX_SUBNAME_LEN) return null;
  return { name, label: subLabel, parent, isSubname: true };
}

export function isValidCid(cid) {
  return typeof cid === "string" && CID_PATTERN.test(cid);
}

/** Normalizes a site-relative path, collapsing traversal (`..`), preserving trailing `/`, and rejecting null bytes. */
export function normalizeSitePath(rawPath) {
  let clean = String(rawPath ?? "/").split(/[?#]/)[0];
  if (clean.includes("\0")) throw new Error("invalid path");
  const hadTrailingSlash = clean.endsWith("/");
  if (!clean.startsWith("/")) clean = "/" + clean;
  const parts = [];
  for (const seg of clean.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (parts.length > 0) parts.pop();
      continue;
    }
    parts.push(seg);
  }
  if (parts.length === 0) return "/";
  return "/" + parts.join("/") + (hadTrailingSlash ? "/" : "");
}

/**
 * Percent-encodes one decoded path segment exactly the way browsers do (WHATWG path percent-encode set, uppercase
 * hex, UTF-8), plus `%` and `\\`. A request path is canonical only when every raw segment equals this encoding of
 * its decoded form, so each file has exactly one URL (and one Cloudflare cache key).
 */
export function encodePathSegment(decoded) {
  let out = "";
  for (const ch of String(decoded)) {
    const cp = ch.codePointAt(0);
    if (cp > 0x20 && cp < 0x7f && !'"#<>?`{}%\\/'.includes(ch)) {
      out += ch;
    } else {
      for (const b of Buffer.from(ch, "utf-8")) out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

/** Re-encodes every segment of a local path in canonical form (decoding existing escapes first). */
export function canonicalizePathString(path) {
  return String(path)
    .split("/")
    .map((seg) => {
      let decoded = seg;
      try {
        decoded = decodeURIComponent(seg);
      } catch {
        // keep a malformed escape as literal text
      }
      if (decoded.includes("/")) return seg;
      return encodePathSegment(decoded);
    })
    .join("/");
}

/** Parses an `lns://` or `cid://` URL (including one-level subnames `lns://blog.alice/path`) and normalizes its path. */
export function parseLnsUrl(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) throw new Error("enter an LNS name (e.g. lns://jef) or CID (cid://...)");

  const withoutQueryFrag = trimmed.split(/[?#]/)[0];
  if (/^cid:\/\//i.test(withoutQueryFrag)) {
    const rest = withoutQueryFrag.slice(6);
    const slash = rest.indexOf("/");
    const cid = slash === -1 ? rest : rest.slice(0, slash);
    const rawPath = slash === -1 ? "/" : rest.slice(slash);
    if (!isValidCid(cid)) throw new Error(`invalid CID: ${cid}`);
    const path = normalizeSitePath(rawPath);
    return {
      kind: "cid",
      cid,
      path,
      canonical: `cid://${cid}${path === "/" ? "" : path}`,
    };
  }

  let body = withoutQueryFrag;
  if (/^lns:\/\//i.test(body)) {
    body = body.slice(6);
  } else if (/^lns:/i.test(body)) {
    body = body.slice(4);
  } else if (/^[a-z][a-z0-9+.-]*:/i.test(body)) {
    throw new Error(`unsupported URL scheme: ${trimmed}`);
  }

  const slash = body.indexOf("/");
  const hostPart = slash === -1 ? body : body.slice(0, slash);
  const rawPath = slash === -1 ? "/" : body.slice(slash);
  const name = normalizeName(hostPart);
  if (!isValidName(name)) {
    throw new Error(`invalid LNS name: ${hostPart}`);
  }
  const path = normalizeSitePath(rawPath);
  return {
    kind: "lns",
    name,
    path,
    canonical: `lns://${name}${path === "/" ? "" : path}`,
  };
}

/** Computes the domain-separated 32-byte LNS `id` and `key` from a 32-byte Argon2id master key. */
export function deriveFromMaster(master) {
  if (!(master instanceof Uint8Array) || master.length !== 32) {
    throw new Error("master key must be 32 bytes");
  }
  return {
    id: sha256Bytes(concat(utf8.encode(ID_DOMAIN), master)),
    key: sha256Bytes(concat(utf8.encode(KEY_DOMAIN), master)),
  };
}

function argon2idAsync(message, nonce) {
  assertSupportedNode();
  return new Promise((resolve, reject) => {
    crypto.argon2(
      "argon2id",
      {
        message,
        nonce,
        passes: DERIVE_PARAMS.t,
        memory: DERIVE_PARAMS.m,
        parallelism: DERIVE_PARAMS.p,
        tagLength: DERIVE_PARAMS.dkLen,
      },
      (err, derivedKey) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(new Uint8Array(derivedKey.buffer, derivedKey.byteOffset, derivedKey.byteLength));
      },
    );
  });
}

/** On-chain v7/v8 slot identifier for a top-level name, bound to its length tier. */
export function tieredId(baseId, priceTier) {
  if (!(baseId instanceof Uint8Array) || baseId.length !== 32) throw new Error("name ID must be 32 bytes");
  return sha256Bytes(concat(utf8.encode(TIER_DOMAIN), Uint8Array.of(priceTier & 0xff), baseId));
}

/**
 * Derives `{ id, key, slotId }` (for top-level names) or `{ id, key, parentSlotId }` (for subnames)
 * using Node 24+ `node:crypto` Argon2id + SHA-256.
 */
export async function deriveName(name, { cache = deriveCache, bypassCache = false } = {}) {
  if (!isValidName(name)) throw new Error(`invalid name: ${name}`);
  if (!bypassCache && cache) {
    const cached = cache.get(name);
    if (cached) return cached;
  }
  const split = splitSubname(name);
  const master = await argon2idAsync(utf8.encode(name), utf8.encode(DERIVE_SALT));
  const base = deriveFromMaster(master);
  let derived;
  if (split === null) {
    derived = { ...base, slotId: tieredId(base.id, priceTierForLen(name.length)) };
  } else {
    const parentDerived = await deriveName(split.parent, { cache, bypassCache });
    derived = { ...base, parentSlotId: parentDerived.slotId };
  }
  if (!bypassCache && cache) {
    cache.set(name, derived);
  }
  return derived;
}

function pdaAddress(program, seed) {
  return base58Encode(sha256Bytes(concat(PDA_PREFIX, accountIdBytes(program), seed)));
}

function derivedAddress(program, domain, id) {
  if (!(id instanceof Uint8Array) || id.length !== 32) throw new Error("name ID must be 32 bytes");
  const seed = sha256Bytes(concat(utf8.encode(domain), id));
  return pdaAddress(program, seed);
}

export function recordAddress(program, id) {
  return derivedAddress(program, NAME_SEED_DOMAIN, id);
}

export function pageAddress(program, id) {
  return derivedAddress(program, PAGE_SEED_DOMAIN, id);
}

export function subnameRecordAddress(program, parentSlotId, subId) {
  if (!(parentSlotId instanceof Uint8Array) || parentSlotId.length !== 32) throw new Error("parent ID must be 32 bytes");
  if (!(subId instanceof Uint8Array) || subId.length !== 32) throw new Error("subname ID must be 32 bytes");
  const seed = sha256Bytes(concat(utf8.encode(SUBNAME_SEED_DOMAIN), parentSlotId, subId));
  return pdaAddress(program, seed);
}

export function subnamePageAddress(program, parentSlotId, subId) {
  if (!(parentSlotId instanceof Uint8Array) || parentSlotId.length !== 32) throw new Error("parent ID must be 32 bytes");
  if (!(subId instanceof Uint8Array) || subId.length !== 32) throw new Error("subname ID must be 32 bytes");
  const seed = sha256Bytes(concat(utf8.encode(SUBPAGE_SEED_DOMAIN), parentSlotId, subId));
  return pdaAddress(program, seed);
}

export function siteDirHeaderAddress(program) {
  return pdaAddress(program, sha256Bytes(utf8.encode(SITE_DIR_HEADER_DOMAIN)));
}

export function siteBucketAddress(program, bucket, page) {
  const seed = sha256Bytes(
    concat(utf8.encode(SITE_BUCKET_DOMAIN), Uint8Array.of(bucket & 0xff, page & 0xff, (page >>> 8) & 0xff)),
  );
  return pdaAddress(program, seed);
}

/** Seals plaintext with AES-256-GCM using `node:crypto` (12-byte nonce || ciphertext || 16-byte tag). */
export function seal(key, plaintext, kind, nonce = null) {
  const associated = ASSOCIATED_DATA[kind];
  if (!associated) throw new Error(`unknown kind of sealed data: ${kind}`);
  const iv = nonce === null ? new Uint8Array(crypto.randomBytes(NONCE_LENGTH)) : new Uint8Array(nonce);
  if (iv.length !== NONCE_LENGTH) throw new Error(`nonce must be ${NONCE_LENGTH} bytes`);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_LENGTH });
  cipher.setAAD(utf8.encode(associated));
  const ct1 = cipher.update(plaintext);
  const ct2 = cipher.final();
  const tag = cipher.getAuthTag();
  return concat(iv, ct1, ct2, tag);
}

/** Opens AES-256-GCM sealed bytes using `node:crypto`. Returns `Uint8Array` or `null` on failure. */
export function openSealed(key, sealed, kind) {
  const associated = ASSOCIATED_DATA[kind];
  if (!associated) throw new Error(`unknown kind of sealed data: ${kind}`);
  if (sealed.length < NONCE_LENGTH + TAG_LENGTH) return null;
  const iv = sealed.subarray(0, NONCE_LENGTH);
  const ciphertext = sealed.subarray(NONCE_LENGTH, sealed.length - TAG_LENGTH);
  const tag = sealed.subarray(sealed.length - TAG_LENGTH);
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_LENGTH });
    decipher.setAAD(utf8.encode(associated));
    decipher.setAuthTag(tag);
    const pt1 = decipher.update(ciphertext);
    const pt2 = decipher.final();
    return concat(pt1, pt2);
  } catch {
    return null;
  }
}

class Reader {
  constructor(bytes) {
    this.bytes = bytes;
    this.offset = 0;
  }
  take(length) {
    if (this.offset + length > this.bytes.length) throw new Error("record is truncated");
    const slice = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return slice;
  }
  u8() {
    return this.take(1)[0];
  }
  u16() {
    const [a, b] = this.take(2);
    return a | (b << 8);
  }
  u32() {
    const [a, b, c, d] = this.take(4);
    return (a | (b << 8) | (c << 16) | (d << 24)) >>> 0;
  }
  u64() {
    const low = this.u32();
    const high = this.u32();
    return high * 2 ** 32 + low;
  }
  u128() {
    return Array.from(this.take(16)).reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n);
  }
  bool() {
    const value = this.u8();
    if (value > 1) throw new Error("not a boolean");
    return value === 1;
  }
  byteVec() {
    return this.take(this.u32());
  }
  string() {
    return new TextDecoder("utf-8", { fatal: true }).decode(this.byteVec());
  }
  option(read) {
    return this.u8() === 0 ? null : read();
  }
}

const writeU16 = (value) => Uint8Array.of(value & 0xff, (value >>> 8) & 0xff);
const writeU32 = (value) => Uint8Array.of(value, value >>> 8, value >>> 16, value >>> 24);
const writeU64 = (value) => {
  const big = BigInt(value);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i += 1) out[i] = Number((big >> BigInt(i * 8)) & 0xffn);
  return out;
};
const writeU128 = (value) => {
  let big = BigInt(value);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number(big & 0xffn);
    big >>= 8n;
  }
  return out;
};
const writeByteVec = (bytes) => concat(writeU32(bytes.length), bytes);
const writeString = (text) => writeByteVec(utf8.encode(text));
const writeOption = (bytes) => (bytes === null ? Uint8Array.of(0) : concat(Uint8Array.of(1), bytes));

function fixed32(bytes, what) {
  if (bytes.length !== 32) throw new Error(`${what} must be 32 bytes`);
  return bytes;
}

export function decodeNameRecord(bytes) {
  const reader = new Reader(bytes);
  const version = reader.u8();
  const base = {
    version,
    ownerTag: toHex(reader.take(32)),
    expires: reader.u64(),
    sealed: reader.byteVec(),
    claimed: version >= 6 ? reader.bool() : false,
  };
  if (version < 7) return base;
  const v7 = {
    ...base,
    priceTier: reader.u8(),
    generation: toHex(reader.take(32)),
    subnameSale: reader.option(() => ({
      price: reader.u128(),
      payout: base58Encode(reader.take(32)),
    })),
  };
  if (version < 8) return v7;
  return {
    ...v7,
    nftTokenId: toHex(reader.take(32)),
    nftShielded: reader.bool(),
    listing: reader.option(() => ({
      price: reader.u128(),
      payTo: base58Encode(reader.take(32)),
      expiresAt: reader.option(() => reader.u64()),
      nonce: reader.u64(),
      inMarket: reader.bool(),
    })),
    listingNonce: reader.u64(),
    siteListed: reader.option(() => reader.u16()),
  };
}

export function encodeNameRecord({
  version = 6,
  ownerTag = new Uint8Array(32),
  expires = 0xffffffffffffffffn,
  sealed,
  claimed = false,
  priceTier = PRICE_TIER_8_PLUS,
  generation = new Uint8Array(32),
  subnameSale = null,
  nftTokenId = new Uint8Array(32),
  nftShielded = false,
  listing = null,
  listingNonce = 0,
  siteListed = null,
}) {
  const parts = [
    Uint8Array.of(version),
    fixed32(ownerTag, "ownerTag"),
    writeU64(expires),
    writeByteVec(sealed),
  ];
  if (version >= 6) parts.push(Uint8Array.of(claimed ? 1 : 0));
  if (version >= 7) {
    parts.push(
      Uint8Array.of(priceTier & 0xff),
      fixed32(generation, "generation"),
      writeOption(
        subnameSale === null
          ? null
          : concat(writeU128(subnameSale.price), accountIdBytes(subnameSale.payout)),
      ),
    );
  }
  if (version >= 8) {
    parts.push(
      fixed32(nftTokenId, "nftTokenId"),
      Uint8Array.of(nftShielded ? 1 : 0),
      writeOption(
        listing === null
          ? null
          : concat(
              writeU128(listing.price),
              accountIdBytes(listing.payTo),
              writeOption(listing.expiresAt === null || listing.expiresAt === undefined ? null : writeU64(listing.expiresAt)),
              writeU64(listing.nonce ?? 0),
              Uint8Array.of(listing.inMarket ? 1 : 0),
            ),
      ),
      writeU64(listingNonce),
      writeOption(siteListed === null || siteListed === undefined ? null : writeU16(siteListed)),
    );
  }
  return concat(...parts);
}

export function decodeSubnameRecord(bytes) {
  const reader = new Reader(bytes);
  const version = reader.u8();
  const ownerTagHex = toHex(reader.take(32));
  const kindTag = reader.u8();
  let kind;
  if (kindTag === 0) {
    kind = { type: "permanent" };
  } else if (kindTag === 1) {
    kind = { type: "revocable", parentGeneration: toHex(reader.take(32)) };
  } else {
    throw new Error(`unknown subname kind: ${kindTag}`);
  }
  return { version, ownerTag: ownerTagHex, kind, sealed: reader.byteVec() };
}

export function encodeSubnameRecord({
  version = 8,
  ownerTag = new Uint8Array(32),
  kind = { type: "permanent" },
  sealed,
}) {
  const kindBytes =
    kind.type === "revocable"
      ? concat(
          Uint8Array.of(1),
          fixed32(
            typeof kind.parentGeneration === "string" ? fromHex(kind.parentGeneration) : kind.parentGeneration,
            "parentGeneration",
          ),
        )
      : Uint8Array.of(0);
  return concat(Uint8Array.of(version), fixed32(ownerTag, "ownerTag"), kindBytes, writeByteVec(sealed));
}

export function decodeSiteDirHeader(bytes) {
  const reader = new Reader(bytes);
  const version = reader.u8();
  const activePage = Array.from({ length: SITE_BUCKETS }, () => reader.u16());
  const totalListed = reader.u32();
  return { version, activePage, totalListed };
}

export function encodeSiteDirHeader({ version = 8, activePage = new Array(SITE_BUCKETS).fill(0), totalListed = 0 }) {
  return concat(
    Uint8Array.of(version),
    ...activePage.slice(0, SITE_BUCKETS).map((p) => writeU16(p)),
    writeU32(totalListed),
  );
}

export function decodeSiteBucket(bytes) {
  const reader = new Reader(bytes);
  const version = reader.u8();
  const count = reader.u32();
  const entries = [];
  for (let i = 0; i < count; i += 1) {
    entries.push({
      id: toHex(reader.take(32)),
      name: reader.string(),
      title: reader.string(),
      updatedAt: reader.u64(),
      nameExpires: reader.u64(),
    });
  }
  return { version, entries };
}

export function encodeSiteBucket({ version = 8, entries = [] }) {
  return concat(
    Uint8Array.of(version),
    writeU32(entries.length),
    ...entries.map((entry) =>
      concat(
        fixed32(typeof entry.id === "string" ? fromHex(entry.id) : entry.id, "site entry id"),
        writeString(entry.name),
        writeString(entry.title ?? ""),
        writeU64(entry.updatedAt ?? 0),
        writeU64(entry.nameExpires ?? 0xffffffffffffffffn),
      ),
    ),
  );
}

export function decodePage(bytes) {
  const reader = new Reader(bytes);
  return { version: reader.u8(), sealed: reader.byteVec() };
}

export function encodePage(sealed, version = 1) {
  return concat(Uint8Array.of(version), writeByteVec(sealed));
}

export function decodeProfile(bytes) {
  const reader = new Reader(bytes);
  const profile = {
    name: reader.string(),
    account: reader.option(() => base58Encode(reader.take(32))),
    npk: reader.option(() => toHex(reader.take(32))),
    vpk: toHex(reader.byteVec()) || null,
    texts: {},
  };
  const count = reader.u32();
  for (let i = 0; i < count; i += 1) {
    const key = reader.string();
    profile.texts[key] = reader.string();
  }
  return profile;
}

export function encodeProfile({ name, account = null, npk = null, vpk = null, texts = {} }) {
  const entries = Object.entries(texts);
  const encoded = concat(
    writeString(name),
    writeOption(account === null ? null : accountIdBytes(account)),
    writeOption(npk === null ? null : fixed32(fromHex(npk), "npk")),
    writeByteVec(vpk === null ? new Uint8Array(0) : fromHex(vpk)),
    writeU32(entries.length),
    ...entries.flatMap(([k, v]) => [writeString(k), writeString(v)]),
  );
  const padded = new Uint8Array(Math.ceil(encoded.length / PROFILE_BLOCK) * PROFILE_BLOCK);
  padded.set(encoded);
  return padded;
}

export function decodePageContent(bytes) {
  const reader = new Reader(bytes);
  return { contentType: reader.string(), body: reader.byteVec() };
}

export function encodePageContent(contentType, bodyBytes) {
  return concat(writeString(contentType), writeByteVec(bodyBytes));
}

/** Largest JSON-RPC response body the gateway will read (an 80 KiB page as a JSON byte array is ~330 KiB). */
export const MAX_RPC_RESPONSE_BYTES = 1024 * 1024;

/**
 * Reads a fetch `Response` body as bytes, refusing (and cancelling the stream) once it exceeds `maxBytes`.
 * Checks `Content-Length` first so an oversized body is never buffered.
 */
export async function readBodyCapped(response, maxBytes, label = "response") {
  const declared = response.headers?.get?.("content-length");
  if (declared !== null && declared !== undefined && Number(declared) > maxBytes) {
    await response.body?.cancel?.().catch(() => {});
    throw new Error(`${label} exceeds limit of ${maxBytes} bytes`);
  }
  if (!response.body || typeof response.body.getReader !== "function") {
    const buf = new Uint8Array(await response.arrayBuffer());
    if (buf.length > maxBytes) throw new Error(`${label} exceeds limit of ${maxBytes} bytes`);
    return buf;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let received = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      received += value.byteLength;
      if (received > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`${label} exceeds limit of ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
  const out = new Uint8Array(received);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/** Reads and parses a JSON body of at most `maxBytes` bytes (see `readBodyCapped`). */
export async function readJsonCapped(response, maxBytes, label = "response") {
  const bytes = await readBodyCapped(response, maxBytes, label);
  return JSON.parse(new TextDecoder("utf-8", { fatal: false }).decode(bytes));
}

/** Reads `program`'s actor state on `accountId` (LEZ 0.4 `getAccountView`, with `shards` fallback). */
export async function readActorState(
  rpcUrl,
  program,
  accountId,
  fetchImpl = fetch,
  { timeoutMs = 5000, maxResponseBytes = MAX_RPC_RESPONSE_BYTES } = {},
) {
  const init = {
    method: "POST",
    // Never follow redirects: a hostile or hijacked RPC must not bounce the gateway to other hosts (or localhost).
    redirect: "error",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "getAccountView",
      params: [{ account_id: accountId, program_account_id: program }],
    }),
  };
  if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
    init.signal = AbortSignal.timeout(timeoutMs);
  }
  const response = await fetchImpl(rpcUrl, init);
  if (!response.ok) {
    await response.body?.cancel?.().catch(() => {});
    throw new Error(`sequencer returned HTTP ${response.status}`);
  }
  const { result, error } = (await readJsonCapped(response, maxResponseBytes, "sequencer response")) || {};
  if (error) throw new Error(`sequencer error: ${error.message}`);
  const data = result?.data;
  return Uint8Array.from(data?.actor_states?.[program] ?? data?.shards?.[program] ?? []);
}

function openAs(key, sealed, kind, decode) {
  if (sealed.length === 0) return null;
  const plaintext = openSealed(key, sealed, kind);
  if (plaintext === null) return null;
  try {
    return decode(plaintext);
  } catch {
    return null;
  }
}

async function readRecordById(rpcUrl, program, id, now, fetchImpl, timeoutMs = 5000) {
  const addr = recordAddress(program, id);
  const bytes = await readActorState(rpcUrl, program, addr, fetchImpl, { timeoutMs });
  if (bytes.length === 0) return { addr, record: null };
  const record = decodeNameRecord(bytes);
  if (now >= record.expires + GRACE_MS) return { addr, record: null };
  return { addr, record };
}

/** Reads a top-level record at v7/v8 `slotId` first, falling back to legacy v6 `baseId` if empty. */
async function readTopLevelRecord(rpcUrl, program, baseId, slotId, now, fetchImpl, timeoutMs = 5000) {
  const primary = await readRecordById(rpcUrl, program, slotId, now, fetchImpl, timeoutMs);
  if (primary.record) return { ...primary, resolvedId: slotId };
  const fallback = await readRecordById(rpcUrl, program, baseId, now, fetchImpl, timeoutMs);
  if (fallback.record) return { ...fallback, resolvedId: baseId };
  return { addr: primary.addr, record: null, resolvedId: slotId };
}

async function resolveParentSlotId(split, derived) {
  if (derived?.parentSlotId instanceof Uint8Array && derived.parentSlotId.length === 32) {
    return derived.parentSlotId;
  }
  const parent = await deriveName(split.parent);
  return parent.slotId;
}

/** Resolves an LNS name (top-level or one-level subname) on LEZ 0.4 using pre-derived keys. */
export async function resolveNameWithDerived(
  rpcUrl,
  program,
  rawName,
  derived,
  { now = Date.now(), fetchImpl = fetch, timeoutMs = 5000 } = {},
) {
  const name = normalizeName(rawName);
  if (!isValidName(name)) throw new Error(`invalid LNS name: ${rawName}`);
  const split = splitSubname(name);
  const { id, key } = derived;

  let addr;
  let version;
  let expires;
  let sealed;
  let siteListed = null;
  let generation = null;
  let subnameKind = null;

  if (split === null) {
    const slotId =
      derived.slotId instanceof Uint8Array && derived.slotId.length === 32
        ? derived.slotId
        : tieredId(id, priceTierForLen(name.length));
    const found = await readTopLevelRecord(rpcUrl, program, id, slotId, now, fetchImpl, timeoutMs);
    if (!found.record) return null;
    addr = found.addr;
    version = found.record.version;
    expires = found.record.expires >= Number.MAX_SAFE_INTEGER ? null : found.record.expires;
    sealed = found.record.sealed;
    siteListed = found.record.siteListed ?? null;
    generation = found.record.generation ?? null;
  } else {
    const parentSlotId = await resolveParentSlotId(split, derived);
    addr = subnameRecordAddress(program, parentSlotId, id);
    const bytes = await readActorState(rpcUrl, program, addr, fetchImpl, { timeoutMs });
    if (bytes.length === 0) return null;
    const sub = decodeSubnameRecord(bytes);
    version = sub.version;
    sealed = sub.sealed;
    subnameKind = sub.kind.type;
    if (sub.kind.type === "permanent") {
      expires = null;
    } else {
      const parentFound = await readRecordById(rpcUrl, program, parentSlotId, now, fetchImpl, timeoutMs);
      if (!parentFound.record || parentFound.record.generation !== sub.kind.parentGeneration) {
        return null;
      }
      expires = parentFound.record.expires >= Number.MAX_SAFE_INTEGER ? null : parentFound.record.expires;
    }
  }

  const held = {
    name,
    recordAddress: addr,
    version,
    expires,
    lapsed: expires !== null && expires <= now,
    ...(siteListed !== null ? { siteListed } : {}),
    ...(generation !== null ? { generation } : {}),
    ...(subnameKind !== null ? { subnameKind } : {}),
  };

  const profile = openAs(key, sealed, "record", decodeProfile);
  if (!profile || profile.name !== name) {
    return {
      ...held,
      account: null,
      payablePrivately: false,
      texts: {},
      cid: null,
      cidSha256: null,
      cidType: null,
    };
  }

  const texts = profile.texts ?? {};
  const site = extractSiteInfo({ name, texts });
  return {
    ...held,
    account: profile.account,
    payablePrivately: Boolean(profile.npk && profile.vpk),
    texts,
    cid: site.cid || null,
    cidSha256: site.sha256 || null,
    cidType: site.siteType || null,
  };
}

/** Resolves an LNS name (top-level or one-level subname) on LEZ 0.4 and extracts its CID pointer metadata. */
export async function resolveName(
  rpcUrl,
  program,
  rawName,
  { now = Date.now(), fetchImpl = fetch, timeoutMs = 5000 } = {},
) {
  const name = normalizeName(rawName);
  if (!isValidName(name)) throw new Error(`invalid LNS name: ${rawName}`);
  const derived = await deriveName(name);
  return resolveNameWithDerived(rpcUrl, program, name, derived, { now, fetchImpl, timeoutMs });
}

/** Resolves an LNS name's (or subname's) on-chain sealed page (`SetPage` / `SetSubnamePage`) using pre-derived keys. */
export async function resolveOnChainPageWithDerived(
  rpcUrl,
  program,
  rawName,
  derived,
  { now = Date.now(), fetchImpl = fetch, timeoutMs = 5000 } = {},
) {
  const name = normalizeName(rawName);
  if (!isValidName(name)) throw new Error(`invalid LNS name: ${rawName}`);
  const split = splitSubname(name);
  const { id, key } = derived;

  if (split === null) {
    const slotId =
      derived.slotId instanceof Uint8Array && derived.slotId.length === 32
        ? derived.slotId
        : tieredId(id, priceTierForLen(name.length));
    const found = await readTopLevelRecord(rpcUrl, program, id, slotId, now, fetchImpl, timeoutMs);
    if (!found.record) return null;
    const bytes = await readActorState(rpcUrl, program, pageAddress(program, found.resolvedId), fetchImpl, { timeoutMs });
    if (bytes.length === 0) return null;
    return openAs(key, decodePage(bytes).sealed, "page", decodePageContent);
  }

  const parentSlotId = await resolveParentSlotId(split, derived);
  const subBytes = await readActorState(rpcUrl, program, subnameRecordAddress(program, parentSlotId, id), fetchImpl, { timeoutMs });
  if (subBytes.length === 0) return null;
  const sub = decodeSubnameRecord(subBytes);
  if (sub.kind.type === "revocable") {
    const parentFound = await readRecordById(rpcUrl, program, parentSlotId, now, fetchImpl, timeoutMs);
    if (!parentFound.record || parentFound.record.generation !== sub.kind.parentGeneration) return null;
  }
  const pageBytes = await readActorState(rpcUrl, program, subnamePageAddress(program, parentSlotId, id), fetchImpl, { timeoutMs });
  if (pageBytes.length === 0) return null;
  return openAs(key, decodePage(pageBytes).sealed, "page", decodePageContent);
}

/** Resolves an LNS name's on-chain sealed page (`SetPage`). */
export async function resolveOnChainPage(
  rpcUrl,
  program,
  rawName,
  { now = Date.now(), fetchImpl = fetch, timeoutMs = 5000 } = {},
) {
  const name = normalizeName(rawName);
  if (!isValidName(name)) throw new Error(`invalid LNS name: ${rawName}`);
  const derived = await deriveName(name);
  return resolveOnChainPageWithDerived(rpcUrl, program, name, derived, { now, fetchImpl, timeoutMs });
}
