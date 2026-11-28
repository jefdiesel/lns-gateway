// LNS Gate v1 cryptography, ring encoding, per-file AES-256-GCM encryption,
// backward epoch hash chains, and gated path matching.
// Zero npm dependencies; Node 24.7+ built-in `node:crypto` (SHA-256, AES-256-GCM, ML-KEM-768).

import crypto from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";

import { sha256Bytes, sha256Hex } from "./derive.mjs";
import { cmpCodePoint, isValidSegmentName } from "./links.mjs";

const utf8 = new TextEncoder();

export const GATE_FILE_MAGIC = Buffer.from("LNSG1", "ascii");
export const GATE_RING_MAGIC = Buffer.from("LNSR1", "ascii");
export const GATE_WRAP_VERSION = 1;
export const GATE_RING_VERSION = 1;
export const GATE_MAP_VERSION = 1;
export const GATE_MAP_FILENAME = "lns-gate.map";
export const GATE_RING_FILENAME = "lns-gate.ring";

export const ML_KEM_768_PK_LEN = 1184;
export const ML_KEM_768_CT_LEN = 1088;
export const WRAP_KEY_CT_LEN = 48; // 32-byte epoch key + 16-byte GCM tag
export const SEALED_WRAP_LEN = 1 + 4 + ML_KEM_768_CT_LEN + WRAP_KEY_CT_LEN; // 1,141 bytes
export const RING_HEADER_LEN = 5 + 1 + 32 + 4 + 32 + 4; // 78 bytes
export const RING_ENTRY_LEN = 32 + ML_KEM_768_CT_LEN + WRAP_KEY_CT_LEN; // 1,168 bytes
export const MAX_RING_ENTRIES_PER_SHARD = 3500; // 78 + 3500 * 1168 = 4,088,078 < 4 MiB
export const DEFAULT_MAX_EPOCHS = 4096;

const NONCE_LEN = 12;
const TAG_LEN = 16;
const ZERO_NONCE = Buffer.alloc(NONCE_LEN, 0);
const HEX32_RE = /^[0-9a-f]{64}$/i;

// ASN.1 DER SubjectPublicKeyInfo (SPKI) prefix for ML-KEM-768 (OID 2.16.840.1.101.3.4.4.2):
// SEQUENCE (1202 B) -> AlgorithmIdentifier (13 B) -> BIT STRING (1185 B = 0x00 || 1184 raw pk bytes)
const ML_KEM_768_SPKI_PREFIX = Buffer.from(
  "308204b2300b0609608648016503040402038204a100",
  "hex",
);

export const DOMAIN_SEED = "lns-gate/v1/seed";
export const DOMAIN_PREV = "lns-gate/v1/prev";
export const DOMAIN_HEAD = "lns-gate/v1/head";
export const DOMAIN_WRAP = "lns-gate/v1/wrap";
export const DOMAIN_FILE_KEY = "lns-gate/v1/file-key";
export const DOMAIN_MAP_KEY = "lns-gate/v1/map-key";
export const DOMAIN_FILE_AAD = "lns-gate/v1/file\0";
export const DOMAIN_MAP_AAD = "lns-gate/v1/map\0";
export const DOMAIN_OPAQUE = "lns-gate/v1/opaque";

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = Buffer.allocUnsafe(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u32le(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new Error(`expected uint32, got ${n}`);
  }
  const b = Buffer.allocUnsafe(4);
  b.writeUInt32LE(n, 0);
  return b;
}

export function hexToBytes32(val, label = "value") {
  if (val instanceof Uint8Array) {
    if (val.length !== 32) throw new Error(`${label} must be 32 bytes (got ${val.length})`);
    return Buffer.from(val.buffer, val.byteOffset, val.byteLength);
  }
  const s = String(val || "").trim().toLowerCase();
  if (!HEX32_RE.test(s)) {
    throw new Error(`${label} must be a 64-character hex string`);
  }
  return Buffer.from(s, "hex");
}

export function normalizeHolderKeyBytes(val, label = "holderKey") {
  let buf;
  if (val instanceof Uint8Array) {
    buf = Buffer.from(val.buffer, val.byteOffset, val.byteLength);
  } else if (typeof val === "string") {
    const trimmed = val.trim();
    if (/^[0-9a-f]+$/i.test(trimmed) && trimmed.length === ML_KEM_768_PK_LEN * 2) {
      buf = Buffer.from(trimmed, "hex");
    } else {
      buf = Buffer.from(trimmed, "base64");
    }
  } else {
    throw new Error(`${label} must be a Uint8Array, hex string, or base64 string`);
  }
  if (buf.length !== ML_KEM_768_PK_LEN) {
    throw new Error(`${label} must be ${ML_KEM_768_PK_LEN} bytes (ML-KEM-768 public key), got ${buf.length}`);
  }
  return buf;
}

// ---------------------------------------------------------------------------
// Built-in Node 24.7+ ML-KEM-768 adapter (zero npm dependencies)
// ---------------------------------------------------------------------------

export function assertMlKemSupport(cryptoMod = crypto) {
  if (
    !cryptoMod ||
    typeof cryptoMod.encapsulate !== "function" ||
    typeof cryptoMod.decapsulate !== "function"
  ) {
    throw new Error(
      "LNS Gate requires Node 24.7 or newer with built-in ML-KEM-768 (`crypto.encapsulate` / `crypto.decapsulate`). " +
        "Upgrade Node; do not install npm dependencies.",
    );
  }
}

export function rawMlKem768PublicKeyToKeyObject(rawPublicKey, cryptoMod = crypto) {
  const pk = normalizeHolderKeyBytes(rawPublicKey, "holderPublicKey");
  const spki = concatBytes(ML_KEM_768_SPKI_PREFIX, pk);
  return cryptoMod.createPublicKey({ key: spki, format: "der", type: "spki" });
}

export function keyObjectToRawMlKem768PublicKey(publicKeyObj) {
  const der = publicKeyObj.export({ format: "der", type: "spki" });
  const expectedLen = ML_KEM_768_SPKI_PREFIX.length + ML_KEM_768_PK_LEN;
  if (
    der.length !== expectedLen ||
    !der.subarray(0, ML_KEM_768_SPKI_PREFIX.length).equals(ML_KEM_768_SPKI_PREFIX)
  ) {
    throw new Error(`unexpected ML-KEM-768 SPKI encoding (got ${der.length} bytes)`);
  }
  return Buffer.from(der.subarray(ML_KEM_768_SPKI_PREFIX.length));
}

export const defaultKem = Object.freeze({
  generateKeyPair() {
    assertMlKemSupport(crypto);
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-kem-768");
    return {
      publicKey: keyObjectToRawMlKem768PublicKey(publicKey),
      privateKey,
    };
  },
  encapsulate(rawPublicKey) {
    assertMlKemSupport(crypto);
    const keyObj = rawMlKem768PublicKeyToKeyObject(rawPublicKey, crypto);
    const { sharedKey, ciphertext } = crypto.encapsulate(keyObj);
    if (sharedKey.length !== 32 || ciphertext.length !== ML_KEM_768_CT_LEN) {
      throw new Error(
        `unexpected ML-KEM-768 encapsulate output (${sharedKey.length}B key, ${ciphertext.length}B ct)`,
      );
    }
    return {
      sharedSecret: Buffer.from(sharedKey),
      ciphertext: Buffer.from(ciphertext),
    };
  },
  decapsulate(privateKey, ciphertext) {
    assertMlKemSupport(crypto);
    const ct = Buffer.isBuffer(ciphertext) ? ciphertext : Buffer.from(ciphertext);
    if (ct.length !== ML_KEM_768_CT_LEN) {
      throw new Error(`ML-KEM-768 ciphertext must be ${ML_KEM_768_CT_LEN} bytes (got ${ct.length})`);
    }
    const sharedKey = crypto.decapsulate(privateKey, ct);
    if (sharedKey.length !== 32) {
      throw new Error(`unexpected ML-KEM-768 shared secret length (${sharedKey.length})`);
    }
    return Buffer.from(sharedKey);
  },
});

export function generateHolderKeyPair({ kem = defaultKem } = {}) {
  return kem.generateKeyPair();
}

// ---------------------------------------------------------------------------
// Backward epoch hash chain: K(e-1) = SHA-256("lns-gate/v1/prev" || K(e))
// ---------------------------------------------------------------------------

export function deriveEpochAnchor(collectionId, seedBytes) {
  const cid = hexToBytes32(collectionId, "collectionId");
  const seed = hexToBytes32(seedBytes, "seed");
  return Buffer.from(sha256Bytes(concatBytes(utf8.encode(DOMAIN_SEED), cid, seed)));
}

export function prevEpochKey(epochKey) {
  const key = hexToBytes32(epochKey, "epochKey");
  return Buffer.from(sha256Bytes(concatBytes(utf8.encode(DOMAIN_PREV), key)));
}

export function deriveEpochKey(collectionId, seedBytes, epoch, maxEpochs = DEFAULT_MAX_EPOCHS) {
  if (!Number.isInteger(maxEpochs) || maxEpochs < 1 || maxEpochs > 65536) {
    throw new Error(`maxEpochs must be an integer between 1 and 65536 (got ${maxEpochs})`);
  }
  if (!Number.isInteger(epoch) || epoch < 1 || epoch > maxEpochs) {
    throw new Error(`epoch must be an integer between 1 and ${maxEpochs} (got ${epoch})`);
  }
  let cur = deriveEpochAnchor(collectionId, seedBytes);
  const steps = maxEpochs - epoch;
  for (let i = 0; i < steps; i += 1) {
    cur = prevEpochKey(cur);
  }
  return cur;
}

/**
 * Derives `K(targetEpoch)` from `K(heldEpoch)` when `1 <= targetEpoch <= heldEpoch`.
 * Returns `null` if `targetEpoch > heldEpoch` (an older key can never open a newer epoch).
 */
export function deriveOlderEpochKey(heldKey, heldEpoch, targetEpoch) {
  if (!Number.isInteger(heldEpoch) || !Number.isInteger(targetEpoch) || targetEpoch < 1) {
    return null;
  }
  if (targetEpoch > heldEpoch) {
    return null;
  }
  let cur = hexToBytes32(heldKey, "heldKey");
  for (let i = 0; i < heldEpoch - targetEpoch; i += 1) {
    cur = prevEpochKey(cur);
  }
  return cur;
}

/** `SHA-256("lns-gate/v1/head" || K_head)` matching `lez_nft_core::head_commit`. */
export function computeHeadCommit(epochKey) {
  const key = hexToBytes32(epochKey, "epochKey");
  return Buffer.from(sha256Bytes(concatBytes(utf8.encode(DOMAIN_HEAD), key)));
}

export function computeHeadCommitHex(epochKey) {
  return computeHeadCommit(epochKey).toString("hex");
}

// ---------------------------------------------------------------------------
// Per-file and per-map AES-256-GCM encryption (`LNSG1 || epoch || nonce || ct || tag`)
// ---------------------------------------------------------------------------

function normalizeCanonicalSitePath(sitePath) {
  const clean = String(sitePath || "").trim().replace(/\\/g, "/");
  if (!clean) throw new Error("sitePath must not be empty");
  return clean.startsWith("/") ? clean : `/${clean}`;
}

function normalizeCanonicalFolderPath(folderPath) {
  let clean = String(folderPath || "").trim().replace(/\\/g, "/");
  clean = clean.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!clean) throw new Error("folderPath must not be empty");
  return `/${clean}/`;
}

export function deriveFileKey(epochKey, sitePath) {
  const key = hexToBytes32(epochKey, "epochKey");
  const canon = normalizeCanonicalSitePath(sitePath);
  return Buffer.from(sha256Bytes(concatBytes(utf8.encode(DOMAIN_FILE_KEY), key, utf8.encode(canon))));
}

export function deriveMapKey(epochKey, folderPath) {
  const key = hexToBytes32(epochKey, "epochKey");
  const canon = normalizeCanonicalFolderPath(folderPath);
  return Buffer.from(sha256Bytes(concatBytes(utf8.encode(DOMAIN_MAP_KEY), key, utf8.encode(canon))));
}

/**
 * Deterministic opaque filename stored in the plain `lns-links/1` folder list so
 * real filenames and extensions are hidden while `buildRawIndex` still walks the tree.
 */
export function opaqueFilename(epochKey, relPath) {
  const key = hexToBytes32(epochKey, "epochKey");
  const cleanRel = String(relPath || "").trim().replace(/\\/g, "/").replace(/^\/+/, "");
  const h = sha256Hex(concatBytes(utf8.encode(DOMAIN_OPAQUE), key, utf8.encode(cleanRel)));
  return `g-${h.slice(0, 16)}.bin`;
}

function encryptLnsg1(plaintext, { key, epoch, aad, nonce = null }) {
  const pt = plaintext instanceof Uint8Array ? plaintext : Buffer.from(plaintext);
  const iv =
    nonce === null
      ? crypto.randomBytes(NONCE_LEN)
      : Buffer.from(nonce.buffer ?? nonce, nonce.byteOffset ?? 0, nonce.byteLength ?? nonce.length);
  if (iv.length !== NONCE_LEN) {
    throw new Error(`AES-256-GCM nonce must be ${NONCE_LEN} bytes (got ${iv.length})`);
  }
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_LEN });
  cipher.setAAD(aad);
  const ct1 = cipher.update(pt);
  const ct2 = cipher.final();
  const tag = cipher.getAuthTag();
  return concatBytes(GATE_FILE_MAGIC, u32le(epoch), iv, ct1, ct2, tag);
}

export function parseLnsg1Header(blob) {
  const buf = blob instanceof Uint8Array ? Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength) : Buffer.from(blob);
  const minLen = GATE_FILE_MAGIC.length + 4 + NONCE_LEN + TAG_LEN;
  if (buf.length < minLen) {
    throw new Error(`LNSG1 ciphertext too short (${buf.length} bytes; min ${minLen})`);
  }
  if (!buf.subarray(0, GATE_FILE_MAGIC.length).equals(GATE_FILE_MAGIC)) {
    throw new Error("Invalid LNSG1 magic header");
  }
  const epoch = buf.readUInt32LE(GATE_FILE_MAGIC.length);
  const nonceStart = GATE_FILE_MAGIC.length + 4;
  const nonce = buf.subarray(nonceStart, nonceStart + NONCE_LEN);
  const ctStart = nonceStart + NONCE_LEN;
  const tagStart = buf.length - TAG_LEN;
  const ciphertext = buf.subarray(ctStart, tagStart);
  const tag = buf.subarray(tagStart);
  return { epoch, nonce, ciphertext, tag };
}

function decryptLnsg1(blob, { key, aad }) {
  const { epoch, nonce, ciphertext, tag } = parseLnsg1Header(blob);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const pt1 = decipher.update(ciphertext);
  const pt2 = decipher.final();
  return { epoch, plaintext: concatBytes(pt1, pt2) };
}

export function encryptGatedFile(plaintext, { epoch, epochKey, sitePath, nonce = null }) {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be a positive integer (got ${epoch})`);
  }
  const canon = normalizeCanonicalSitePath(sitePath);
  const fileKey = deriveFileKey(epochKey, canon);
  const aad = concatBytes(utf8.encode(DOMAIN_FILE_AAD), utf8.encode(canon), u32le(epoch));
  return encryptLnsg1(plaintext, { key: fileKey, epoch, aad, nonce });
}

export function decryptGatedFile(blob, { epochKey, heldEpoch = null, sitePath }) {
  const { epoch: fileEpoch } = parseLnsg1Header(blob);
  let effectiveEpochKey = hexToBytes32(epochKey, "epochKey");
  if (heldEpoch !== null && heldEpoch !== undefined) {
    const derived = deriveOlderEpochKey(effectiveEpochKey, heldEpoch, fileEpoch);
    if (!derived) {
      throw new Error(
        `Cannot decrypt epoch ${fileEpoch} file with epoch ${heldEpoch} key (key is too old)`,
      );
    }
    effectiveEpochKey = derived;
  }
  const canon = normalizeCanonicalSitePath(sitePath);
  const fileKey = deriveFileKey(effectiveEpochKey, canon);
  const aad = concatBytes(utf8.encode(DOMAIN_FILE_AAD), utf8.encode(canon), u32le(fileEpoch));
  return decryptLnsg1(blob, { key: fileKey, aad });
}

export function encryptGatedMap(mapObj, { epoch, epochKey, folderPath, nonce = null }) {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be a positive integer (got ${epoch})`);
  }
  const canonFolder = normalizeCanonicalFolderPath(folderPath);
  const mapKey = deriveMapKey(epochKey, canonFolder);
  const aad = concatBytes(utf8.encode(DOMAIN_MAP_AAD), utf8.encode(canonFolder), u32le(epoch));
  const jsonBytes = Buffer.from(JSON.stringify(mapObj) + "\n", "utf-8");
  return encryptLnsg1(jsonBytes, { key: mapKey, epoch, aad, nonce });
}

export function decryptGatedMap(blob, { epochKey, heldEpoch = null, folderPath }) {
  const { epoch: mapEpoch } = parseLnsg1Header(blob);
  let effectiveEpochKey = hexToBytes32(epochKey, "epochKey");
  if (heldEpoch !== null && heldEpoch !== undefined) {
    const derived = deriveOlderEpochKey(effectiveEpochKey, heldEpoch, mapEpoch);
    if (!derived) {
      throw new Error(
        `Cannot decrypt epoch ${mapEpoch} map with epoch ${heldEpoch} key (key is too old)`,
      );
    }
    effectiveEpochKey = derived;
  }
  const canonFolder = normalizeCanonicalFolderPath(folderPath);
  const mapKey = deriveMapKey(effectiveEpochKey, canonFolder);
  const aad = concatBytes(utf8.encode(DOMAIN_MAP_AAD), utf8.encode(canonFolder), u32le(mapEpoch));
  const { plaintext } = decryptLnsg1(blob, { key: mapKey, aad });
  const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  return { epoch: mapEpoch, map: parsed };
}

// ---------------------------------------------------------------------------
// ML-KEM-768 + AES-256-GCM key wrapping (`lns-gate/v1/wrap`) & `lns-gate.ring`
// ---------------------------------------------------------------------------

function wrapAesKey(sharedSecret) {
  return Buffer.from(sha256Bytes(concatBytes(utf8.encode(DOMAIN_WRAP), sharedSecret)));
}

function wrapAad(tokenIdBytes, epoch) {
  return concatBytes(utf8.encode(DOMAIN_WRAP), tokenIdBytes, u32le(epoch));
}

/**
 * Wraps `epochKey` (32 bytes) to a holder's ML-KEM-768 `holderPublicKey` (1,184 bytes).
 * Produces both the ring entry fields (`kem`, `wrappedKey`) and the 1,141-byte `sealed`
 * payload (`0x01 || u32le(epoch) || kem(1088) || wrappedKey(48)`) stored in `NftRecord.sealed`.
 */
export function wrapEpochKey(epochKey, holderPublicKey, { tokenId, epoch, kem = defaultKem }) {
  const key = hexToBytes32(epochKey, "epochKey");
  const tid = hexToBytes32(tokenId, "tokenId");
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be a positive integer (got ${epoch})`);
  }
  const { sharedSecret, ciphertext } = kem.encapsulate(holderPublicKey);
  const aesKey = wrapAesKey(sharedSecret);
  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, ZERO_NONCE, { authTagLength: TAG_LEN });
  cipher.setAAD(wrapAad(tid, epoch));
  const ct1 = cipher.update(key);
  const ct2 = cipher.final();
  const tag = cipher.getAuthTag();
  const wrappedKey = concatBytes(ct1, ct2, tag);
  if (wrappedKey.length !== WRAP_KEY_CT_LEN) {
    throw new Error(`internal error: wrappedKey length ${wrappedKey.length}`);
  }
  const sealed = concatBytes(Buffer.from([GATE_WRAP_VERSION]), u32le(epoch), ciphertext, wrappedKey);
  return { kem: ciphertext, wrappedKey, sealed };
}

/**
 * Unwraps an epoch key from a 1,141-byte `sealed` buffer (or `{ epoch, kem, wrappedKey }`)
 * using the holder's ML-KEM-768 private key. Throws if tampered or wrong key/tokenId.
 */
export function unwrapEpochKey(wrapOrSealed, holderPrivateKey, { tokenId, kem = defaultKem }) {
  const tid = hexToBytes32(tokenId, "tokenId");
  let epoch;
  let kemCt;
  let wrappedKey;
  if (wrapOrSealed instanceof Uint8Array) {
    const buf = Buffer.from(wrapOrSealed.buffer, wrapOrSealed.byteOffset, wrapOrSealed.byteLength);
    if (buf.length !== SEALED_WRAP_LEN) {
      throw new Error(`sealed wrap must be ${SEALED_WRAP_LEN} bytes (got ${buf.length})`);
    }
    if (buf[0] !== GATE_WRAP_VERSION) {
      throw new Error(`unsupported sealed wrap version ${buf[0]}`);
    }
    epoch = buf.readUInt32LE(1);
    kemCt = buf.subarray(5, 5 + ML_KEM_768_CT_LEN);
    wrappedKey = buf.subarray(5 + ML_KEM_768_CT_LEN);
  } else if (wrapOrSealed && typeof wrapOrSealed === "object") {
    epoch = wrapOrSealed.epoch;
    kemCt = Buffer.from(wrapOrSealed.kem);
    wrappedKey = Buffer.from(wrapOrSealed.wrappedKey);
  } else {
    throw new Error("wrap must be a sealed Uint8Array or { epoch, kem, wrappedKey }");
  }
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`invalid wrap epoch ${epoch}`);
  }
  if (kemCt.length !== ML_KEM_768_CT_LEN || wrappedKey.length !== WRAP_KEY_CT_LEN) {
    throw new Error("invalid ML-KEM wrap field lengths");
  }
  const sharedSecret = kem.decapsulate(holderPrivateKey, kemCt);
  const aesKey = wrapAesKey(sharedSecret);
  const ct = wrappedKey.subarray(0, 32);
  const tag = wrappedKey.subarray(32);
  const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, ZERO_NONCE, { authTagLength: TAG_LEN });
  decipher.setAAD(wrapAad(tid, epoch));
  decipher.setAuthTag(tag);
  const pt1 = decipher.update(ct);
  const pt2 = decipher.final();
  return { epoch, key: concatBytes(pt1, pt2) };
}

export function tryUnwrapEpochKey(wrapOrSealed, holderPrivateKey, opts) {
  try {
    return unwrapEpochKey(wrapOrSealed, holderPrivateKey, opts);
  } catch {
    return null;
  }
}

export function isHolderLive(holder, nowMs = Date.now()) {
  if (!holder || typeof holder !== "object") return false;
  if (holder.expires === null || holder.expires === undefined || holder.expires === Infinity) {
    return true;
  }
  if (typeof holder.expires === "bigint") {
    return holder.expires > BigInt(Math.floor(nowMs));
  }
  return Number(holder.expires) > nowMs;
}

/**
 * Encodes one binary `LNSR1` ring file wrapping `epochKey` to every live holder in `holders`.
 * Expired tickets (`expires <= nowMs`) receive no ring entry.
 */
export function encodeRing({
  collectionId,
  epoch,
  epochKey,
  holders = [],
  nowMs = Date.now(),
  kem = defaultKem,
}) {
  const cid = hexToBytes32(collectionId, "collectionId");
  const key = hexToBytes32(epochKey, "epochKey");
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`epoch must be a positive integer (got ${epoch})`);
  }

  const live = [];
  let skippedExpiredCount = 0;
  for (const h of holders) {
    if (!isHolderLive(h, nowMs)) {
      skippedExpiredCount += 1;
      continue;
    }
    const tokenIdBuf = hexToBytes32(h.tokenId, "holder.tokenId");
    const holderKeyBuf = normalizeHolderKeyBytes(h.holderKey, "holder.holderKey");
    live.push({
      tokenId: tokenIdBuf,
      tokenIdHex: tokenIdBuf.toString("hex"),
      holderKey: holderKeyBuf,
      serial: Number.isInteger(h.serial) ? h.serial : 0,
    });
  }
  live.sort((a, b) => cmpCodePoint(a.tokenIdHex, b.tokenIdHex));

  // Deduplicate by tokenId (last wins if duplicate passed)
  const deduped = [];
  for (const item of live) {
    if (deduped.length > 0 && deduped[deduped.length - 1].tokenIdHex === item.tokenIdHex) {
      deduped[deduped.length - 1] = item;
    } else {
      deduped.push(item);
    }
  }

  const headCommit = computeHeadCommit(key);
  const totalBytes = RING_HEADER_LEN + deduped.length * RING_ENTRY_LEN;
  const out = Buffer.allocUnsafe(totalBytes);
  let off = 0;
  GATE_RING_MAGIC.copy(out, off);
  off += GATE_RING_MAGIC.length;
  out[off] = GATE_RING_VERSION;
  off += 1;
  cid.copy(out, off);
  off += 32;
  out.writeUInt32LE(epoch, off);
  off += 4;
  headCommit.copy(out, off);
  off += 32;
  out.writeUInt32LE(deduped.length, off);
  off += 4;

  for (const item of deduped) {
    const wrapped = wrapEpochKey(key, item.holderKey, {
      tokenId: item.tokenId,
      epoch,
      kem,
    });
    item.tokenId.copy(out, off);
    off += 32;
    wrapped.kem.copy(out, off);
    off += ML_KEM_768_CT_LEN;
    wrapped.wrappedKey.copy(out, off);
    off += WRAP_KEY_CT_LEN;
  }

  return {
    bytes: out,
    collectionId: cid.toString("hex"),
    epoch,
    headCommit: headCommit.toString("hex"),
    liveCount: deduped.length,
    skippedExpiredCount,
  };
}

/** Decodes a binary `LNSR1` ring and provides O(log n) lookup by `tokenId`. */
export function decodeRing(bytes) {
  const buf = bytes instanceof Uint8Array ? Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength) : Buffer.from(bytes);
  if (buf.length < RING_HEADER_LEN) {
    throw new Error(`LNSR1 ring too short (${buf.length} bytes)`);
  }
  if (!buf.subarray(0, GATE_RING_MAGIC.length).equals(GATE_RING_MAGIC)) {
    throw new Error("Invalid LNSR1 ring magic header");
  }
  const version = buf[5];
  if (version !== GATE_RING_VERSION) {
    throw new Error(`Unsupported LNSR1 ring version ${version}`);
  }
  const collectionId = buf.subarray(6, 38).toString("hex");
  const epoch = buf.readUInt32LE(38);
  const headCommit = buf.subarray(42, 74).toString("hex");
  const count = buf.readUInt32LE(74);
  const expectedLen = RING_HEADER_LEN + count * RING_ENTRY_LEN;
  if (buf.length !== expectedLen) {
    throw new Error(`LNSR1 ring length mismatch: expected ${expectedLen}, got ${buf.length}`);
  }

  const readEntry = (idx) => {
    const base = RING_HEADER_LEN + idx * RING_ENTRY_LEN;
    const tokenId = buf.subarray(base, base + 32).toString("hex");
    const kem = buf.subarray(base + 32, base + 32 + ML_KEM_768_CT_LEN);
    const wrappedKey = buf.subarray(base + 32 + ML_KEM_768_CT_LEN, base + RING_ENTRY_LEN);
    return { tokenId, epoch, kem, wrappedKey };
  };

  const findEntry = (tokenIdHex) => {
    const target = hexToBytes32(tokenIdHex, "tokenId").toString("hex");
    let lo = 0;
    let hi = count - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const base = RING_HEADER_LEN + mid * RING_ENTRY_LEN;
      const cur = buf.subarray(base, base + 32).toString("hex");
      if (cur === target) return readEntry(mid);
      if (cur < target) lo = mid + 1;
      else hi = mid - 1;
    }
    return null;
  };

  return {
    version,
    collectionId,
    epoch,
    headCommit,
    count,
    readEntry,
    findEntry,
  };
}

/**
 * Opens a ticket's entry in a binary `LNSR1` ring, verifying `head_commit`.
 * Returns `null` if `tokenId` is absent from the ring (e.g. expired or revoked).
 * Throws if decryption fails (wrong key / tampered entry) or `head_commit` mismatches.
 */
export function openRingForTicket(ringBytes, tokenId, holderPrivateKey, { kem = defaultKem } = {}) {
  const ring = decodeRing(ringBytes);
  const entry = ring.findEntry(tokenId);
  if (!entry) return null;
  const unwrapped = unwrapEpochKey(entry, holderPrivateKey, { tokenId, kem });
  const actualCommit = computeHeadCommitHex(unwrapped.key);
  if (actualCommit !== ring.headCommit) {
    throw new Error(
      `Ring head_commit mismatch: expected ${ring.headCommit}, got ${actualCommit}`,
    );
  }
  return {
    collectionId: ring.collectionId,
    epoch: unwrapped.epoch,
    key: unwrapped.key,
    headCommit: actualCommit,
  };
}

/**
 * Builds `lns-gate.ring` (single file when <= 3,500 live tickets, or serial-sharded
 * `lns-gate.ring.0`, `lns-gate.ring.1`, ... + JSON index `lns-gate.ring` beyond 3,500).
 */
export function buildRingFiles({
  collectionId,
  epoch,
  epochKey,
  holders = [],
  nowMs = Date.now(),
  maxEntriesPerShard = MAX_RING_ENTRIES_PER_SHARD,
  kem = defaultKem,
}) {
  const live = [];
  let skippedExpiredCount = 0;
  for (const h of holders) {
    if (isHolderLive(h, nowMs)) live.push(h);
    else skippedExpiredCount += 1;
  }

  if (live.length <= maxEntriesPerShard) {
    const ring = encodeRing({ collectionId, epoch, epochKey, holders: live, nowMs, kem });
    return {
      sharded: false,
      collectionId: ring.collectionId,
      epoch: ring.epoch,
      headCommit: ring.headCommit,
      liveCount: ring.liveCount,
      skippedExpiredCount,
      files: [{ name: GATE_RING_FILENAME, bytes: ring.bytes, contentType: "application/octet-stream" }],
    };
  }

  // Shard by serial: floor((serial - 1) / maxEntriesPerShard), house ticket (serial 0) in shard 0.
  const shards = new Map();
  for (const h of live) {
    const serial = Number.isInteger(h.serial) && h.serial > 0 ? h.serial : 1;
    const shardIdx = Math.floor((serial - 1) / maxEntriesPerShard);
    let bucket = shards.get(shardIdx);
    if (!bucket) {
      bucket = [];
      shards.set(shardIdx, bucket);
    }
    bucket.push(h);
  }

  const files = [];
  const shardMeta = [];
  const sortedIndices = Array.from(shards.keys()).sort((a, b) => a - b);
  let headCommit = computeHeadCommitHex(epochKey);
  const cidHex = hexToBytes32(collectionId, "collectionId").toString("hex");
  for (const idx of sortedIndices) {
    const ring = encodeRing({ collectionId: cidHex, epoch, epochKey, holders: shards.get(idx), nowMs, kem });
    headCommit = ring.headCommit;
    const name = `${GATE_RING_FILENAME}.${idx}`;
    files.push({ name, bytes: ring.bytes, contentType: "application/octet-stream" });
    shardMeta.push({
      shard: idx,
      file: name,
      minSerial: idx * maxEntriesPerShard + 1,
      maxSerial: (idx + 1) * maxEntriesPerShard,
      count: ring.liveCount,
      sha256: sha256Hex(ring.bytes),
    });
  }

  const indexJson = Buffer.from(
    JSON.stringify(
      {
        version: 1,
        sharded: true,
        shardSize: maxEntriesPerShard,
        collection: cidHex,
        epoch,
        headCommit,
        liveCount: live.length,
        shards: shardMeta,
      },
      null,
      2,
    ) + "\n",
    "utf-8",
  );
  files.unshift({ name: GATE_RING_FILENAME, bytes: indexJson, contentType: "application/json" });
  return {
    sharded: true,
    collectionId: cidHex,
    epoch,
    headCommit,
    liveCount: live.length,
    skippedExpiredCount,
    files,
  };
}

// ---------------------------------------------------------------------------
// Path matching & LNS profile `gate.*` text parsing
// ---------------------------------------------------------------------------

/**
 * Validates and normalizes `gate.paths` from `lns.json` (e.g. `["members/"]`).
 * Returns sorted, deduplicated prefixes with trailing `/` and no leading `/`.
 */
export function normalizeGatePaths(rawPaths) {
  const arr = Array.isArray(rawPaths)
    ? rawPaths
    : typeof rawPaths === "string"
      ? rawPaths.split(",")
      : [];
  const out = [];
  const seen = new Set();
  for (const raw of arr) {
    if (typeof raw !== "string") {
      throw new Error(`gate.paths entries must be strings (got ${typeof raw})`);
    }
    const clean = raw.trim().replace(/\\/g, "/").replace(/^\/+/, "").replace(/\/+$/, "");
    if (!clean) {
      throw new Error("gate.paths cannot contain empty or root ('/') paths");
    }
    const segs = clean.split("/");
    for (const seg of segs) {
      if (!seg || seg.startsWith(".") || !isValidSegmentName(seg)) {
        throw new Error(`invalid gate.paths segment in ${JSON.stringify(raw)}`);
      }
    }
    const prefix = `${clean}/`;
    if (!seen.has(prefix)) {
      seen.add(prefix);
      out.push(prefix);
    }
  }
  if (out.length === 0) {
    throw new Error("gate.paths must contain at least one folder path (e.g. [\"members/\"])");
  }
  out.sort(cmpCodePoint);
  // Reject overlapping nested gated prefixes (e.g. `members/` and `members/vip/`)
  for (let i = 0; i < out.length; i += 1) {
    for (let j = i + 1; j < out.length; j += 1) {
      if (out[j].startsWith(out[i])) {
        throw new Error(`overlapping gate.paths entries: ${JSON.stringify(out[i])} and ${JSON.stringify(out[j])}`);
      }
    }
  }
  return out;
}

/**
 * Returns the matched normalized gated folder prefix (e.g. `"members/"`) if `relPath`
 * (no leading slash, e.g. `"members/post.html"` or `"members"`) lies inside one, else `null`.
 */
export function matchGatedFolder(relPath, normalizedGatePaths = []) {
  const clean = String(relPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  if (!clean) return null;
  for (const prefix of normalizedGatePaths) {
    const bare = prefix.slice(0, -1);
    if (clean === bare || clean.startsWith(prefix)) {
      return prefix;
    }
  }
  return null;
}

/**
 * Parses `gate`, `gate.collection`, and `gate.paths` from an on-chain LNS profile `texts` map.
 * Never throws on malformed on-chain texts; invalid entries are ignored safely.
 */
export function parseGateProfileTexts(texts) {
  if (!texts || typeof texts !== "object") {
    return { enabled: false, collection: null, paths: [] };
  }
  const mode = String(texts.gate || "").trim().toLowerCase();
  if (mode !== "nft") {
    return { enabled: false, collection: null, paths: [] };
  }
  const rawCollection = String(texts["gate.collection"] || "").trim().toLowerCase();
  const collection = HEX32_RE.test(rawCollection) ? rawCollection : null;
  const rawPaths = String(texts["gate.paths"] || "");
  const paths = [];
  const seen = new Set();
  for (const part of rawPaths.split(",")) {
    const clean = part.trim().replace(/\\/g, "/").replace(/^\/+/, "").replace(/\/+$/, "");
    if (!clean) continue;
    const segs = clean.split("/");
    if (segs.some((seg) => !seg || seg.startsWith(".") || !isValidSegmentName(seg))) continue;
    const prefix = `${clean}/`;
    if (!seen.has(prefix)) {
      seen.add(prefix);
      paths.push(prefix);
    }
  }
  paths.sort(cmpCodePoint);
  return {
    enabled: paths.length > 0,
    collection,
    paths,
  };
}

/**
 * Checks whether an HTTP request path (e.g. `"/members"`, `"/members/"`, `"/members/a.html"`)
 * falls under any gated folder in `gatePaths` (array of `"members/"` prefixes).
 * Returns the matched canonical folder URL prefix (e.g. `"/members/"`) or `null`.
 */
export function matchGatedRequestPath(reqPath, gatePaths = []) {
  if (!Array.isArray(gatePaths) || gatePaths.length === 0) return null;
  const clean = String(reqPath || "").split(/[?#]/)[0].replace(/^\/+/, "");
  if (!clean) return null;
  for (const prefix of gatePaths) {
    const bare = prefix.replace(/^\/+/, "").replace(/\/+$/, "");
    if (!bare) continue;
    if (clean === bare || clean.startsWith(`${bare}/`)) {
      return `/${bare}/`;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Members-only notice (HTTPS gateway and static snapshots): never unlocks anything
// ---------------------------------------------------------------------------

function escapeNoticeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Static, zero-JS, CDN-cached "Members only" notice served for paths under `gate.paths`
 * (and for any stored blob that is gate ciphertext). Same look as the no-site page.
 * The HTTPS gateway never holds keys, runs no page code, and never unlocks gated content:
 * members' pages open only in the Names Browser or the Names app, which hold the ticket.
 */
export function buildMembersOnlyPage({ name, gatedPath = "/", reportHref = "" }) {
  const safeName = escapeNoticeHtml(name);
  const cleanGated = String(gatedPath || "/").startsWith("/") ? String(gatedPath || "/") : `/${gatedPath}`;
  const lnsUri = `lns://${name}${cleanGated}`;
  const reportPart = reportHref
    ? ` <a href="${escapeNoticeHtml(reportHref)}" rel="noopener noreferrer">Report abuse</a>.`
    : "";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Members only · lns://${safeName}</title>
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
code{font:14px ui-monospace,"SF Mono",Menlo,Consolas,monospace;background:var(--code-bg);padding:1px 5px;border-radius:4px;overflow-wrap:anywhere}
.btns{display:flex;flex-wrap:wrap;gap:10px;margin:20px 0 4px}
.btn{display:inline-block;padding:10px 16px;border-radius:8px;border:1px solid var(--line);background:var(--soft);text-decoration:none;font-weight:600;min-height:44px}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--bg)}
footer{margin-top:40px;color:var(--muted);font-size:14px;border-top:1px solid var(--line);padding-top:16px}
</style></head>
<body><main>
<p class="code">Members only</p>
<h1>This part of lns://${safeName} is for members</h1>
<p class="lead">Members' pages open in the Names Browser or the Names app, for people who hold a ticket.</p>

<div class="card">
<h2 style="margin-top:0">Open it in the Names Browser</h2>
<p>The address is <code>${escapeNoticeHtml(lnsUri)}</code>. If you hold a ticket, the page opens there with no extra step.</p>
<div class="btns">
<a class="btn primary" href="${escapeNoticeHtml(lnsUri)}">Open in the Names Browser</a>
<a class="btn" href="/">Back to the public site</a>
</div>
</div>

<h2>Why it doesn't open here</h2>
<p>Members' pages are encrypted, and only a ticket holder's app can open them. This web gateway holds no keys and never unlocks them, so it shows this page instead.</p>
<p>No ticket yet? The Names Browser shows how to get one on the members' page itself. <a href="https://web.lnsweb.online/">Read how LNS web works</a>.</p>

<footer>This web gateway never shows members' pages.${reportPart}</footer>
</main></body></html>
`;
}

// ---------------------------------------------------------------------------
// Local publisher seed & state helpers (never stored inside `folder`)
// ---------------------------------------------------------------------------

export function computeHoldersFingerprint(holders = [], nowMs = Date.now()) {
  const live = [];
  for (const h of holders) {
    if (!isHolderLive(h, nowMs)) continue;
    const tid = hexToBytes32(h.tokenId, "holder.tokenId").toString("hex");
    const hk = normalizeHolderKeyBytes(h.holderKey, "holder.holderKey").toString("hex");
    live.push(`${tid}:${hk}`);
  }
  live.sort(cmpCodePoint);
  return sha256Hex(Buffer.from(live.join("\n"), "utf-8"));
}

export async function loadOrCreateGateSeed(seedPath, { dryRun = false } = {}) {
  try {
    const raw = (await readFile(seedPath, "utf-8")).trim();
    return { seed: hexToBytes32(raw, seedPath), created: false };
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
    const seed = crypto.randomBytes(32);
    if (!dryRun) {
      await mkdir(dirname(seedPath), { recursive: true });
      await writeFile(seedPath, seed.toString("hex") + "\n", { encoding: "utf-8", mode: 0o600 });
    }
    return { seed, created: true };
  }
}

export async function loadGateState(statePath) {
  try {
    const raw = await readFile(statePath, "utf-8");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;
    return parsed;
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw err;
  }
}

export async function saveGateState(statePath, state) {
  await mkdir(dirname(statePath), { recursive: true });
  await writeFile(statePath, JSON.stringify(state, null, 2) + "\n", { encoding: "utf-8", mode: 0o600 });
}

export async function loadHoldersFile(holdersPath) {
  try {
    const raw = await readFile(holdersPath, "utf-8");
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed;
    if (parsed && Array.isArray(parsed.holders)) return parsed.holders;
    throw new Error(`${holdersPath}: expected JSON array or { holders: [...] }`);
  } catch (err) {
    if (err.code === "ENOENT") return [];
    throw err;
  }
}
