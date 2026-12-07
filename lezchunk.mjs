// lez-chunk: files stored inside LEZ v0.4.1 transactions (no Logos Storage). A name's `cid` record
// may hold a lez-chunk CID: CIDv1, multicodec 0x300c01 (private-use range), multihash sha2-256 of
// the manifest transaction (= its LEZ tx hash), base58btc with the multibase prefix "z".
//
// Reading one: getTransaction(manifest) -> check sha256(tx bytes) == the CID's hash, the root call
// goes to a lez-chunk program (DEFAULT_CONFIG.lezChunkPrograms) and decodes as a Manifest; then every
// piece transaction listed in it: sha256(tx bytes) == the listed hash, the manifest's program, a Piece
// with the manifest's root/total, its own index and its exact length; then the Merkle root over the
// STORED bytes and their size; then (format v2, encoding 1) zstd decompression capped at
// original_size; then the original file's size and SHA-256.
// Format: https://github.com/jefdiesel/lez-chunk SPEC.md (lez-chunk format v1 and v2).

import { createHash } from "node:crypto";
import zlib from "node:zlib";
import { promisify } from "node:util";
import { DEFAULT_CONFIG } from "./derive.mjs";

export const LEZ_CHUNK_CODEC = 0x300c01;
/** Every lez-chunk program id this gateway accepts (the list lives in DEFAULT_CONFIG, derive.mjs). */
export const LEZ_CHUNK_PROGRAMS = DEFAULT_CONFIG.lezChunkPrograms;
/** The first (v1) lez-chunk program id; kept for callers and tests that build v1 files. */
export const LEZ_CHUNK_PROGRAM = LEZ_CHUNK_PROGRAMS[0];
// Gateway limit, not a format limit: neither the stored bytes nor the original file may exceed this.
export const MAX_FILE = 8 * 1024 * 1024;
const MAX_PIECES = 4096;
export const MAX_PIECE_V1 = 65536;
export const MAX_PIECE = 458752; // format v2 (448 KiB)
export const ENCODING_NONE = 0;
export const ENCODING_ZSTD = 1;
// zstd window limit (2^23 = 8 MiB = MAX_FILE): covers every stream the uploader writes (level 19) for
// any file the gateway accepts, and stops a hostile frame from making the decoder reserve up to 128 MiB.
const ZSTD_WINDOW_LOG_MAX = 23;
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const sha256 = (b) => createHash("sha256").update(b).digest();

function varint(n) {
  const out = [];
  for (;;) {
    const b = n & 0x7f;
    n = Math.floor(n / 128);
    out.push(n ? b | 0x80 : b);
    if (!n) return Buffer.from(out);
  }
}
const CID_PREFIX = Buffer.concat([varint(1), varint(LEZ_CHUNK_CODEC), Buffer.from([0x12, 0x20])]);

function b58decode(s) {
  let n = 0n;
  for (const c of s) {
    const v = B58.indexOf(c);
    if (v < 0) return null;
    n = n * 58n + BigInt(v);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const body = n === 0n ? Buffer.alloc(0) : Buffer.from(hex, "hex");
  const zeros = s.length - s.replace(/^1+/, "").length;
  return Buffer.concat([Buffer.alloc(zeros), body]);
}
function b58encode(buf) {
  let n = BigInt("0x" + (buf.length ? buf.toString("hex") : "0"));
  let s = "";
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of buf) {
    if (b !== 0) break;
    s = "1" + s;
  }
  return s;
}

/** The manifest transaction hash (64 hex) inside a lez-chunk CID, or null for any other CID. */
export function lezChunkHashFromCid(cid) {
  if (typeof cid !== "string" || !cid.startsWith("z") || cid.length > 80) return null;
  const raw = b58decode(cid.slice(1));
  if (!raw || raw.length !== CID_PREFIX.length + 32 || !raw.subarray(0, CID_PREFIX.length).equals(CID_PREFIX)) return null;
  return raw.subarray(CID_PREFIX.length).toString("hex");
}

export function lezChunkCidFromHash(hex) {
  return "z" + b58encode(Buffer.concat([CID_PREFIX, Buffer.from(hex, "hex")]));
}

class Reader {
  constructor(b) {
    this.b = b;
    this.p = 0;
  }
  take(n, what) {
    if (!Number.isSafeInteger(n) || n < 0 || this.p + n > this.b.length) throw new Error(`truncated in ${what}`);
    const out = this.b.subarray(this.p, this.p + n);
    this.p += n;
    return out;
  }
  u8(w) {
    return this.take(1, w)[0];
  }
  u32(w) {
    return this.take(4, w).readUInt32LE(0);
  }
  u64(w) {
    const v = this.take(8, w).readBigUInt64LE(0);
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`${w} too large`);
    return Number(v);
  }
  count(w, item) {
    const n = this.u32(w);
    if (n * item > this.b.length - this.p) throw new Error(`impossible ${w} count ${n}`);
    return n;
  }
  str(w, max) {
    const n = this.count(w, 1);
    if (n > max) throw new Error(`${w} too long`);
    return new TextDecoder("utf-8", { fatal: true }).decode(this.take(n, w));
  }
}

/** Root call of a Borsh LeeTransaction::Public: { program (base58), message (Buffer) }. */
export function decodeRootCall(raw) {
  const r = new Reader(raw);
  const tag = r.u8("variant");
  if (tag !== 0) throw new Error("not a public LEZ transaction");
  r.take(r.count("actors", 65) * 65, "actors");
  r.take(r.count("authorized accounts", 32) * 32, "authorized accounts");
  r.take(r.count("promotions", 8) * 8, "promotions");
  r.take(r.count("private signers", 64) * 64, "private signers");
  r.take(32, "root account");
  const program = b58encode(Buffer.from(r.take(32, "root program")));
  const message = Buffer.from(r.take(r.count("root message", 1), "root message"));
  return { program, message };
}

/** A lez-chunk Instruction (Borsh): { kind: "piece", root, index, total, data } | { kind: "manifest", ... }. */
export function decodeInstruction(msg) {
  const r = new Reader(msg);
  const tag = r.u8("instruction");
  let out;
  if (tag === 0) {
    const root = Buffer.from(r.take(32, "root"));
    const index = r.u32("index");
    const total = r.u32("total");
    const n = r.count("data", 1);
    if (n < 1 || n > MAX_PIECE) throw new Error("piece size out of range");
    out = { kind: "piece", root, index, total, data: Buffer.from(r.take(n, "data")) };
    if (total < 1 || total > MAX_PIECES || index >= total) throw new Error("piece index out of range");
  } else if (tag === 1) {
    const version = r.u8("version");
    if (version !== 1 && version !== 2) throw new Error(`manifest version ${version} is not supported (1 or 2)`);
    const root = Buffer.from(r.take(32, "root"));
    const totalSize = r.u64("total_size");
    const pieceSize = r.u32("piece_size");
    const total = r.u32("total");
    const fileSha256 = Buffer.from(r.take(32, "file_sha256"));
    const filename = r.str("filename", 256);
    const mime = r.str("mime", 128);
    const n = r.count("piece_txs", 32);
    const pieceTxs = [];
    for (let i = 0; i < n; i++) pieceTxs.push(Buffer.from(r.take(32, "piece_txs")).toString("hex"));
    // Version 2 appends `encoding: u8, original_size: u64`; version 1 stores the file as is.
    const encoding = version === 2 ? r.u8("encoding") : ENCODING_NONE;
    const originalSize = version === 2 ? r.u64("original_size") : totalSize;
    out = { kind: "manifest", version, root, totalSize, pieceSize, total, fileSha256, filename, mime, pieceTxs, encoding, originalSize };
    if (encoding !== ENCODING_NONE && encoding !== ENCODING_ZSTD) throw new Error(`unknown encoding ${encoding} (0 = none, 1 = zstd)`);
    if (encoding === ENCODING_NONE && originalSize !== totalSize) throw new Error("encoding 0: original_size must equal total_size");
    if (totalSize < 1 || totalSize > MAX_FILE) throw new Error("file size out of range");
    if (originalSize < 1 || originalSize > MAX_FILE) throw new Error("original file size out of range");
    const maxPiece = version === 1 ? MAX_PIECE_V1 : MAX_PIECE;
    if (pieceSize < 1 || pieceSize > maxPiece || total < 1 || total > MAX_PIECES) throw new Error("piece layout out of range");
    if (Math.ceil(totalSize / pieceSize) !== total || n !== total) throw new Error("piece count does not match the size");
  } else {
    throw new Error(`unknown instruction ${tag}`);
  }
  if (r.p !== msg.length) throw new Error("trailing bytes after the instruction");
  return out;
}

const LEAF = Buffer.from("lez-chunk/leaf/v1");
const NODE = Buffer.from("lez-chunk/node/v1");
export function merkleRoot(pieces) {
  let level = pieces.map((d, i) => {
    const idx = Buffer.alloc(4);
    idx.writeUInt32LE(i);
    return sha256(Buffer.concat([LEAF, idx, d]));
  });
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i + 1 < level.length; i += 2) next.push(sha256(Buffer.concat([NODE, level[i], level[i + 1]])));
    if (level.length % 2) next.push(level[level.length - 1]);
    level = next;
  }
  return level[0];
}

/** Expected length of piece `i` of manifest `m`: piece_size, the last one the remainder. */
export function expectedPieceLength(m, i) {
  return i === m.total - 1 ? m.totalSize - (m.total - 1) * m.pieceSize : m.pieceSize;
}

const zstdDecompress = promisify(zlib.zstdDecompress);

/**
 * Decompresses one zstd stream, refusing as soon as the output would exceed `cap` bytes (zip-bomb
 * guard). Node grows the output as it goes (maxOutputLength), so nothing is allocated from `cap`.
 */
export async function zstdDecompressCapped(stored, cap) {
  try {
    return await zstdDecompress(stored, {
      maxOutputLength: cap,
      params: { [zlib.constants.ZSTD_d_windowLogMax]: ZSTD_WINDOW_LOG_MAX },
    });
  } catch (e) {
    if (e && e.code === "ERR_BUFFER_TOO_LARGE") throw new Error(`the zstd stream decompresses to more than original_size (${cap} bytes): refused`);
    throw new Error(`zstd decompression failed: ${e && e.message ? e.message : e}`);
  }
}

/**
 * Checks pieces (in index order) against a decoded manifest and returns the ORIGINAL file: exact piece
 * lengths, every leaf and the Merkle root over the STORED bytes, the stored size; then decodes
 * (encoding 1: zstd capped at original_size) and checks the original size and SHA-256. Throws on any
 * mismatch. Pure: no network.
 */
export async function verifyLezChunkPieces(m, pieces) {
  if (m.kind !== "manifest") throw new Error("not a manifest");
  if (pieces.length !== m.total) throw new Error(`expected ${m.total} pieces, got ${pieces.length}`);
  for (let i = 0; i < pieces.length; i++) {
    if (!pieces[i] || pieces[i].length !== expectedPieceLength(m, i)) throw new Error(`piece ${i} has the wrong length`);
  }
  if (!merkleRoot(pieces).equals(m.root)) throw new Error("the pieces do not match the Merkle root");
  const stored = Buffer.concat(pieces);
  if (stored.length !== m.totalSize) throw new Error("the file size does not match the manifest");
  let bytes;
  if (m.encoding === ENCODING_NONE) bytes = stored;
  else if (m.encoding === ENCODING_ZSTD) bytes = await zstdDecompressCapped(stored, m.originalSize);
  else throw new Error(`unknown encoding ${m.encoding}`);
  if (bytes.length !== m.originalSize) throw new Error("the decoded file size does not match original_size");
  if (!sha256(bytes).equals(m.fileSha256)) throw new Error("the file does not match its SHA-256");
  return bytes;
}

/** getTransaction(hash) on `rpc`, checked against its hash; returns the root call. */
async function fetchTx(rpc, hash, { signal, timeoutMs, fetchImpl = fetch }) {
  const res = await fetchImpl(rpc, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getTransaction", params: [hash] }),
    redirect: "error",
    signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`LEZ RPC answered ${res.status}`);
  const body = await res.json();
  const result = body && body.result;
  if (result === null || result === undefined) throw new Error(`transaction ${hash.slice(0, 12)}… is not on LEZ`);
  if (!Array.isArray(result) || result.length !== 2 || typeof result[0] !== "string") throw new Error("unexpected getTransaction answer");
  const raw = Buffer.from(result[0], "base64");
  if (raw.length < 2 || sha256(raw.subarray(1)).toString("hex") !== hash) throw new Error(`transaction ${hash.slice(0, 12)}… does not match its hash`);
  return decodeRootCall(raw);
}

/**
 * Reads and checks the file a lez-chunk CID names (format v1 or v2). Returns { bytes (the original
 * file), mime, filename, fileSha256 (hex, of the original file), manifestHash, version, encoding }.
 * The manifest must be sent to one of `programs` and every piece to that same program. Throws on any
 * failed check; nothing unchecked is returned.
 */
export async function fetchLezChunkFile(rpc, cid, { programs = LEZ_CHUNK_PROGRAMS, signal = null, timeoutMs = 15000, parallel = 4, fetchImpl = fetch } = {}) {
  const manifestHash = lezChunkHashFromCid(cid);
  if (!manifestHash) throw new Error("not a lez-chunk CID");
  const m0 = await fetchTx(rpc, manifestHash, { signal, timeoutMs, fetchImpl });
  if (!programs.includes(m0.program)) throw new Error(`manifest was sent to ${m0.program}, not a lez-chunk program`);
  const program = m0.program;
  const m = decodeInstruction(m0.message);
  if (m.kind !== "manifest") throw new Error("the CID names a piece, not a manifest");
  const pieces = new Array(m.total);
  let next = 0;
  const worker = async () => {
    while (next < m.total) {
      const i = next++;
      const call = await fetchTx(rpc, m.pieceTxs[i], { signal, timeoutMs, fetchImpl });
      if (call.program !== program) throw new Error(`piece ${i} was sent to another program`);
      const p = decodeInstruction(call.message);
      if (p.kind !== "piece" || p.index !== i || p.total !== m.total || !p.root.equals(m.root)) throw new Error(`piece ${i} does not belong to this file`);
      if (p.data.length !== expectedPieceLength(m, i)) throw new Error(`piece ${i} has the wrong length`);
      pieces[i] = p.data;
    }
  };
  await Promise.all(Array.from({ length: Math.min(parallel, m.total) }, worker));
  const bytes = await verifyLezChunkPieces(m, pieces);
  return { bytes, mime: m.mime, filename: m.filename, fileSha256: m.fileSha256.toString("hex"), manifestHash, version: m.version, encoding: m.encoding };
}
