// lez-chunk format v1 + v2 reader (lezchunk.mjs): the shared test vectors (fixtures/lez-chunk-vectors.json,
// copied from zone-study/chunk-v2/vectors.json) and end-to-end reads through a fake LEZ RPC.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import zlib from "node:zlib";

import { base58Decode, DEFAULT_CONFIG } from "../derive.mjs";
import {
  decodeInstruction,
  ENCODING_NONE,
  ENCODING_ZSTD,
  fetchLezChunkFile,
  LEZ_CHUNK_PROGRAM,
  LEZ_CHUNK_PROGRAMS,
  lezChunkCidFromHash,
  MAX_PIECE,
  MAX_PIECE_V1,
  merkleRoot,
  verifyLezChunkPieces,
} from "../lezchunk.mjs";

const V = JSON.parse(readFileSync(new URL("./fixtures/lez-chunk-vectors.json", import.meta.url), "utf-8"));
const RPC = "http://127.0.0.1:19999/rpc";
const OTHER_PROGRAM = "11111111111111111111111111111112"; // a second, made-up program id for list tests

const sha = (b) => createHash("sha256").update(b).digest();
const hex = (s) => Buffer.from(s, "hex");
const mod251 = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i % 251));
const cut = (b, p) => {
  const out = [];
  for (let i = 0; i < b.length; i += p) out.push(b.subarray(i, i + p));
  return out;
};
const leafHex = (i, d) => {
  const idx = Buffer.alloc(4);
  idx.writeUInt32LE(i);
  return sha(Buffer.concat([Buffer.from("lez-chunk/leaf/v1"), idx, d])).toString("hex");
};
const zstd19 = (b) => zlib.zstdCompressSync(b, { params: { [zlib.constants.ZSTD_c_compressionLevel]: 19 } });
// Deterministic incompressible bytes (so a zstd file still needs big pieces).
const noise = (n, seed = "noise") => {
  const out = [];
  for (let i = 0; out.length * 32 < n; i++) out.push(sha(Buffer.from(`${seed}:${i}`)));
  return Buffer.concat(out).subarray(0, n);
};

const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};
const str = (s) => {
  const b = Buffer.from(s, "utf-8");
  return Buffer.concat([u32(b.length), b]);
};

function manifestMsg({ version, root, totalSize, pieceSize, total, fileSha256, filename = "f", mime = "application/octet-stream", pieceTxs, encoding = 0, originalSize = totalSize }) {
  const parts = [Buffer.from([1, version]), root, u64(totalSize), u32(pieceSize), u32(total), fileSha256, str(filename), str(mime), u32(pieceTxs.length), ...pieceTxs.map((h) => hex(h))];
  if (version === 2) parts.push(Buffer.from([encoding]), u64(originalSize));
  return Buffer.concat(parts);
}
const pieceMsg = (root, index, total, data) => Buffer.concat([Buffer.from([0]), root, u32(index), u32(total), u32(data.length), data]);

function publicTx(program, message) {
  const raw = Buffer.concat([Buffer.from([0]), u32(0), u32(0), u32(0), u32(0), Buffer.alloc(32), Buffer.from(base58Decode(program)), u32(message.length), message]);
  return { raw, hash: sha(raw.subarray(1)).toString("hex") };
}

/** A fake LEZ RPC that only answers getTransaction. */
function fakeChain() {
  const txs = new Map();
  const fetchImpl = async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    assert.equal(method, "getTransaction");
    const raw = txs.get(params[0]);
    const result = raw ? [raw.toString("base64"), null] : null;
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { headers: { "content-type": "application/json" } });
  };
  /**
   * Uploads `original` like the uploader would, with knobs to lie or break things. Returns the CID.
   * stored: the bytes cut into pieces (default: the file, or its zstd stream for encoding 1).
   */
  function upload(original, { version = 2, encoding = ENCODING_NONE, pieceSize, stored, originalSize, fileSha256, program = LEZ_CHUNK_PROGRAM, pieceProgram, tamper } = {}) {
    const body = stored ?? (encoding === ENCODING_ZSTD ? zstd19(original) : original);
    const p = pieceSize ?? Math.min(body.length, version === 1 ? MAX_PIECE_V1 : MAX_PIECE);
    const pieces = cut(body, p);
    const root = merkleRoot(pieces);
    const sent = tamper ? tamper(pieces.map((x) => Buffer.from(x))) : pieces;
    const pieceTxs = sent.map((d, i) => {
      const tx = publicTx(pieceProgram ?? program, pieceMsg(root, i, pieces.length, d));
      txs.set(tx.hash, tx.raw);
      return tx.hash;
    });
    const m = manifestMsg({ version, root, totalSize: body.length, pieceSize: p, total: pieces.length, fileSha256: fileSha256 ?? sha(original), filename: "x.html", mime: "text/html", pieceTxs, encoding, originalSize: originalSize ?? original.length });
    const tx = publicTx(program, m);
    txs.set(tx.hash, tx.raw);
    return lezChunkCidFromHash(tx.hash);
  }
  return { fetchImpl, upload };
}

// --- program id list ---------------------------------------------------------------------------

test("lez-chunk program ids are one frozen list in DEFAULT_CONFIG, holding today's v1 program", () => {
  assert.ok(Object.isFrozen(DEFAULT_CONFIG.lezChunkPrograms));
  assert.equal(LEZ_CHUNK_PROGRAMS, DEFAULT_CONFIG.lezChunkPrograms);
  assert.ok(LEZ_CHUNK_PROGRAMS.includes("G6P3usoP91WiTi8ZnvtMLfPgayK5z8wCtoXqC4uJmCHE"));
  assert.equal(LEZ_CHUNK_PROGRAM, "G6P3usoP91WiTi8ZnvtMLfPgayK5z8wCtoXqC4uJmCHE");
});

// --- shared vectors (pure: no network) -------------------------------------------------------------

test("vectors: v1 leaves and Merkle roots match", () => {
  for (const v of V.vectors) {
    if (v.expect_error) continue;
    const data = v.pattern === "mod251" ? mod251(v.size) : hex(v.data_hex);
    const pieces = cut(data, v.piece_size);
    assert.equal(pieces.length, v.expected_total, v.name);
    if (v.expected_pieces_hex) assert.deepEqual(pieces.map((x) => x.toString("hex")), v.expected_pieces_hex, v.name);
    assert.deepEqual(pieces.map((d, i) => leafHex(i, d)), v.leaves, v.name);
    assert.equal(merkleRoot(pieces).toString("hex"), v.root, v.name);
    assert.equal(sha(data).toString("hex"), v.file_sha256, v.name);
  }
});

test("vectors: v1 manifests decode and verify; tamper cases are refused", async () => {
  const byName = Object.fromEntries(V.vectors.map((v) => [v.name, v]));
  for (const mv of V.v1_manifests) {
    const v = byName[mv.vector];
    const m = decodeInstruction(hex(mv.manifest_hex));
    assert.equal(m.kind, "manifest");
    assert.equal(m.version, 1);
    assert.equal(m.encoding, ENCODING_NONE);
    assert.equal(m.originalSize, m.totalSize);
    assert.equal(m.root.toString("hex"), v.root);
    assert.equal(m.fileSha256.toString("hex"), v.file_sha256);
    const pieces = v.expected_pieces_hex.map(hex);
    assert.equal((await verifyLezChunkPieces(m, pieces)).toString("hex"), v.data_hex);
  }
  const m3 = decodeInstruction(hex(V.v1_manifests.find((x) => x.vector === "3P-minus-1").manifest_hex));
  for (const t of V.tamper_cases) {
    const v = byName[t.vector];
    let pieces = v.expected_pieces_hex.map(hex);
    if (t.kind === "reorder") pieces = t.order.map((i) => pieces[i]);
    if (t.kind === "drop") pieces = pieces.filter((_, i) => i !== t.drop_index);
    if (t.kind === "flip_byte") pieces[t.piece][t.offset] ^= 0xff;
    const merkleRootOk = merkleRoot(pieces).toString("hex") === v.root;
    assert.equal(merkleRootOk, false, t.name);
    if (t.vector === "3P-minus-1") await assert.rejects(verifyLezChunkPieces(m3, pieces), t.name);
  }
});

test("vectors: v2 manifests decode; root over STORED bytes; decode to the original", async () => {
  for (const v of V.v2_vectors) {
    const m = decodeInstruction(hex(v.manifest_hex));
    assert.equal(m.version, 2, v.name);
    assert.equal(m.encoding, v.encoding, v.name);
    assert.equal(m.originalSize, v.original_size, v.name);
    assert.equal(m.totalSize, v.total_size, v.name);
    assert.equal(m.pieceSize, v.piece_size, v.name);
    assert.equal(m.total, v.expected_total, v.name);
    assert.equal(m.filename, v.filename);
    assert.equal(m.mime, v.mime);
    assert.equal(m.root.toString("hex"), v.root, v.name);
    assert.equal(m.fileSha256.toString("hex"), v.file_sha256, v.name);
    const pieces = cut(hex(v.stored_hex), v.piece_size);
    assert.deepEqual(pieces.map((d, i) => leafHex(i, d)), v.leaves, v.name);
    const out = await verifyLezChunkPieces(m, pieces);
    assert.equal(out.toString("hex"), v.original_hex, v.name);
  }
  // The zstd vector: a flipped stored byte fails the Merkle root, before any decompression.
  const z = V.v2_vectors.find((v) => v.encoding === 1);
  const pieces = cut(Buffer.from(hex(z.stored_hex)), z.piece_size);
  pieces[1][0] ^= 0x01;
  await assert.rejects(verifyLezChunkPieces(decodeInstruction(hex(z.manifest_hex)), pieces), /Merkle root/);
});

test("manifest decode refuses unknown versions and encodings, and bad v2 sizes", () => {
  const base = { root: Buffer.alloc(32, 7), totalSize: 11, pieceSize: 4, total: 3, fileSha256: Buffer.alloc(32), pieceTxs: ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)] };
  assert.doesNotThrow(() => decodeInstruction(manifestMsg({ ...base, version: 1 })));
  assert.doesNotThrow(() => decodeInstruction(manifestMsg({ ...base, version: 2, encoding: 1, originalSize: 5000 })));
  for (const version of [0, 3, 255]) {
    assert.throws(() => decodeInstruction(manifestMsg({ ...base, version: 1 }).fill(version, 1, 2)), /version/, `version ${version}`);
  }
  for (const encoding of [2, 255]) {
    assert.throws(() => decodeInstruction(manifestMsg({ ...base, version: 2, encoding })), /encoding/, `encoding ${encoding}`);
  }
  // encoding 0 stores the file as is.
  assert.throws(() => decodeInstruction(manifestMsg({ ...base, version: 2, encoding: 0, originalSize: 12 })), /original_size must equal/);
  assert.throws(() => decodeInstruction(manifestMsg({ ...base, version: 2, encoding: 1, originalSize: 0 })), /original file size/);
  // Above the gateway's 8 MiB cap: refused before any piece is fetched or decompressed.
  assert.throws(() => decodeInstruction(manifestMsg({ ...base, version: 2, encoding: 1, originalSize: 2 ** 32 })), /original file size/);
  // Piece size limits: v1 ≤ 64 KiB, v2 ≤ 448 KiB.
  const big = (version, pieceSize) => manifestMsg({ ...base, version, totalSize: pieceSize, pieceSize, total: 1, pieceTxs: ["aa".repeat(32)] });
  assert.throws(() => decodeInstruction(big(1, MAX_PIECE_V1 + 1)), /piece layout/);
  assert.doesNotThrow(() => decodeInstruction(big(2, MAX_PIECE)));
  assert.throws(() => decodeInstruction(big(2, MAX_PIECE + 1)), /piece layout/);
  // A truncated v2 manifest (no original_size) is refused.
  const v2 = manifestMsg({ ...base, version: 2, encoding: 1, originalSize: 5000 });
  assert.throws(() => decodeInstruction(v2.subarray(0, v2.length - 8)), /truncated/);
});

// --- end to end through a fake RPC ----------------------------------------------------------------

test("v1 file still reads end to end (raw pieces of 64 KiB)", async () => {
  const chain = fakeChain();
  const original = mod251(3 * 65536 - 1);
  const cid = chain.upload(original, { version: 1, pieceSize: 65536 });
  const f = await fetchLezChunkFile(RPC, cid, { fetchImpl: chain.fetchImpl });
  assert.ok(f.bytes.equals(original));
  assert.equal(f.version, 1);
  assert.equal(f.fileSha256, sha(original).toString("hex"));
  assert.equal(f.mime, "text/html");
});

test("v2 zstd file with a 448 KiB-class piece reads end to end and returns the ORIGINAL bytes", async () => {
  const chain = fakeChain();
  // ~600 KB: incompressible noise (needs a piece > 64 KiB) plus highly compressible text.
  const original = Buffer.concat([noise(300_000), Buffer.from("<p>lez-chunk v2</p>\n".repeat(15_000))]);
  const stored = zstd19(original);
  assert.ok(stored.length > MAX_PIECE_V1 && stored.length < original.length);
  const cid = chain.upload(original, { encoding: ENCODING_ZSTD, pieceSize: MAX_PIECE });
  const f = await fetchLezChunkFile(RPC, cid, { fetchImpl: chain.fetchImpl });
  assert.ok(f.bytes.equals(original));
  assert.equal(f.version, 2);
  assert.equal(f.encoding, ENCODING_ZSTD);
  assert.equal(f.fileSha256, sha(original).toString("hex"));
  // Same file split in several pieces works too.
  const cid2 = chain.upload(original, { encoding: ENCODING_ZSTD, pieceSize: 100_000 });
  assert.ok((await fetchLezChunkFile(RPC, cid2, { fetchImpl: chain.fetchImpl })).bytes.equals(original));
  // v2 with encoding 0 (raw, big piece).
  const raw = noise(200_000, "raw");
  const cid3 = chain.upload(raw, { encoding: ENCODING_NONE, pieceSize: MAX_PIECE });
  assert.ok((await fetchLezChunkFile(RPC, cid3, { fetchImpl: chain.fetchImpl })).bytes.equals(raw));
});

test("a v1 manifest cannot carry a piece bigger than 64 KiB", async () => {
  const chain = fakeChain();
  const cid = chain.upload(noise(100_000), { version: 1, pieceSize: 100_000 });
  await assert.rejects(fetchLezChunkFile(RPC, cid, { fetchImpl: chain.fetchImpl }), /piece layout/);
});

test("zip bomb: a stream that inflates past original_size is refused", async () => {
  const chain = fakeChain();
  const bomb = Buffer.alloc(64 * 1024 * 1024); // 64 MiB of zeros -> a few KB of zstd
  const stored = zstd19(bomb);
  assert.ok(stored.length < 10_000);
  // Declares 1,000 bytes (and a matching SHA for nothing in particular): refused at the cap.
  const cid = chain.upload(Buffer.alloc(1000), { encoding: ENCODING_ZSTD, stored });
  const rss0 = process.memoryUsage().rss;
  await assert.rejects(fetchLezChunkFile(RPC, cid, { fetchImpl: chain.fetchImpl }), /more than original_size/);
  assert.ok(process.memoryUsage().rss - rss0 < 48 * 1024 * 1024, "did not inflate the bomb");
  // Declaring the maximum the gateway allows still stops at the cap.
  const cid2 = chain.upload(Buffer.alloc(8 * 1024 * 1024), { encoding: ENCODING_ZSTD, stored });
  await assert.rejects(fetchLezChunkFile(RPC, cid2, { fetchImpl: chain.fetchImpl }), /more than original_size/);
});

test("wrong original_size is refused both ways", async () => {
  const chain = fakeChain();
  const original = Buffer.from("hello lez-chunk v2 ".repeat(500));
  const small = chain.upload(original, { encoding: ENCODING_ZSTD, originalSize: original.length - 1 });
  await assert.rejects(fetchLezChunkFile(RPC, small, { fetchImpl: chain.fetchImpl }), /more than original_size/);
  const large = chain.upload(original, { encoding: ENCODING_ZSTD, originalSize: original.length + 1 });
  await assert.rejects(fetchLezChunkFile(RPC, large, { fetchImpl: chain.fetchImpl }), /does not match original_size/);
});

test("a truncated zstd stream (consistent root) is refused by the size/SHA checks", async () => {
  const chain = fakeChain();
  const original = noise(50_000, "trunc");
  const stored = zstd19(original);
  const cid = chain.upload(original, { encoding: ENCODING_ZSTD, stored: stored.subarray(0, stored.length - 100) });
  await assert.rejects(fetchLezChunkFile(RPC, cid, { fetchImpl: chain.fetchImpl }), /original_size|SHA-256|zstd/);
  // Right size, wrong file: SHA-256 refuses.
  const cid2 = chain.upload(original, { encoding: ENCODING_ZSTD, fileSha256: sha(Buffer.from("other")) });
  await assert.rejects(fetchLezChunkFile(RPC, cid2, { fetchImpl: chain.fetchImpl }), /SHA-256/);
  // Not zstd at all.
  const cid3 = chain.upload(Buffer.from("plain"), { encoding: ENCODING_ZSTD, stored: Buffer.from("this is not a zstd stream") });
  await assert.rejects(fetchLezChunkFile(RPC, cid3, { fetchImpl: chain.fetchImpl }), /zstd decompression failed/);
});

test("a corrupted piece of a zstd file fails the Merkle root (checked before decompression)", async () => {
  const chain = fakeChain();
  const original = Buffer.concat([noise(150_000, "c"), Buffer.alloc(50_000, 0x41)]);
  const cid = chain.upload(original, { encoding: ENCODING_ZSTD, pieceSize: 65_536, tamper: (ps) => ((ps[1][10] ^= 0xff), ps) });
  await assert.rejects(fetchLezChunkFile(RPC, cid, { fetchImpl: chain.fetchImpl }), /Merkle root/);
  // A piece of the wrong length (same total bytes, cut differently) is refused too.
  const cid2 = chain.upload(original, {
    encoding: ENCODING_ZSTD,
    pieceSize: 65_536,
    tamper: (ps) => [Buffer.concat([ps[0], ps[1].subarray(0, 1)]), ps[1].subarray(1), ...ps.slice(2)],
  });
  await assert.rejects(fetchLezChunkFile(RPC, cid2, { fetchImpl: chain.fetchImpl }), /wrong length|piece size/);
});

test("program list: any listed program is accepted; pieces must be on the manifest's program", async () => {
  const chain = fakeChain();
  const original = Buffer.from("program list test");
  const programs = [LEZ_CHUNK_PROGRAM, OTHER_PROGRAM];
  const onOther = chain.upload(original, { program: OTHER_PROGRAM });
  assert.ok((await fetchLezChunkFile(RPC, onOther, { programs, fetchImpl: chain.fetchImpl })).bytes.equals(original));
  // Not listed (default list): refused.
  await assert.rejects(fetchLezChunkFile(RPC, onOther, { fetchImpl: chain.fetchImpl }), /not a lez-chunk program/);
  // Manifest on one listed program, pieces on another listed program: refused.
  const mixed = chain.upload(original, { program: LEZ_CHUNK_PROGRAM, pieceProgram: OTHER_PROGRAM });
  await assert.rejects(fetchLezChunkFile(RPC, mixed, { programs, fetchImpl: chain.fetchImpl }), /another program/);
});

test("zstd window limit (2^23): a level-19 streamed frame decodes; a frame declaring a bigger window is refused", async () => {
  const stream = (src, params) =>
    new Promise((resolve) => {
      const z = zlib.createZstdCompress({ params });
      const out = [];
      z.on("data", (c) => out.push(c));
      z.on("end", () => resolve(Buffer.concat(out)));
      z.end(src);
    });
  const chain = fakeChain();
  const original = Buffer.from("small file, streamed without a pledged size\n".repeat(50));
  // Streaming with no pledged size declares the level's window (2^23 at level 19), not the file's size.
  const ok = await stream(original, { [zlib.constants.ZSTD_c_compressionLevel]: 19 });
  const cidOk = chain.upload(original, { encoding: ENCODING_ZSTD, stored: ok });
  assert.ok((await fetchLezChunkFile(RPC, cidOk, { fetchImpl: chain.fetchImpl })).bytes.equals(original));
  const wide = await stream(original, { [zlib.constants.ZSTD_c_windowLog]: 27 });
  const cidWide = chain.upload(original, { encoding: ENCODING_ZSTD, stored: wide });
  await assert.rejects(fetchLezChunkFile(RPC, cidWide, { fetchImpl: chain.fetchImpl }), /zstd decompression failed/);
});
