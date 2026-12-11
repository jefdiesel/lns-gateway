// A lez-chunk v2 file (zstd, big pieces) works everywhere a v1 file does: /.lez/<cid>, a name's
// single-file root, and a folder site (lns-links lists) mixing v1 and v2 files.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import zlib from "node:zlib";

import {
  base58Decode,
  DEFAULT_CONFIG,
  deriveFromMaster,
  encodeNameRecord,
  encodeProfile,
  priceTierForLen,
  recordAddress,
  seal,
  sha256Bytes,
  tieredId,
} from "../derive.mjs";
import { LEZ_CHUNK_PROGRAM, lezChunkCidFromHash, MAX_PIECE, merkleRoot } from "../lezchunk.mjs";
import { createGatewayHandler } from "../serve.mjs";

const RPC = "http://127.0.0.1:19999/rpc";
const sha = (b) => createHash("sha256").update(b).digest();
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
function publicTx(program, message) {
  const raw = Buffer.concat([Buffer.from([0]), u32(0), u32(0), u32(0), u32(0), Buffer.alloc(32), Buffer.from(base58Decode(program)), u32(message.length), message]);
  return { raw, hash: sha(raw.subarray(1)).toString("hex") };
}
function fastDerive(name) {
  const base = deriveFromMaster(sha256Bytes(Buffer.from(`lezchunk-v2-test:${name}`, "utf-8")));
  return { ...base, slotId: tieredId(base.id, priceTierForLen(name.length)) };
}

function fakeLez() {
  const accounts = new Map();
  const txs = new Map();
  /** version 1: raw, pieces ≤ 64 KiB; version 2: zstd (encoding 1), one big piece up to 448 KiB. */
  function put(content, { filename, mime, version = 2 }) {
    const original = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf-8");
    const stored = version === 2 ? zlib.zstdCompressSync(original) : original;
    const p = Math.min(stored.length, version === 2 ? MAX_PIECE : 65536);
    const pieces = [];
    for (let i = 0; i < stored.length; i += p) pieces.push(stored.subarray(i, i + p));
    const root = merkleRoot(pieces);
    const pieceTxs = pieces.map((d, i) => {
      const tx = publicTx(LEZ_CHUNK_PROGRAM, Buffer.concat([Buffer.from([0]), root, u32(i), u32(pieces.length), u32(d.length), d]));
      txs.set(tx.hash, tx.raw);
      return Buffer.from(tx.hash, "hex");
    });
    const parts = [Buffer.from([1, version]), root, u64(stored.length), u32(p), u32(pieces.length), sha(original), str(filename), str(mime), u32(pieces.length), ...pieceTxs];
    if (version === 2) parts.push(Buffer.from([1]), u64(original.length));
    const tx = publicTx(LEZ_CHUNK_PROGRAM, Buffer.concat(parts));
    txs.set(tx.hash, tx.raw);
    return { cid: lezChunkCidFromHash(tx.hash), sha256: sha(original).toString("hex"), bytes: original, storedSize: stored.length };
  }
  function putName(name, texts) {
    const derived = fastDerive(name);
    accounts.set(recordAddress(DEFAULT_CONFIG.registry, derived.slotId), encodeNameRecord({ version: 7, sealed: seal(derived.key, encodeProfile({ name, texts }), "record") }));
  }
  async function fetchImpl(url, init = {}) {
    assert.equal(String(url), RPC);
    const body = JSON.parse(init.body || "{}");
    let result = null;
    if (body.method === "getAccountView") {
      const { account_id, program_account_id } = body.params[0];
      const bytes = accounts.get(account_id);
      result = bytes ? { data: { actor_states: { [program_account_id]: Array.from(bytes) } } } : null;
    } else if (body.method === "getTransaction") {
      const raw = txs.get(body.params[0]);
      result = raw ? [raw.toString("base64"), null] : null;
    } else {
      return new Response("bad rpc", { status: 400 });
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), { status: 200, headers: { "Content-Type": "application/json" } });
  }
  return { put, putName, fetchImpl };
}

function invoke(gateway, host, url) {
  return new Promise((resolve, reject) => {
    const headers = {};
    const chunks = [];
    const res = {
      statusCode: 200,
      headersSent: false,
      writableFinished: false,
      setHeader: (k, v) => void (headers[String(k).toLowerCase()] = v),
      getHeader: (k) => headers[String(k).toLowerCase()],
      writeHead(code, extra) {
        this.statusCode = code;
        for (const [k, v] of Object.entries(extra || {})) headers[k.toLowerCase()] = v;
        this.headersSent = true;
      },
      on() {},
      off() {},
      destroy() {},
      end(chunk) {
        if (chunk != null) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        this.headersSent = this.writableFinished = true;
        resolve({ status: this.statusCode, headers, body: Buffer.concat(chunks) });
      },
    };
    gateway.handleRequest({ method: "GET", url, headers: { host }, socket: { remoteAddress: "127.0.0.1" } }, res).catch(reject);
  });
}

test("live gateway: v2 (zstd) files serve like v1 files: /.lez/<cid>, single-file root, folder site", async () => {
  const env = fakeLez();
  // A big compressible page (stored as one v2 piece well above 64 KiB of original bytes).
  const bigHtml = `<!doctype html><html lang="en"><head><title>Big</title></head><body>${"<p>lez-chunk v2 page</p>\n".repeat(20_000)}</body></html>`;
  const index = env.put(bigHtml, { filename: "index.html", mime: "text/html" });
  assert.ok(index.bytes.length > 65536 && index.storedSize < index.bytes.length);
  const about = env.put("<!doctype html><html><head><title>About</title></head><body><h1>About v1</h1></body></html>", { filename: "about.html", mime: "text/html", version: 1 });
  const css = env.put("body{color:#222}\n".repeat(200), { filename: "site.css", mime: "text/css" });
  const docs = env.put(`# lns-links/1\nstyle.css ${css.cid} ${css.sha256}\n`, { filename: "docs.links", mime: "text/vnd.logos.lns-links" });
  const rootList = env.put(
    ["# lns-links/1", "# index index.html", `about.html ${about.cid} ${about.sha256}`, `docs/ ${docs.cid} ${docs.sha256}`, `index.html ${index.cid} ${index.sha256}`, ""].join("\n"),
    { filename: "root.links", mime: "text/vnd.logos.lns-links" },
  );
  env.putName("zsite", { cid: rootList.cid });
  const single = env.put("plain text, stored compressed\n".repeat(100), { filename: "notes.txt", mime: "text/plain" });
  env.putName("zsingle", { cid: single.cid });

  const gateway = createGatewayHandler({
    configOverrides: { domain: "nameswallet.app", sequencer: RPC, storageApi: "" },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });
  try {
    // /.lez/<cid> serves the ORIGINAL bytes of a v2 file, with its type, immutable.
    const raw = await invoke(gateway, "zsite.nameswallet.app", `/.lez/${css.cid}`);
    assert.equal(raw.status, 200);
    assert.deepEqual(raw.body, css.bytes);
    assert.match(raw.headers["content-type"], /^text\/css/);
    assert.ok(String(raw.headers["etag"]).startsWith(`"${css.sha256}`));

    // Folder site: v2 root list, v2 index, v1 page and a v2 file in a v2 sub-list.
    const home = await invoke(gateway, "zsite.nameswallet.app", "/");
    assert.equal(home.status, 200);
    assert.match(home.headers["content-type"], /^text\/html/);
    assert.ok(home.body.toString("utf-8").includes("<p>lez-chunk v2 page</p>"));
    const aboutRes = await invoke(gateway, "zsite.nameswallet.app", "/about.html");
    assert.equal(aboutRes.status, 200);
    assert.ok(aboutRes.body.toString("utf-8").includes("About v1"));
    const cssRes = await invoke(gateway, "zsite.nameswallet.app", "/docs/style.css");
    assert.equal(cssRes.status, 200);
    assert.deepEqual(cssRes.body, css.bytes);

    // A name whose cid is a single v2 file.
    const one = await invoke(gateway, "zsingle.nameswallet.app", "/");
    assert.equal(one.status, 200);
    assert.ok(one.body.toString("utf-8").includes("plain text, stored compressed"));
  } finally {
    await gateway.close();
  }
});

test("live gateway: a video or audio name gets a player page; the file stays at /.lez/<cid>", async () => {
  const env = fakeLez();
  const mp4 = Buffer.concat([Buffer.from([0, 0, 0, 0x18]), Buffer.from("ftypisom"), Buffer.alloc(4000, 7)]);
  const video = env.put(mp4, { filename: "clip.mp4", mime: "video/mp4", version: 1 });
  env.putName("zvideo", { cid: video.cid });
  const audio = env.put(Buffer.alloc(3000, 5), { filename: "song.mp3", mime: "audio/mpeg", version: 1 });
  env.putName("zaudio", { cid: audio.cid });
  const gateway = createGatewayHandler({
    configOverrides: { domain: "nameswallet.app", sequencer: RPC, storageApi: "" },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });
  try {
    const page = await invoke(gateway, "zvideo.nameswallet.app", "/");
    assert.equal(page.status, 200);
    assert.match(page.headers["content-type"], /^text\/html/);
    const html = page.body.toString("utf-8");
    assert.ok(html.includes(`<video controls playsinline preload="metadata" src="/.lez/${video.cid}">`));
    assert.match(String(page.headers["content-security-policy"]), /media-src 'self'/);
    assert.doesNotMatch(html, /<script/i);
    const file = await invoke(gateway, "zvideo.nameswallet.app", `/.lez/${video.cid}`);
    assert.equal(file.status, 200);
    assert.deepEqual(file.body, mp4);
    assert.match(file.headers["content-type"], /^video\/mp4/);
    const apage = await invoke(gateway, "zaudio.nameswallet.app", "/");
    assert.ok(apage.body.toString("utf-8").includes(`<audio controls preload="metadata" src="/.lez/${audio.cid}">`));
  } finally {
    await gateway.close();
  }
});

test("live gateway: a PDF name gets a page framing the inline PDF; the plain file stays a download; big files load", async () => {
  const env = fakeLez();
  // Over the old 8 MiB limit, stored raw in v2 pieces (zstd would shrink the zeros, so use v1-style raw via random-ish bytes).
  const big = Buffer.alloc(9 * 1024 * 1024);
  for (let i = 0; i < big.length; i += 4) big.writeUInt32LE((i * 2654435761) >>> 0, i);
  const pdf = Buffer.concat([Buffer.from("%PDF-1.6\n"), big]);
  const file = env.put(pdf, { filename: "lan-issue-03.pdf", mime: "application/pdf", version: 1 });
  env.putName("zpdf", { cid: file.cid });
  const gateway = createGatewayHandler({
    configOverrides: { domain: "nameswallet.app", sequencer: RPC, storageApi: "" },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });
  try {
    const page = await invoke(gateway, "zpdf.nameswallet.app", "/");
    assert.equal(page.status, 200);
    assert.match(page.headers["content-type"], /^text\/html/);
    const html = page.body.toString("utf-8");
    assert.ok(html.includes(`<iframe class="lns-pdf" src="/.lez/${file.cid}?lns-view=inline" title="lan-issue-03">`));
    const csp = String(page.headers["content-security-policy"]);
    assert.match(csp, /frame-src 'self'/);
    assert.doesNotMatch(csp, /sandbox/);
    assert.doesNotMatch(html, /<script/i);

    const inline = await invoke(gateway, "zpdf.nameswallet.app", `/.lez/${file.cid}?lns-view=inline`);
    assert.equal(inline.status, 200);
    assert.match(inline.headers["content-type"], /^application\/pdf/);
    assert.doesNotMatch(String(inline.headers["content-disposition"] || ""), /attachment/);
    assert.match(String(inline.headers["content-security-policy"]), /frame-ancestors 'self'/);
    assert.deepEqual(inline.body, pdf);

    const plain = await invoke(gateway, "zpdf.nameswallet.app", `/.lez/${file.cid}`);
    assert.equal(plain.status, 200);
    assert.match(String(plain.headers["content-disposition"] || ""), /attachment/);
    assert.notEqual(plain.headers["etag"], inline.headers["etag"]);
  } finally {
    await gateway.close();
  }
});
