import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  clearDeriveCache,
  configureDeriveCache,
  DEFAULT_CONFIG,
  DEFAULT_DERIVE_CACHE_MAX,
  deriveFromMaster,
  deriveName,
  encodeNameRecord,
  encodePage,
  encodePageContent,
  encodeProfile,
  getDeriveCacheSize,
  pageAddress,
  recordAddress,
  seal,
  sha256Bytes,
  sha256Hex,
} from "../derive.mjs";
import {
  DEFAULT_GATEWAY_DOMAIN,
  DEFAULT_MAX_DOWNLOAD_BYTES,
  DEFAULT_MAX_INLINE_BYTES,
  loadGatewayConfig,
  validateGatewayDomain,
} from "../gateway-config.mjs";
import { buildPurgeUrls, purgeGatewayHost } from "../purge.mjs";
import { isReservedLabel, parseGatewayHost, RESERVED_LABELS } from "../reserved.mjs";
import { GATEWAY_HTTP_CSP, sanitizeCss } from "../sanitize.mjs";
import { NO_SITE_PAGE_HTML, RAW_HTTP_CSP } from "../serve.mjs";
import {
  CACHE_CONTROL_BLOCKED,
  CACHE_CONTROL_IMMUTABLE,
  CACHE_CONTROL_NO_STORE,
  CACHE_CONTROL_NOT_FOUND,
  CACHE_CONTROL_SHORT,
  createGatewayHandler,
  createGatewayServer,
} from "../serve.mjs";
import { MANIFEST_KIND } from "../storage.mjs";
import { isMediaPath, maxBytesForSitePath, parseByteRange, servedTypeForPath } from "../serve.mjs";

const FAKE_CHAIN_URL = "fake://chain";
const FAKE_STORAGE_URL = "fake://storage/api/storage/v1";
const SECOND_DOMAIN = "lnsweb.example";
const utf8 = new TextEncoder();

/** Deterministic fast fake Argon2id replacement for flood/server tests (still exercises real AES-GCM + PDA derivation). */
function fastDerive(name) {
  const master = sha256Bytes(utf8.encode(`test-argon2:${name}`));
  return deriveFromMaster(master);
}

/** Pure in-memory fake LEZ 0.4 chain + fake Logos Storage node (zero network). */
function createFakeEnv({ programId = DEFAULT_CONFIG.registry, derive = fastDerive } = {}) {
  const accounts = new Map();
  const blobs = new Map();
  const rpcCalls = [];
  const storageCalls = [];
  let cidSeq = 0;
  let storageTimeoutCids = new Set();

  async function putName(name, texts = {}) {
    const { id, key } = await derive(name);
    const addr = recordAddress(programId, id);
    const sealed = seal(key, encodeProfile({ name, texts }), "record");
    accounts.set(addr, encodeNameRecord({ version: 6, sealed }));
    return addr;
  }

  async function putOnChainPage(name, body, contentType = "text/html; charset=utf-8", texts = {}) {
    const { id, key } = await derive(name);
    const recAddr = recordAddress(programId, id);
    if (!accounts.has(recAddr) || Object.keys(texts).length > 0) {
      await putName(name, texts);
    }
    const bodyBytes = typeof body === "string" ? utf8.encode(body) : new Uint8Array(body);
    const plaintext = encodePageContent(contentType, bodyBytes);
    const sealed = seal(key, plaintext, "page");
    const pAddr = pageAddress(programId, id);
    accounts.set(pAddr, encodePage(sealed));
    return { hash: sha256Hex(bodyBytes), bytes: bodyBytes };
  }

  function putBlob(content, contentType = "application/octet-stream") {
    const bytes = typeof content === "string" ? Buffer.from(content, "utf-8") : Buffer.from(content);
    const sha256 = sha256Hex(bytes);
    cidSeq += 1;
    const cid = `z4W2jSub${String(cidSeq).padStart(4, "0")}${sha256.slice(0, 20)}`;
    blobs.set(cid, { bytes, contentType });
    return { cid, sha256, size: bytes.length, contentType };
  }

  async function putManifestSite(name, fileEntries, { title = "Bundle", index = "/index.html", extraTexts = {} } = {}) {
    const files = {};
    for (const [sitePath, spec] of Object.entries(fileEntries)) {
      const content = typeof spec === "string" || Buffer.isBuffer(spec) ? spec : spec.content;
      const contentType =
        typeof spec === "object" && !Buffer.isBuffer(spec) ? spec.contentType : "text/html; charset=utf-8";
      files[sitePath] = putBlob(content, contentType);
    }
    const manifest = { kind: MANIFEST_KIND, version: 1, title, index, files };
    const root = putBlob(JSON.stringify(manifest, null, 2) + "\n", "application/vnd.logos.site-manifest+json");
    await putName(name, {
      cid: root.cid,
      "cid.sha256": root.sha256,
      "cid.type": "manifest",
      ...extraTexts,
    });
    return { root, files, manifest };
  }

  async function fetchImpl(url, init = {}) {
    const target = String(url);

    if (target === FAKE_CHAIN_URL) {
      const body = JSON.parse(init.body || "{}");
      rpcCalls.push(body);
      if (body.method === "getAccountView") {
        const { account_id, program_account_id } = body.params[0];
        const stateBytes = accounts.get(account_id);
        const result = stateBytes
          ? { data: { actor_states: { [program_account_id]: Array.from(stateBytes) } } }
          : null;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("bad rpc", { status: 400 });
    }

    if (target.startsWith(FAKE_STORAGE_URL)) {
      storageCalls.push(target);
      const m = target.slice(FAKE_STORAGE_URL.length).match(/^\/data\/([A-Za-z0-9]+)(\/network\/stream)?$/);
      if (m) {
        const cid = m[1];
        if (storageTimeoutCids.has(cid)) {
          const err = new Error("The operation was aborted due to timeout");
          err.name = "TimeoutError";
          throw err;
        }
        const item = blobs.get(cid);
        if (!item) return new Response("not found", { status: 404 });
        return new Response(item.bytes, {
          status: 200,
          headers: {
            "Content-Type": item.contentType,
            "Content-Length": String(item.bytes.length),
          },
        });
      }
      return new Response("not found", { status: 404 });
    }

    throw new Error(`unexpected fetch URL in offline test: ${target}`);
  }

  return {
    accounts,
    blobs,
    rpcCalls,
    storageCalls,
    storageTimeoutCids,
    putName,
    putOnChainPage,
    putBlob,
    putManifestSite,
    fetchImpl,
  };
}

/** Invokes `gateway.handleRequest(req, res)` in-process without opening any network socket. */
async function invokeGateway(gateway, { method = "GET", host, path = "/", headers = {} }) {
  const reqHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    reqHeaders[k.toLowerCase()] = v;
  }
  if (host !== undefined) {
    reqHeaders.host = host;
  }
  const req = { method, url: path, headers: reqHeaders };

  const resHeaders = {};
  const chunks = [];
  let finished = false;
  let resolveDone;
  const done = new Promise((r) => {
    resolveDone = r;
  });

  const res = {
    statusCode: 200,
    headersSent: false,
    setHeader(name, value) {
      resHeaders[String(name).toLowerCase()] = value;
    },
    getHeader(name) {
      return resHeaders[String(name).toLowerCase()];
    },
    removeHeader(name) {
      delete resHeaders[String(name).toLowerCase()];
    },
    writeHead(status, hdrs = {}) {
      this.statusCode = status;
      for (const [k, v] of Object.entries(hdrs)) {
        this.setHeader(k, v);
      }
      this.headersSent = true;
    },
    write(chunk) {
      this.headersSent = true;
      if (chunk !== undefined && chunk !== null) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      return true;
    },
    end(chunk) {
      if (chunk !== undefined && chunk !== null) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      this.headersSent = true;
      if (!finished) {
        finished = true;
        resolveDone();
      }
    },
  };

  await gateway.handleRequest(req, res);
  await done;

  const body = Buffer.concat(chunks);
  const response = {
    status: res.statusCode,
    headers: resHeaders,
    body,
    text: body.toString("utf-8"),
  };

  assertCommonSecurityHeaders(response);
  return response;
}

/** Asserts mandatory security invariants on EVERY gateway response (200, 304, 404, 405, 413, 415, 451, 502, 503, 504). */
function assertCommonSecurityHeaders(res) {
  assert.equal(res.headers["set-cookie"], undefined, "gateway must NEVER send Set-Cookie on any response");
  assert.equal(res.headers["x-content-type-options"], "nosniff");
  assert.equal(res.headers["referrer-policy"], "no-referrer");
  assert.equal(res.headers["x-frame-options"], "DENY");
  assert.equal(res.headers["cross-origin-opener-policy"], "same-origin");
  assert.ok(res.headers["permissions-policy"], "Permissions-Policy header must be set");
  assert.ok(res.headers["content-security-policy"], "Content-Security-Policy header must be set");
  assert.match(res.headers["content-security-policy"], /sandbox/);
  assert.match(res.headers["content-security-policy"], /frame-ancestors 'none'/);
  assert.match(res.headers["content-security-policy"], /default-src 'none'/);
}

// ---- `GET /.lns/raw/<cid>`: unmodified stored bytes of a blob in the name's CURRENT tree ----

const HOST = (n) => `${n}.${DEFAULT_GATEWAY_DOMAIN}`;
const RAW = (cid) => `/.lns/raw/${cid}`;

/** A links site with a page the sanitizer would rewrite (script, banner), a CSS file, a subfolder and a nested file. */
function putRawSite(env) {
  const html = `<!doctype html><html><head><title>Raw</title><script>alert(1)</script></head><body><h1>RAW-ME</h1></body></html>`;
  const page = env.putBlob(html, "text/html");
  const css = env.putBlob(`body{background:url("https://evil.test/x.png")}`, "text/css");
  const nested = env.putBlob("<!doctype html><p>nested</p>", "text/html");
  const sub = env.putBlob(`# lns-links/1\nguide.html ${nested.cid} ${nested.sha256}\n`, "text/plain");
  const root = env.putBlob(
    `# lns-links/1\n# index index.html\ndocs/ ${sub.cid} ${sub.sha256}\nindex.html ${page.cid} ${page.sha256}\nsite.css ${css.cid} ${css.sha256}\n`,
    "text/plain",
  );
  return { html, page, css, nested, sub, root };
}

function rawGateway(env, extra = {}, overrides = {}) {
  return createGatewayHandler({
    env: {},
    configOverrides: { domain: DEFAULT_GATEWAY_DOMAIN, sequencer: FAKE_CHAIN_URL, storageApi: FAKE_STORAGE_URL, ...overrides },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
    ...extra,
  });
}

function assertRawHeaders(r) {
  assert.equal(r.headers["content-type"], "application/octet-stream");
  assert.match(String(r.headers["content-disposition"]), /^attachment/);
  assert.equal(r.headers["x-content-type-options"], "nosniff");
  assert.equal(r.headers["content-security-policy"], RAW_HTTP_CSP);
  assert.equal(r.headers["cache-control"], CACHE_CONTROL_IMMUTABLE);
  assert.equal(r.headers["access-control-allow-origin"], "*");
  assert.equal(r.headers["x-robots-tag"], "noindex, nofollow");
}

// The raw route's CSP is exactly "sandbox; default-src 'none'" (no frame-ancestors; X-Frame-Options: DENY is still
// sent), so the shared header check is done by hand here.
const invokeRaw = (gw, opts) => invokeGatewayNoCspCheck(gw, opts);
async function invokeGatewayNoCspCheck(gw, { method = "GET", host, path = "/", headers = {} }) {
  const reqHeaders = { host };
  for (const [k, v] of Object.entries(headers)) reqHeaders[k.toLowerCase()] = v;
  const resHeaders = {};
  const chunks = [];
  let resolveDone;
  const done = new Promise((r) => (resolveDone = r));
  const res = {
    statusCode: 200,
    headersSent: false,
    setHeader(n, v) { resHeaders[String(n).toLowerCase()] = v; },
    getHeader(n) { return resHeaders[String(n).toLowerCase()]; },
    removeHeader(n) { delete resHeaders[String(n).toLowerCase()]; },
    write(c) { if (c) chunks.push(Buffer.from(c)); return true; },
    end(c) { if (c) chunks.push(Buffer.from(c)); this.headersSent = true; resolveDone(); },
  };
  await gw.handleRequest({ method, url: path, headers: reqHeaders }, res);
  await done;
  const body = Buffer.concat(chunks);
  assert.equal(resHeaders["set-cookie"], undefined);
  assert.equal(resHeaders["x-content-type-options"], "nosniff");
  assert.equal(resHeaders["referrer-policy"], "no-referrer");
  return { status: res.statusCode, headers: resHeaders, body, text: body.toString("utf-8") };
}

// ---- Media: byte ranges (206/416), .vtt captions, media size cap (2026-11-28) ----

test("parseByteRange: single ranges, suffixes, open ends, ignored and unsatisfiable forms", () => {
  assert.equal(parseByteRange(undefined, 100), null);
  assert.equal(parseByteRange("items=0-5", 100), null, "other units are ignored");
  assert.equal(parseByteRange("bytes=0-1,5-6", 100), null, "several ranges: whole body");
  assert.deepEqual(parseByteRange("bytes=0-9", 100), { start: 0, end: 9 });
  assert.deepEqual(parseByteRange("bytes=90-", 100), { start: 90, end: 99 });
  assert.deepEqual(parseByteRange("bytes=-10", 100), { start: 90, end: 99 });
  assert.deepEqual(parseByteRange("bytes=-500", 100), { start: 0, end: 99 });
  assert.deepEqual(parseByteRange("bytes=50-5000", 100), { start: 50, end: 99 });
  assert.deepEqual(parseByteRange(" BYTES = 1 - 2 ", 100), { start: 1, end: 2 });
  for (const bad of ["bytes=100-", "bytes=100-200", "bytes=5-3", "bytes=-0", "bytes=-", "bytes=abc", "bytes=1-x", "bytes=99999999999999999999-"]) {
    assert.deepEqual(parseByteRange(bad, 100), { unsatisfiable: true }, bad);
  }
  assert.deepEqual(parseByteRange("bytes=-5", 0), { unsatisfiable: true });
});

test("media paths get the download cap; other inline types keep the inline cap", () => {
  const caps = { maxInlineBytes: 10, maxDownloadBytes: 25 };
  for (const p of ["/a.mp4", "/v/B.WEBM", "/s.mp3", "/s.ogg", "/s.wav", "/x.mp4?t=1"]) {
    assert.equal(isMediaPath(p), true, p);
    assert.equal(maxBytesForSitePath(p, caps), 25, p);
  }
  for (const p of ["/index.html", "/a.png", "/c.vtt", "/s.css", "/f.woff2"]) {
    assert.equal(isMediaPath(p), false, p);
    assert.equal(maxBytesForSitePath(p, caps), 10, p);
  }
  assert.equal(maxBytesForSitePath("/app.zip", caps), 25);
  // Media stays inline (playable), never an attachment.
  assert.equal(servedTypeForPath("/a.mp4").download, false);
});

test(".vtt captions are served as text/vtt with CORS, inline", async () => {
  assert.deepEqual(servedTypeForPath("/captions.vtt"), {
    contentType: "text/vtt; charset=utf-8",
    kind: "binary",
    download: false,
    allowCors: true,
  });
  const env = createFakeEnv();
  const vtt = env.putBlob("WEBVTT\n\n00:00.000 --> 00:02.000\nHello\n", "text/vtt");
  const root = env.putBlob(`# lns-links/1\ncaptions.vtt ${vtt.cid} ${vtt.sha256}\n`, "text/plain");
  await env.putName("vttsite", { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "links" });
  const gw = rawGateway(env);
  const r = await invokeGateway(gw, { host: HOST("vttsite"), path: "/captions.vtt" });
  assert.equal(r.status, 200);
  assert.equal(r.headers["content-type"], "text/vtt; charset=utf-8");
  assert.equal(r.headers["access-control-allow-origin"], "*");
  assert.equal(r.headers["content-disposition"], undefined);
  assert.equal(r.text, env.blobs.get(vtt.cid).bytes.toString("utf-8"));
});

function putVideoSite(env, size = 1000) {
  const bytes = Buffer.alloc(size);
  for (let i = 0; i < size; i += 1) bytes[i] = i % 251;
  const video = env.putBlob(bytes, "video/mp4");
  const page = env.putBlob("<!doctype html><title>v</title><video src=app.mp4></video>", "text/html");
  const root = env.putBlob(
    `# lns-links/1\n# index index.html\napp.mp4 ${video.cid} ${video.sha256}\nindex.html ${page.cid} ${page.sha256}\n`,
    "text/plain",
  );
  return { bytes, video, page, root };
}

test("media: Range requests give 206 slices of the verified file; bad ranges 416; whole file advertises ranges", async () => {
  const env = createFakeEnv();
  const t = putVideoSite(env);
  await env.putName("vid", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
  const gw = rawGateway(env);
  const get = (headers = {}, method = "GET") => invokeGateway(gw, { host: HOST("vid"), path: "/app.mp4", headers, method });

  const full = await get();
  assert.equal(full.status, 200);
  assert.equal(full.headers["content-type"], "video/mp4");
  assert.equal(full.headers["accept-ranges"], "bytes");
  assert.equal(full.headers["content-length"], "1000");
  assert.deepEqual(full.body, t.bytes);

  const cases = [
    ["bytes=0-99", 0, 99],
    ["bytes=990-", 990, 999],
    ["bytes=-10", 990, 999],
    ["bytes=500-5000", 500, 999],
    ["bytes=0-0", 0, 0],
  ];
  for (const [h, s, e] of cases) {
    const r = await get({ Range: h });
    assert.equal(r.status, 206, h);
    assert.equal(r.headers["content-range"], `bytes ${s}-${e}/1000`, h);
    assert.equal(r.headers["content-length"], String(e - s + 1), h);
    assert.equal(r.headers["content-type"], "video/mp4");
    assert.equal(r.headers["accept-ranges"], "bytes");
    assert.equal(r.headers["etag"], `"${t.video.sha256}"`);
    assert.deepEqual(r.body, t.bytes.subarray(s, e + 1), h);
  }

  const head = await get({ Range: "bytes=0-9" }, "HEAD");
  assert.equal(head.status, 206);
  assert.equal(head.headers["content-length"], "10");
  assert.equal(head.body.length, 0);

  for (const h of ["bytes=1000-", "bytes=5-3", "bytes=abc", "bytes=-0"]) {
    const r = await get({ Range: h });
    assert.equal(r.status, 416, h);
    assert.equal(r.headers["content-range"], "bytes */1000", h);
    assert.equal(r.headers["cache-control"], CACHE_CONTROL_NO_STORE, h);
    assert.equal(r.body.length, 0, h);
  }

  // Ignored: several ranges, other units, a stale If-Range: the whole file.
  for (const headers of [{ Range: "bytes=0-1,5-6" }, { Range: "items=0-5" }, { Range: "bytes=0-9", "If-Range": '"stale"' }]) {
    const r = await get(headers);
    assert.equal(r.status, 200, JSON.stringify(headers));
    assert.deepEqual(r.body, t.bytes);
  }
  const ifr = await get({ Range: "bytes=0-9", "If-Range": `"${t.video.sha256}"` });
  assert.equal(ifr.status, 206);

  // A matching If-None-Match still wins (304).
  const r304 = await get({ Range: "bytes=0-9", "If-None-Match": `"${t.video.sha256}"` });
  assert.equal(r304.status, 304);

  // HTML pages are sanitized output: never ranged.
  const page = await invokeGateway(gw, { host: HOST("vid"), path: "/", headers: { Range: "bytes=0-5" } });
  assert.equal(page.status, 200);
  assert.equal(page.headers["accept-ranges"], undefined);
});

test("media: a range is never cut from bytes that fail the whole-file hash check", async () => {
  const env = createFakeEnv();
  const t = putVideoSite(env);
  await env.putName("vidbad", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
  const gw = rawGateway(env);
  const tampered = Buffer.from(t.bytes);
  tampered[999] ^= 0xff; // only the tail differs: the requested head range alone would look right
  env.blobs.set(t.video.cid, { bytes: tampered, contentType: "video/mp4" });
  const r = await invokeGateway(gw, { host: HOST("vidbad"), path: "/app.mp4", headers: { Range: "bytes=0-9" } });
  assert.equal(r.status, 502);
  assert.notEqual(r.status, 206);
  assert.equal(r.headers["content-range"], undefined);
});

test("media: video above the inline cap but under the download cap is served; other inline types still 413", async () => {
  const env = createFakeEnv();
  const t = putVideoSite(env, 3000);
  const img = env.putBlob(Buffer.alloc(3000, 7), "image/png");
  const root = env.putBlob(
    `# lns-links/1\n# index index.html\napp.mp4 ${t.video.cid} ${t.video.sha256}\nbig.png ${img.cid} ${img.sha256}\nindex.html ${t.page.cid} ${t.page.sha256}\n`,
    "text/plain",
  );
  await env.putName("vidsize", { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "links" });
  const gw = rawGateway(env, {}, { maxInlineBytes: 1024, maxDownloadBytes: 4096 });
  const v = await invokeGateway(gw, { host: HOST("vidsize"), path: "/app.mp4", headers: { Range: "bytes=2000-" } });
  assert.equal(v.status, 206);
  assert.equal(v.headers["content-range"], "bytes 2000-2999/3000");
  assert.equal((await invokeGateway(gw, { host: HOST("vidsize"), path: "/big.png" })).status, 413);
  const big = putVideoSite(env, 5000);
  const root2 = env.putBlob(`# lns-links/1\napp.mp4 ${big.video.cid} ${big.video.sha256}\n`, "text/plain");
  await env.putName("vidtoobig", { cid: root2.cid, "cid.sha256": root2.sha256, "cid.type": "links" });
  assert.equal((await invokeGateway(gw, { host: HOST("vidtoobig"), path: "/app.mp4" })).status, 413);
});

test("raw route: Range requests are served from the verified copy too", async () => {
  const env = createFakeEnv();
  const t = putVideoSite(env);
  await env.putName("vidraw", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
  const gw = rawGateway(env);
  const r = await invokeRaw(gw, { host: HOST("vidraw"), path: RAW(t.video.cid), headers: { Range: "bytes=10-19" } });
  assert.equal(r.status, 206);
  assert.equal(r.headers["content-range"], "bytes 10-19/1000");
  assert.equal(r.headers["accept-ranges"], "bytes");
  assert.deepEqual(r.body, t.bytes.subarray(10, 20));
  const bad = await invokeRaw(gw, { host: HOST("vidraw"), path: RAW(t.video.cid), headers: { Range: "bytes=2000-" } });
  assert.equal(bad.status, 416);
});
