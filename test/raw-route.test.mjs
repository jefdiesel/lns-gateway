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

test("raw route: every in-tree CID (root list, folder list, page, CSS, nested file) is served byte-identical", async () => {
  const env = createFakeEnv();
  const t = putRawSite(env);
  await env.putName("rawsite", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
  const gw = rawGateway(env);

  // The sanitized page really differs from the stored bytes (the reason this route exists).
  const page = await invokeGateway(gw, { host: HOST("rawsite"), path: "/" });
  assert.equal(page.status, 200);
  assert.notEqual(sha256Hex(page.body), t.page.sha256);

  for (const blob of [t.root, t.sub, t.page, t.css, t.nested]) {
    const r = await invokeRaw(gw, { host: HOST("rawsite"), path: RAW(blob.cid) });
    assert.equal(r.status, 200, `raw ${blob.cid}`);
    assert.equal(sha256Hex(r.body), blob.sha256, "raw bytes must be exactly the stored bytes");
    assert.deepEqual(r.body, env.blobs.get(blob.cid).bytes);
    assertRawHeaders(r);
    assert.equal(r.headers["etag"], `"${blob.sha256}"`);
    assert.equal(r.headers["x-lns-sha256"], blob.sha256);
    assert.equal(r.headers["content-length"], String(blob.size));
  }
  const raw = await invokeRaw(gw, { host: HOST("rawsite"), path: RAW(t.page.cid) });
  assert.match(raw.text, /<script>alert\(1\)<\/script>/, "raw is never sanitized");
  assert.doesNotMatch(raw.text, /lns-gateway-bar/);

  // Revalidation with the ETag: 304, no body.
  const r304 = await invokeRaw(gw, { host: HOST("rawsite"), path: RAW(t.css.cid), headers: { "If-None-Match": `"${t.css.sha256}"` } });
  assert.equal(r304.status, 304);
  assert.equal(r304.body.length, 0);
});

test("raw route: HEAD gives the same headers and no body", async () => {
  const env = createFakeEnv();
  const t = putRawSite(env);
  await env.putName("rawhead", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
  const gw = rawGateway(env);
  const get = await invokeRaw(gw, { host: HOST("rawhead"), path: RAW(t.nested.cid) });
  const head = await invokeRaw(gw, { method: "HEAD", host: HOST("rawhead"), path: RAW(t.nested.cid) });
  assert.equal(head.status, 200);
  assert.equal(head.body.length, 0);
  assertRawHeaders(head);
  assert.equal(head.headers["content-length"], get.headers["content-length"]);
  assert.equal(head.headers["etag"], get.headers["etag"]);
  const headMiss = await invokeRaw(gw, { method: "HEAD", host: HOST("rawhead"), path: RAW("zNotInTree000000") });
  assert.equal(headMiss.status, 404);
  assert.equal(headMiss.body.length, 0);
});

test("raw route: a CID not in the current tree, other /.lns/ paths, and no-site names all get the identical no-site 404", async () => {
  const env = createFakeEnv();
  const t = putRawSite(env);
  const other = env.putBlob("<!doctype html><p>another site's file</p>", "text/html");
  await env.putName("rawmiss", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
  await env.putName("othersite", { cid: other.cid, "cid.sha256": other.sha256, "cid.type": "single" });
  await env.putName("nosite", { bio: "no site" });
  const gw = rawGateway(env);

  const noSite = await invokeGateway(gw, { host: HOST("nosuchname"), path: "/" });
  assert.equal(noSite.status, 404);
  assert.equal(noSite.text, NO_SITE_PAGE_HTML);

  const cases = [
    ["rawmiss", RAW(other.cid)], // stored on the node, but another name's file
    ["rawmiss", RAW("zDvZNotStoredAnywhere01")],
    ["rawmiss", "/.lns/raw/"],
    ["rawmiss", "/.lns/raw/abc"], // too short to be a CID
    ["rawmiss", "/.lns/whatever"],
    ["rawmiss", `/.lns/raw/${t.page.cid}/x`],
    ["nosite", RAW(t.page.cid)],
    ["nosuchname", RAW(t.page.cid)],
  ];
  for (const [n, p] of cases) {
    const r = await invokeGateway(gw, { host: HOST(n), path: p });
    assert.equal(r.status, 404, `${n} ${p}`);
    assert.deepEqual(r.body, noSite.body, `${n} ${p}: same bytes as the no-site page`);
    assert.equal(r.headers["cache-control"], noSite.headers["cache-control"]);
    assert.equal(r.headers["content-type"], noSite.headers["content-type"]);
  }
  // A CID that left the tree after a re-publish is no longer served.
  const okBefore = await invokeRaw(gw, { host: HOST("othersite"), path: RAW(other.cid) });
  assert.equal(okBefore.status, 200);
  const next = env.putBlob("<!doctype html><p>v2</p>", "text/html");
  await env.putName("othersite", { cid: next.cid, "cid.sha256": next.sha256, "cid.type": "single" });
  gw.clearSiteCache("othersite", { soft: true });
  const gone = await invokeGateway(gw, { host: HOST("othersite"), path: RAW(other.cid) });
  assert.equal(gone.status, 404);
  assert.deepEqual(gone.body, noSite.body);
  const now2 = await invokeRaw(gw, { host: HOST("othersite"), path: RAW(next.cid) });
  assert.equal(now2.status, 200);
  assert.equal(sha256Hex(now2.body), next.sha256);
});

test("raw route: gateway=off is the no-site page and Storage is never asked", async () => {
  const env = createFakeEnv();
  const t = putRawSite(env);
  await env.putName("rawoff", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links", gateway: "off" });
  const gw = rawGateway(env);
  const before = env.storageCalls.length;
  for (const blob of [t.root, t.page]) {
    const r = await invokeGateway(gw, { host: HOST("rawoff"), path: RAW(blob.cid) });
    assert.equal(r.status, 404);
    assert.equal(r.text, NO_SITE_PAGE_HTML);
  }
  assert.equal(env.storageCalls.length, before, "gateway=off must not fetch from Storage");
});

test("raw route: never sends bytes that don't match the pinned hash", async () => {
  const env = createFakeEnv();
  const t = putRawSite(env);
  await env.putName("rawbad", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
  const gw = rawGateway(env);
  // Storage now returns different bytes for the CSS file's CID.
  env.blobs.set(t.css.cid, { bytes: Buffer.from("body{color:red}"), contentType: "text/css" });
  const r = await invokeGateway(gw, { host: HOST("rawbad"), path: RAW(t.css.cid) });
  assert.equal(r.status, 502);
  assert.equal(r.headers["cache-control"], CACHE_CONTROL_NO_STORE);
  assert.doesNotMatch(r.text, /color:red/);
});

test("raw route: manifest sites, single-file CIDs and on-chain links roots; on-chain pages have no raw CIDs", async () => {
  const env = createFakeEnv();
  const { root, files } = await env.putManifestSite("rawmani", { "/index.html": "<!doctype html><h1>M</h1>", "/a.css": { content: "p{}", contentType: "text/css" } });
  const single = env.putBlob("<!doctype html><h1>S</h1>", "text/html");
  await env.putName("rawsingle", { cid: single.cid, "cid.sha256": single.sha256, "cid.type": "single" });
  const leaf = env.putBlob("<!doctype html><h1>L</h1>", "text/html");
  await env.putOnChainPage("rawchainlinks", `# lns-links/1\nindex.html ${leaf.cid} ${leaf.sha256}\n`, "text/lns-links; charset=utf-8");
  await env.putOnChainPage("rawchain", "<!doctype html><h1>C</h1>");
  const gw = rawGateway(env);

  for (const [n, b] of [["rawmani", root], ["rawmani", files["/index.html"]], ["rawmani", files["/a.css"]], ["rawsingle", single], ["rawchainlinks", leaf]]) {
    const r = await invokeRaw(gw, { host: HOST(n), path: RAW(b.cid) });
    assert.equal(r.status, 200, `${n} ${b.cid}`);
    assert.equal(sha256Hex(r.body), b.sha256);
  }
  const c = await invokeGateway(gw, { host: HOST("rawchain"), path: RAW(single.cid) });
  assert.equal(c.status, 404);
  assert.equal(c.text, NO_SITE_PAGE_HTML);
});

test("raw route: takedowns work exactly as for pages (name, root, blob, folder) and purge the raw URLs", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-gw-raw-block-"));
  const blocklistPath = join(workDir, "blocklist.json");
  const tokenFile = join(workDir, "cf.token");
  try {
    const env = createFakeEnv();
    const t = putRawSite(env);
    await env.putName("rawtake", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
    await env.putName("rawname", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
    await writeFile(blocklistPath, JSON.stringify({ names: {}, roots: {}, blobs: {} }), "utf-8");
    await writeFile(tokenFile, "test-token\n", "utf-8");
    const purged = [];
    const fetchImpl = async (url, init) => {
      if (String(url).startsWith("https://api.cloudflare.com/")) {
        purged.push(...JSON.parse(init.body).files);
        return new Response(JSON.stringify({ success: true }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      return env.fetchImpl(url, init);
    };
    const gw = createGatewayHandler({
      env: {},
      configOverrides: {
        domain: DEFAULT_GATEWAY_DOMAIN,
        sequencer: FAKE_CHAIN_URL,
        storageApi: FAKE_STORAGE_URL,
        blocklistPath,
        cfZoneId: "zone1234567890",
        cfTokenFile: tokenFile,
      },
      fetchImpl,
      deriveFn: fastDerive,
      blocklistRecheckMs: 0,
    });
    for (const b of [t.page, t.nested, t.css]) {
      assert.equal((await invokeRaw(gw, { host: HOST("rawtake"), path: RAW(b.cid) })).status, 200);
    }
    assert.equal((await invokeRaw(gw, { host: HOST("rawname"), path: RAW(t.page.cid) })).status, 200);

    const pageBlocked = async (n, p) => (await invokeGateway(gw, { host: HOST(n), path: p })).status;

    // A blob: the page and its raw CID are both 451, the rest of the site still serves; the raw URL is purged.
    await writeFile(blocklistPath, JSON.stringify({ names: {}, roots: {}, blobs: { [t.css.sha256]: { reason: "x" } } }), "utf-8");
    assert.equal(await pageBlocked("rawtake", "/site.css"), 451);
    const rb = await invokeGateway(gw, { host: HOST("rawtake"), path: RAW(t.css.cid) });
    assert.equal(rb.status, 451);
    assert.equal(rb.headers["cache-control"], CACHE_CONTROL_BLOCKED);
    assert.equal((await invokeRaw(gw, { host: HOST("rawtake"), path: RAW(t.page.cid) })).status, 200);
    await gw.flushPurges();
    assert.ok(purged.includes(`https://rawtake.${DEFAULT_GATEWAY_DOMAIN}/.lns/raw/${t.css.cid}`), purged.join(" "));

    // A folder: everything under it, raw included, is 451 (as `/_imm/` and pages are).
    await writeFile(blocklistPath, JSON.stringify({ names: {}, roots: {}, blobs: { [t.css.sha256]: { reason: "x" }, [t.sub.sha256]: { reason: "folder" } } }), "utf-8");
    assert.equal(await pageBlocked("rawtake", "/docs/guide.html"), 451);
    assert.equal((await invokeGateway(gw, { host: HOST("rawtake"), path: RAW(t.nested.cid) })).status, 451);
    assert.equal((await invokeGateway(gw, { host: HOST("rawtake"), path: RAW(t.sub.cid) })).status, 451);
    await gw.flushPurges();
    assert.ok(purged.includes(`https://rawtake.${DEFAULT_GATEWAY_DOMAIN}/.lns/raw/${t.nested.cid}`), purged.join(" "));

    // A name: 451 before any lookup, like its pages; every raw URL it served is purged.
    purged.length = 0;
    await writeFile(blocklistPath, JSON.stringify({ names: { rawname: { reason: "phishing" } }, roots: {}, blobs: {} }), "utf-8");
    assert.equal(await pageBlocked("rawname", "/"), 451);
    assert.equal((await invokeGateway(gw, { host: HOST("rawname"), path: RAW(t.page.cid) })).status, 451);
    await gw.flushPurges();
    assert.ok(purged.includes(`https://rawname.${DEFAULT_GATEWAY_DOMAIN}/.lns/raw/${t.page.cid}`), purged.join(" "));

    // A root: 451 for the page and every raw CID of that site.
    await writeFile(blocklistPath, JSON.stringify({ names: {}, roots: { [t.root.sha256]: { reason: "takedown-of-root" } }, blobs: {} }), "utf-8");
    assert.equal(await pageBlocked("rawtake", "/"), 451);
    for (const b of [t.root, t.page]) {
      assert.equal((await invokeGateway(gw, { host: HOST("rawtake"), path: RAW(b.cid) })).status, 451);
    }
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("raw route: size limits are the same as for pages", async () => {
  const env = createFakeEnv();
  const big = env.putBlob("x".repeat(5000), "text/html");
  const bin = env.putBlob(Buffer.alloc(5000, 1), "application/octet-stream");
  const root = env.putBlob(`# lns-links/1\nbig.html ${big.cid} ${big.sha256}\napp.zip ${bin.cid} ${bin.sha256}\n`, "text/plain");
  await env.putName("rawsize", { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "links" });
  const gw = rawGateway(env, {}, { maxInlineBytes: 1024, maxDownloadBytes: 8192 });
  assert.equal((await invokeGateway(gw, { host: HOST("rawsize"), path: "/big.html" })).status, 413);
  assert.equal((await invokeGateway(gw, { host: HOST("rawsize"), path: RAW(big.cid) })).status, 413);
  const z = await invokeRaw(gw, { host: HOST("rawsize"), path: RAW(bin.cid) });
  assert.equal(z.status, 200);
  assert.equal(sha256Hex(z.body), bin.sha256);
});

test("raw route: a subfolder Storage can't give right now is a retryable 502 for a miss, never the 404", async () => {
  const env = createFakeEnv();
  const t = putRawSite(env);
  await env.putName("rawflaky", { cid: t.root.cid, "cid.sha256": t.root.sha256, "cid.type": "links" });
  const gw = rawGateway(env);
  const saved = env.blobs.get(t.sub.cid);
  env.blobs.delete(t.sub.cid);
  const miss = await invokeGateway(gw, { host: HOST("rawflaky"), path: RAW(t.nested.cid) });
  assert.equal(miss.status, 502);
  assert.equal(miss.headers["cache-control"], CACHE_CONTROL_NO_STORE);
  // what is known is still served
  assert.equal((await invokeRaw(gw, { host: HOST("rawflaky"), path: RAW(t.page.cid) })).status, 200);
  env.blobs.set(t.sub.cid, saved);
});
