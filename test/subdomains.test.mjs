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

test("gateway-config.mjs defaults, second domain setting, and validation", () => {
  const def = loadGatewayConfig({});
  assert.equal(def.domain, DEFAULT_GATEWAY_DOMAIN);
  assert.equal(def.abuseUrl, `https://${DEFAULT_GATEWAY_DOMAIN}/abuse`);
  assert.equal(def.maxInlineBytes, DEFAULT_MAX_INLINE_BYTES);
  assert.equal(def.maxDownloadBytes, DEFAULT_MAX_DOWNLOAD_BYTES);
  assert.equal(def.maxInlineBytes, 10 * 1024 * 1024);
  assert.equal(def.maxDownloadBytes, 25 * 1024 * 1024);

  // Moving to another domain via one env var updates both domain and default abuseUrl
  const alt = loadGatewayConfig({
    GATEWAY_DOMAIN: SECOND_DOMAIN,
    GATEWAY_MAX_INLINE: "2097152",
    GATEWAY_MAX_DOWNLOAD: "8388608",
  });
  assert.equal(alt.domain, SECOND_DOMAIN);
  assert.equal(alt.abuseUrl, `https://${SECOND_DOMAIN}/abuse`);
  assert.equal(alt.maxInlineBytes, 2 * 1024 * 1024);
  assert.equal(alt.maxDownloadBytes, 8 * 1024 * 1024);

  // Custom abuse URL override
  const customAbuse = loadGatewayConfig({
    GATEWAY_DOMAIN: SECOND_DOMAIN,
    GATEWAY_ABUSE_URL: "https://safety.example/report",
  });
  assert.equal(customAbuse.abuseUrl, "https://safety.example/report");

  // Invalid settings rejected
  assert.throws(() => validateGatewayDomain("https://bad.example"), /bare hostname/i);
  assert.throws(() => validateGatewayDomain("*.bad.example"), /bare hostname/i);
  assert.throws(() => validateGatewayDomain("localhost"), /two DNS labels/i);
  assert.throws(() => loadGatewayConfig({ GATEWAY_ABUSE_URL: "http://insecure.example/abuse" }), /https:\/\//i);
  assert.throws(() => loadGatewayConfig({ GATEWAY_MAX_INLINE: "notanumber" }), /integer/i);
  assert.throws(() => loadGatewayConfig({ GATEWAY_PORT: "70000" }), /between/i);
});

test("label rules, apex rejection, Punycode xn--*, multi-level, and reserved names on both default and second domain", async () => {
  const requiredReserved = [
    "www",
    "lez",
    "mail",
    "api",
    "login",
    "verify",
    "support",
    "security",
    "abuse",
    "terms",
    "status",
    "admin",
    "static",
    "assets",
    "cdn",
  ];
  // Locked short LNS names (1-4 characters, admin-only) are left free for their own sites.
  for (const free of ["apps", "lns", "vest", "wallet", "bridge", "explorer", "browser"]) assert.equal(RESERVED_LABELS.has(free), false, `${free} must not be reserved`);
  for (const lure of ["claim", "airdrop", "downloads", "recovery", "seedphrase", "walletconnect"]) assert.equal(isReservedLabel(lure), true, `${lure} must be reserved`);

  for (const label of requiredReserved) {
    assert.equal(RESERVED_LABELS.has(label), true, `expected ${label} in RESERVED_LABELS`);
    assert.equal(isReservedLabel(label), true);
  }
  assert.equal(isReservedLabel("xn--80ak6aa92e"), true);
  assert.equal(isReservedLabel("XN--puny"), true);
  assert.equal(isReservedLabel("helloworld"), false);
  assert.equal(isReservedLabel("nameswallet"), false);

  for (const domain of [DEFAULT_GATEWAY_DOMAIN, SECOND_DOMAIN]) {
    // Valid labels (case-insensitive, optional port)
    assert.deepEqual(parseGatewayHost(`Demo.${domain}`, domain), {
      ok: true,
      name: "demo",
      host: `demo.${domain}`,
    });
    assert.deepEqual(parseGatewayHost(`a-1.${domain}:443`, domain), {
      ok: true,
      name: "a-1",
      host: `a-1.${domain}`,
    });
    assert.equal(parseGatewayHost(`${"a".repeat(32)}.${domain}`, domain).ok, true);

    // Apex domain itself must NEVER be served
    assert.equal(parseGatewayHost(domain, domain).ok, false);
    assert.equal(parseGatewayHost(domain, domain).reason, "apex");

    // Multi-level, wrong domain, invalid chars, >32 chars, Punycode, reserved
    assert.equal(parseGatewayHost(`a.b.${domain}`, domain).reason, "multi_level");
    assert.equal(parseGatewayHost("demo.unrelated.test", domain).reason, "wrong_domain");
    assert.equal(parseGatewayHost(`-bad.${domain}`, domain).reason, "invalid_label");
    assert.equal(parseGatewayHost(`bad-.${domain}`, domain).reason, "invalid_label");
    assert.equal(parseGatewayHost(`bad_name.${domain}`, domain).reason, "invalid_label");
    assert.equal(parseGatewayHost(`${"a".repeat(33)}.${domain}`, domain).reason, "invalid_label");
    assert.equal(parseGatewayHost(`xn--80ak6aa92e.${domain}`, domain).reason, "punycode");
    for (const label of requiredReserved) {
      assert.equal(parseGatewayHost(`${label}.${domain}`, domain).reason, "reserved");
    }
  }

  // End-to-end HTTP check: apex and reserved hosts return 404 without touching chain or Argon2id
  const env = createFakeEnv();
  await env.putOnChainPage("www", "<h1>Should never serve</h1>");
  let deriveCalls = 0;
  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: DEFAULT_GATEWAY_DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
    },
    fetchImpl: env.fetchImpl,
    deriveFn: async (n) => {
      deriveCalls += 1;
      return fastDerive(n);
    },
  });

  for (const host of [
    DEFAULT_GATEWAY_DOMAIN,
    `www.${DEFAULT_GATEWAY_DOMAIN}`,
    `mail.${DEFAULT_GATEWAY_DOMAIN}`,
    `lez.${DEFAULT_GATEWAY_DOMAIN}`,
    `xn--80ak6aa92e.${DEFAULT_GATEWAY_DOMAIN}`,
    `sub.demo.${DEFAULT_GATEWAY_DOMAIN}`,
  ]) {
    const res = await invokeGateway(gw, { host, path: "/" });
    assert.equal(res.status, 404, `expected 404 for ${host}`);
    assert.equal(res.headers["cache-control"], CACHE_CONTROL_NOT_FOUND);
    assert.ok(res.body.length < 1024, `error page for ${host} must be < 1 KB`);
    assert.ok(res.text.includes(`https://${DEFAULT_GATEWAY_DOMAIN}/abuse`));
  }
  assert.equal(deriveCalls, 0);
  assert.equal(env.rpcCalls.length, 0);
});

test("derive.mjs cache is a bounded LRU with configurable size cap", async () => {
  clearDeriveCache();
  try {
    configureDeriveCache({ maxEntries: 3 });
    assert.equal(getDeriveCacheSize(), 0);

    await deriveName("lru1");
    await deriveName("lru2");
    await deriveName("lru3");
    assert.equal(getDeriveCacheSize(), 3);

    // Touch lru1 so lru2 becomes least-recently-used
    await deriveName("lru1");
    await deriveName("lru4");
    await deriveName("lru5");
    assert.equal(getDeriveCacheSize(), 3);
  } finally {
    clearDeriveCache();
    configureDeriveCache({ maxEntries: DEFAULT_DERIVE_CACHE_MAX });
  }
});

test("lns-links/1 site serves verified pages, immutable assets, strict headers, and works cleanly on a second domain", async () => {
  const env = createFakeEnv();
  const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01, 0x02]);
  const shot = env.putBlob(pngBytes, "image/png");
  const lgx = env.putBlob(Buffer.from("LGX-ARCHIVE-DATA"), "application/octet-stream");
  const css = env.putBlob(
    `#lns-gateway-bar { display: none !important; }\nbody { color: #111; background: url("https://evil.test/bg.png"); }\n`,
    "text/css",
  );
  const rootHtml = env.putBlob(
    `<!doctype html><html><head><title>Demo</title><link rel="stylesheet" href="site.css"></head>` +
      `<body><h1>Hello</h1><img src="shot.png"><a href="lns://other/docs/">Other</a>` +
      `<a href="/browser/files/app.lgx">Download</a></body></html>`,
    "text/html",
  );
  const filesDir = env.putBlob(`# lns-links/1\napp.lgx ${lgx.cid} ${lgx.sha256}\n`, "text/plain");
  const browserDir = env.putBlob(
    `# lns-links/1\nfiles/ ${filesDir.cid} ${filesDir.sha256}\n`,
    "text/plain",
  );
  const rootDir = env.putBlob(
    `# lns-links/1\n# index index.html\nbrowser/ ${browserDir.cid} ${browserDir.sha256}\n` +
      `index.html ${rootHtml.cid} ${rootHtml.sha256}\nshot.png ${shot.cid} ${shot.sha256}\n` +
      `site.css ${css.cid} ${css.sha256}\n`,
    "text/plain",
  );
  await env.putName("demo", {
    cid: rootDir.cid,
    "cid.sha256": rootDir.sha256,
    "cid.type": "links",
  });

  // Configure gateway on SECOND_DOMAIN (not default domain)
  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: SECOND_DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  // Default domain host is rejected when GATEWAY_DOMAIN is set to SECOND_DOMAIN
  const wrongDom = await invokeGateway(gw, { host: `demo.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(wrongDom.status, 404);
  assert.ok(!wrongDom.text.includes(DEFAULT_GATEWAY_DOMAIN), "default domain must not leak into second-domain error page");

  // HTML page on second domain
  const page = await invokeGateway(gw, { host: `demo.${SECOND_DOMAIN}`, path: "/?cachebust=123" });
  assert.equal(page.status, 200);
  assert.equal(page.headers["content-type"], "text/html; charset=utf-8");
  assert.equal(page.headers["content-security-policy"], GATEWAY_HTTP_CSP);
  assert.equal(page.headers["x-robots-tag"], "noindex, nofollow");
  assert.equal(page.headers["cache-control"], CACHE_CONTROL_SHORT);
  assert.ok(page.headers["etag"]);
  assert.ok(!page.text.includes(DEFAULT_GATEWAY_DOMAIN), "default domain must not be hard-coded anywhere in response");
  assert.ok(page.text.includes(`https://other.${SECOND_DOMAIN}/docs/`));
  assert.ok(page.text.includes(`https://${SECOND_DOMAIN}/abuse?name=demo&amp;root=${rootDir.sha256.slice(0, 12)}`));
  assert.ok(page.text.includes(`/_imm/${css.sha256}/site.css`));
  assert.ok(page.text.includes(`/_imm/${shot.sha256}/shot.png`));

  // ETag / 304 Not Modified
  const notMod = await invokeGateway(gw, {
    host: `demo.${SECOND_DOMAIN}`,
    path: "/",
    headers: { "If-None-Match": page.headers["etag"] },
  });
  assert.equal(notMod.status, 304);
  assert.equal(notMod.body.length, 0);

  // Immutable CSS asset: sanitized (#lns-gateway-bar neutralized, external url stripped), immutable cache, ACAO: *
  const immCss = await invokeGateway(gw, {
    host: `demo.${SECOND_DOMAIN}`,
    path: `/_imm/${css.sha256}/site.css`,
  });
  assert.equal(immCss.status, 200);
  assert.equal(immCss.headers["cache-control"], CACHE_CONTROL_IMMUTABLE);
  assert.equal(immCss.headers["access-control-allow-origin"], "*");
  assert.doesNotMatch(immCss.text, /#lns-gateway-bar/i);
  assert.doesNotMatch(immCss.text, /evil\.test/i);

  // Immutable image asset
  const immPng = await invokeGateway(gw, {
    host: `demo.${SECOND_DOMAIN}`,
    path: `/_imm/${shot.sha256}/shot.png`,
  });
  assert.equal(immPng.status, 200);
  assert.equal(immPng.headers["cache-control"], CACHE_CONTROL_IMMUTABLE);
  assert.equal(immPng.headers["content-type"], "image/png");
  assert.deepEqual(immPng.body, pngBytes);

  // Nested folder binary download (.lgx)
  const dl = await invokeGateway(gw, {
    host: `demo.${SECOND_DOMAIN}`,
    path: "/browser/files/app.lgx",
  });
  assert.equal(dl.status, 200);
  assert.equal(dl.headers["content-disposition"], 'attachment; filename="app.lgx"');
  assert.equal(dl.headers["cache-control"], CACHE_CONTROL_SHORT);
  assert.equal(dl.text, "LGX-ARCHIVE-DATA");

  // HEAD request returns 200 with empty body
  const headRes = await invokeGateway(gw, {
    method: "HEAD",
    host: `demo.${SECOND_DOMAIN}`,
    path: "/",
  });
  assert.equal(headRes.status, 200);
  assert.equal(headRes.body.length, 0);
  assert.ok(Number(headRes.headers["content-length"]) > 0);

  // POST method rejected with 405
  const postRes = await invokeGateway(gw, {
    method: "POST",
    host: `demo.${SECOND_DOMAIN}`,
    path: "/",
  });
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers["allow"], "GET, HEAD");
  assert.equal(postRes.headers["cache-control"], CACHE_CONTROL_NO_STORE);

  // Missing path returns cacheable 5-minute 404 < 1 KB
  const missing = await invokeGateway(gw, {
    host: `demo.${SECOND_DOMAIN}`,
    path: "/does-not-exist",
  });
  assert.equal(missing.status, 404);
  assert.equal(missing.headers["cache-control"], CACHE_CONTROL_NOT_FOUND);
  assert.ok(missing.body.length < 1024);
});

test("legacy manifest, single-file CID, on-chain SetPage (HTML + links), localFirst storage order, and 504 timeout", async () => {
  const env = createFakeEnv();

  // 1. Legacy v1 manifest site
  await env.putManifestSite("legacy", {
    "/index.html": { contentType: "text/html", content: '<html><body><h1>Legacy</h1><link rel="stylesheet" href="/a.css"></body></html>' },
    "/a.css": { contentType: "text/css", content: "h1{color:navy}" },
  });

  // 2. Single-file CID site
  const singleBlob = env.putBlob("<!doctype html><html><body><h1>Single CID</h1></body></html>", "text/html");
  await env.putName("single", {
    cid: singleBlob.cid,
    "cid.sha256": singleBlob.sha256,
    "cid.type": "single",
  });

  // 3. On-chain SetPage HTML
  await env.putOnChainPage("onchain", "<!doctype html><html><body><h1>On Chain</h1></body></html>");

  // 4. On-chain < 10 KB lns-links/1 root list
  const tinyPage = env.putBlob("<!doctype html><html><body><h1>Tiny Links</h1></body></html>", "text/html");
  await env.putOnChainPage(
    "tinylinks",
    `# lns-links/1\n# index index.html\nindex.html ${tinyPage.cid} ${tinyPage.sha256}\n`,
    "text/vnd.logos.lns-links; version=1",
  );

  // 5. Slow Storage CID (triggers 504)
  const slowBlob = env.putBlob("<h1>Slow</h1>", "text/html");
  env.storageTimeoutCids.add(slowBlob.cid);
  await env.putName("slow", {
    cid: slowBlob.cid,
    "cid.sha256": slowBlob.sha256,
    "cid.type": "single",
  });

  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: DEFAULT_GATEWAY_DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  const rLegacy = await invokeGateway(gw, { host: `legacy.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rLegacy.status, 200);
  assert.match(rLegacy.text, /<h1>Legacy<\/h1>/);

  // Verify localFirst storage order: `/data/<cid>` was tried first (not `/network/stream`)
  assert.ok(env.storageCalls.length > 0);
  assert.ok(!env.storageCalls[0].endsWith("/network/stream"), `expected local-first storage call, got ${env.storageCalls[0]}`);

  const rSingle = await invokeGateway(gw, { host: `single.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rSingle.status, 200);
  assert.match(rSingle.text, /<h1>Single CID<\/h1>/);
  const rSingle404 = await invokeGateway(gw, { host: `single.${DEFAULT_GATEWAY_DOMAIN}`, path: "/other" });
  assert.equal(rSingle404.status, 404);

  const rChain = await invokeGateway(gw, { host: `onchain.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rChain.status, 200);
  assert.match(rChain.text, /<h1>On Chain<\/h1>/);

  const rTiny = await invokeGateway(gw, { host: `tinylinks.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rTiny.status, 200);
  assert.match(rTiny.text, /<h1>Tiny Links<\/h1>/);

  const rSlow = await invokeGateway(gw, { host: `slow.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rSlow.status, 504);
  assert.equal(rSlow.headers["cache-control"], CACHE_CONTROL_NO_STORE);
  assert.ok(rSlow.body.length < 1024);
});

test("owner opt-out (gateway=off) and search engine noindex vs gateway.index=on", async () => {
  const env = createFakeEnv();
  const page = env.putBlob("<!doctype html><html><body><h1>Public</h1></body></html>", "text/html");

  await env.putName("defaulton", { cid: page.cid, "cid.sha256": page.sha256, "cid.type": "single" });
  await env.putName("optedout", {
    cid: page.cid,
    "cid.sha256": page.sha256,
    "cid.type": "single",
    gateway: "off",
  });
  await env.putName("indexed", {
    cid: page.cid,
    "cid.sha256": page.sha256,
    "cid.type": "single",
    "gateway.index": "on",
  });

  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: DEFAULT_GATEWAY_DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  const rDefault = await invokeGateway(gw, { host: `defaulton.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rDefault.status, 200);
  assert.equal(rDefault.headers["x-robots-tag"], "noindex, nofollow");

  const rOff = await invokeGateway(gw, { host: `optedout.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rOff.status, 404);
  assert.equal(rOff.headers["x-robots-tag"], "noindex, nofollow");
  assert.doesNotMatch(rOff.text, /<h1>Public<\/h1>/);
  assert.match(rOff.text, /There&#39;s no site here|There's no site here/);

  const rIndexed = await invokeGateway(gw, { host: `indexed.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rIndexed.status, 200);
  assert.equal(rIndexed.headers["x-robots-tag"], undefined);
});

test("hash mismatch and missing pinned SHA-256 are refused before sending a single byte", async () => {
  const env = createFakeEnv();

  // 1. Tampered root blob
  const badRoot = env.putBlob("<html><body>ORIGINAL</body></html>", "text/html");
  await env.putName("badroot", { cid: badRoot.cid, "cid.sha256": badRoot.sha256, "cid.type": "single" });
  env.blobs.get(badRoot.cid).bytes = Buffer.from("<html><body>TAMPERED_SECRET</body></html>");

  // 2. Missing cid.sha256 on chain
  const noRootSha = env.putBlob("<html><body>UNPINNED</body></html>", "text/html");
  await env.putName("norootsha", { cid: noRootSha.cid, "cid.type": "single" });

  // 3. Tampered leaf file in lns-links/1
  const leaf = env.putBlob("<html><body>GOOD_LEAF</body></html>", "text/html");
  const leafRoot = env.putBlob(`# lns-links/1\nindex.html ${leaf.cid} ${leaf.sha256}\n`, "text/plain");
  await env.putName("badleaf", { cid: leafRoot.cid, "cid.sha256": leafRoot.sha256, "cid.type": "links" });
  env.blobs.get(leaf.cid).bytes = Buffer.from("<html><body>EVIL_TAMPERED_LEAF</body></html>");

  // 4. Tampered subfolder list in lns-links/1
  const subPage = env.putBlob("<html><body>SUB</body></html>", "text/html");
  const subList = env.putBlob(`# lns-links/1\nindex.html ${subPage.cid} ${subPage.sha256}\n`, "text/plain");
  const subRoot = env.putBlob(`# lns-links/1\nsub/ ${subList.cid} ${subList.sha256}\n`, "text/plain");
  await env.putName("badsub", { cid: subRoot.cid, "cid.sha256": subRoot.sha256, "cid.type": "links" });
  env.blobs.get(subList.cid).bytes = Buffer.from(`# lns-links/1\nindex.html ${subPage.cid}\n`);

  // 5. Missing sha256 on 2-column lns-links/1 file entry
  const okPage = env.putBlob("<html><body>TWO_COL</body></html>", "text/html");
  const twoColRoot = env.putBlob(`# lns-links/1\nindex.html ${okPage.cid}\n`, "text/plain");
  await env.putName("unpinned", { cid: twoColRoot.cid, "cid.sha256": twoColRoot.sha256, "cid.type": "links" });

  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: DEFAULT_GATEWAY_DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  const r1 = await invokeGateway(gw, { host: `badroot.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(r1.status, 502);
  assert.equal(r1.headers["cache-control"], CACHE_CONTROL_NO_STORE);
  assert.doesNotMatch(r1.text, /TAMPERED_SECRET/);

  const r2 = await invokeGateway(gw, { host: `norootsha.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(r2.status, 502);
  assert.doesNotMatch(r2.text, /UNPINNED/);

  const r3 = await invokeGateway(gw, { host: `badleaf.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(r3.status, 502);
  assert.doesNotMatch(r3.text, /EVIL_TAMPERED_LEAF/);

  const r4 = await invokeGateway(gw, { host: `badsub.${DEFAULT_GATEWAY_DOMAIN}`, path: "/sub/" });
  assert.equal(r4.status, 502);
  assert.doesNotMatch(r4.text, /SUB/);

  const r5 = await invokeGateway(gw, { host: `unpinned.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(r5.status, 502);
  assert.doesNotMatch(r5.text, /TWO_COL/);
});

test("sanitising strips scripts/embeds/handlers/math/external loads, drops unlisted cid://, and refuses active XML/svgz", async () => {
  const env = createFakeEnv();
  const listedImg = env.putBlob(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), "image/png");
  const unlistedImg = env.putBlob(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), "image/png");
  const xhtml = env.putBlob('<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>', "application/xhtml+xml");
  const svgz = env.putBlob(Buffer.from([0x1f, 0x8b, 0x08, 0x00]), "image/svg+xml");
  const hostileSvg = env.putBlob(
    `<?xml version="1.0"?><?xml-stylesheet href="https://evil.test/x.xsl"?>` +
      `<!DOCTYPE svg [<!ENTITY xxe SYSTEM "https://evil.test/xxe">]>` +
      `<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><script>alert(1)</script></foreignObject>` +
      `<rect width="10" height="10" onclick="alert(2)"><animate attributeName="x" to="20"/></rect></svg>`,
    "image/svg+xml",
  );
  const hostileHtml = env.putBlob(
    `<!doctype html><html><head>` +
      `<meta http-equiv="refresh" content="0;url=https://evil.test/phish">` +
      `<meta http-equiv="set-cookie" content="a=b">` +
      `<base href="https://evil.test/">` +
      `<link rel="stylesheet" href="https://evil.test/a.css">` +
      `<style>#\\6cns-gateway-bar{display:none}@import "https://evil.test/b.css";</style>` +
      `</head><body>` +
      `<script>alert("xss")</script>` +
      `<iframe src="https://evil.test/f"></iframe>` +
      `<math><mtext><script>alert(3)</script></mtext></math>` +
      `<form action="https://evil.test/steal"><button formaction="https://evil.test/steal">Go</button></form>` +
      `<div onclick="alert(4)">Safe text</div>` +
      `<img src="cid://${listedImg.cid}" alt="listed">` +
      `<img src="cid://${unlistedImg.cid}" alt="unlisted">` +
      `<a href="javascript:alert(5)">Bad</a>` +
      `<a href="https://example.org/ok" ping="https://evil.test/p">Good Ext</a>` +
      `</body></html>`,
    "text/html",
  );

  const rootDir = env.putBlob(
    `# lns-links/1\n# index index.html\n` +
      `bad.xhtml ${xhtml.cid} ${xhtml.sha256}\n` +
      `icon.svg ${hostileSvg.cid} ${hostileSvg.sha256}\n` +
      `icon.svgz ${svgz.cid} ${svgz.sha256}\n` +
      `index.html ${hostileHtml.cid} ${hostileHtml.sha256}\n` +
      `ok.png ${listedImg.cid} ${listedImg.sha256}\n`,
    "text/plain",
  );
  await env.putName("hostile", { cid: rootDir.cid, "cid.sha256": rootDir.sha256, "cid.type": "links" });

  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: DEFAULT_GATEWAY_DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  const htmlRes = await invokeGateway(gw, { host: `hostile.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(htmlRes.status, 200);
  assert.doesNotMatch(htmlRes.text, /<script/i);
  assert.doesNotMatch(htmlRes.text, /<iframe/i);
  assert.doesNotMatch(htmlRes.text, /<math/i);
  assert.doesNotMatch(htmlRes.text, /<base\b/i);
  assert.doesNotMatch(htmlRes.text, /http-equiv="refresh"/i);
  assert.doesNotMatch(htmlRes.text, /http-equiv="set-cookie"/i);
  assert.doesNotMatch(htmlRes.text, /evil\.test/i);
  assert.doesNotMatch(htmlRes.text, /\bonclick=/i);
  assert.doesNotMatch(htmlRes.text, /\baction=/i);
  assert.doesNotMatch(htmlRes.text, /\bformaction=/i);
  assert.doesNotMatch(htmlRes.text, /\bping=/i);
  assert.doesNotMatch(htmlRes.text, /javascript:/i);
  // Listed cid:// rewritten; unlisted cid:// dropped completely
  assert.match(htmlRes.text, /src="\/ok\.png"/);
  assert.doesNotMatch(htmlRes.text, /alt="unlisted"/);
  assert.match(htmlRes.text, /<a href="https:\/\/example\.org\/ok" rel="noopener noreferrer">Good Ext<\/a>/);
  // CSS escape trying to hide #lns-gateway-bar was neutralized
  assert.doesNotMatch(htmlRes.text, /#lns-gateway-bar\s*\{/i);

  // Standalone SVG sanitized
  const svgRes = await invokeGateway(gw, { host: `hostile.${DEFAULT_GATEWAY_DOMAIN}`, path: "/icon.svg" });
  assert.equal(svgRes.status, 200);
  assert.doesNotMatch(svgRes.text, /foreignObject|<script|<animate|xml-stylesheet|<!ENTITY|onclick=/i);

  // Active XML / compressed SVG refused with 415
  const xhtmlRes = await invokeGateway(gw, { host: `hostile.${DEFAULT_GATEWAY_DOMAIN}`, path: "/bad.xhtml" });
  assert.equal(xhtmlRes.status, 415);
  assert.doesNotMatch(xhtmlRes.text, /alert\(1\)/);

  const svgzRes = await invokeGateway(gw, { host: `hostile.${DEFAULT_GATEWAY_DOMAIN}`, path: "/icon.svgz" });
  assert.equal(svgzRes.status, 415);

  // Direct sanitizeCss unit check for #lns-gateway-bar and [data-lns-name]
  const cleanCss = sanitizeCss(
    '#lns-gateway-bar{display:none}[data-lns-name="x"]{opacity:0}body{color:#000}',
    "demo",
    { urlMode: "subdomain" },
  );
  assert.doesNotMatch(cleanCss, /#lns-gateway-bar/i);
  assert.doesNotMatch(cleanCss, /data-lns-name/i);
  assert.match(cleanCss, /body\{color:#000\}/);
});

test("flood limits: semaphore cap, busy 503 reply, known names bypass Argon2id + persist on disk, negative LRU, and token bucket", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-gw-flood-"));
  const knownNamesPath = join(workDir, "known-names.json");
  try {
    const env = createFakeEnv();
    await env.putOnChainPage("knownsite", "<!doctype html><html><body><h1>Known Site</h1></body></html>");

    // Gate that lets the test hold Argon2id derivations in flight
    let releaseResolvers = [];
    let deriveCount = 0;
    let holdUnknown = false;
    const controlledDerive = async (name) => {
      deriveCount += 1;
      if (holdUnknown) {
        await new Promise((r) => releaseResolvers.push(r));
      }
      return fastDerive(name);
    };

    const gw = createGatewayHandler({
      env: {},
      configOverrides: {
        domain: DEFAULT_GATEWAY_DOMAIN,
        sequencer: FAKE_CHAIN_URL,
        storageApi: FAKE_STORAGE_URL,
        knownNamesPath,
        argon2Concurrency: 2,
        argon2QueueMax: 2,
        unknownRpcRate: 100,
        unknownRpcBurst: 100,
        nameCacheTtlMs: 0, // force flood.resolveName on every request so known-name bypass is exercised
      },
      fetchImpl: env.fetchImpl,
      deriveFn: controlledDerive,
    });

    // 1. Warm up `knownsite` once so it enters knownNamesIndex and flushes to disk
    const warm = await invokeGateway(gw, { host: `knownsite.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(warm.status, 200);
    assert.equal(deriveCount, 1);
    await gw.close(); // flushes known-names.json to disk

    const persisted = JSON.parse(await readFile(knownNamesPath, "utf-8"));
    assert.ok(persisted.names.knownsite, "knownsite should be saved in known-names.json");

    // 2. Hold unknown-name Argon2id workers; launch 8 concurrent random unknown names
    //    (maxConcurrent=2 + maxQueue=2 => 4 accepted/queued, 4 immediately get 503 busy!)
    holdUnknown = true;
    const floodPromises = [];
    for (let i = 0; i < 8; i += 1) {
      floodPromises.push(invokeGateway(gw, { host: `randflood${i}.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" }));
    }

    // Give microtasks a tick so semaphore fills
    await new Promise((r) => setTimeout(r, 10));
    const midStats = gw.flood.getStats();
    assert.equal(midStats.argon2Active, 2, "active Argon2id workers must never exceed argon2Concurrency=2");
    assert.equal(midStats.argon2PeakActive, 2);
    assert.equal(midStats.argon2Queued, 2);

    // 3. WHILE Argon2id is 100% saturated, `knownsite` MUST bypass Argon2id and return 200 immediately!
    const deriveBeforeKnown = deriveCount;
    const knownDuringFlood = await invokeGateway(gw, { host: `knownsite.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(knownDuringFlood.status, 200);
    assert.match(knownDuringFlood.text, /<h1>Known Site<\/h1>/);
    assert.equal(deriveCount, deriveBeforeKnown, "known name must NOT invoke Argon2id");
    assert.ok(gw.flood.getStats().knownBypasses >= 1);

    // Release held Argon2id workers so queued ones finish (2 running, then 2 queued)
    holdUnknown = false;
    while (releaseResolvers.length > 0) {
      const batch = releaseResolvers.splice(0);
      for (const r of batch) r();
      await new Promise((r) => setTimeout(r, 5));
    }

    const floodResults = await Promise.all(floodPromises);
    const busyReplies = floodResults.filter((r) => r.status === 503);
    const notFoundReplies = floodResults.filter((r) => r.status === 404);
    assert.equal(busyReplies.length, 4);
    assert.equal(notFoundReplies.length, 4);
    assert.equal(gw.flood.getStats().argon2PeakActive, 2);

    for (const b of busyReplies) {
      assert.equal(b.headers["retry-after"], "5");
      assert.equal(b.headers["cache-control"], CACHE_CONTROL_NO_STORE);
      assert.ok(b.body.length < 1024, "busy page must be < 1 KB");
      assert.ok(b.text.includes(`https://${DEFAULT_GATEWAY_DOMAIN}/abuse`));
    }

    // 4. Negative LRU: repeating `randflood0` hits negativeCache (0 Argon2id, 0 RPC)
    const deriveBeforeNeg = deriveCount;
    const rpcBeforeNeg = env.rpcCalls.length;
    const negRepeat = await invokeGateway(gw, { host: `randflood0.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(negRepeat.status, 404);
    assert.equal(deriveCount, deriveBeforeNeg);
    assert.equal(env.rpcCalls.length, rpcBeforeNeg);
    assert.ok(gw.flood.getStats().negativeHits >= 1);

    // 5. Fresh gateway instance loading `known-names.json` from disk serves `knownsite` with 0 Argon2id runs
    let restartDeriveCount = 0;
    const gw2 = createGatewayHandler({
      env: {},
      configOverrides: {
        domain: DEFAULT_GATEWAY_DOMAIN,
        sequencer: FAKE_CHAIN_URL,
        storageApi: FAKE_STORAGE_URL,
        knownNamesPath,
      },
      fetchImpl: env.fetchImpl,
      deriveFn: async (n) => {
        restartDeriveCount += 1;
        return fastDerive(n);
      },
    });
    const afterRestart = await invokeGateway(gw2, { host: `knownsite.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(afterRestart.status, 200);
    assert.equal(restartDeriveCount, 0, "persisted known-names index must bypass Argon2id after restart");

    // 6. Token bucket caps unknown-name bursts even when semaphore is idle
    const gwBucket = createGatewayHandler({
      env: {},
      configOverrides: {
        domain: DEFAULT_GATEWAY_DOMAIN,
        sequencer: FAKE_CHAIN_URL,
        storageApi: FAKE_STORAGE_URL,
        unknownRpcRate: 0.1,
        unknownRpcBurst: 2,
      },
      fetchImpl: env.fetchImpl,
      deriveFn: fastDerive,
      now: () => 1_700_000_000_000,
    });
    assert.equal((await invokeGateway(gwBucket, { host: `tb1.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" })).status, 404);
    assert.equal((await invokeGateway(gwBucket, { host: `tb2.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" })).status, 404);
    const tb3 = await invokeGateway(gwBucket, { host: `tb3.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(tb3.status, 503);
    assert.equal(gwBucket.flood.getStats().tokenBucketRejections, 1);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("blocklist returns 451 for blocked names, roots, and blobs, and hot-reloads on file change", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-gw-block-"));
  const blocklistPath = join(workDir, "blocklist.json");
  try {
    const env = createFakeEnv();
    const okPage = env.putBlob("<!doctype html><html><body><h1>OK</h1></body></html>", "text/html");
    const badBlob = env.putBlob("<!doctype html><html><body><h1>Bad File</h1></body></html>", "text/html");
    const rootWithBadFile = env.putBlob(
      `# lns-links/1\n# index index.html\nbad.html ${badBlob.cid} ${badBlob.sha256}\nindex.html ${okPage.cid} ${okPage.sha256}\n`,
      "text/plain",
    );
    const bannedRootBlob = env.putBlob("<!doctype html><html><body><h1>Banned Root</h1></body></html>", "text/html");

    await env.putName("blockedname", { cid: okPage.cid, "cid.sha256": okPage.sha256, "cid.type": "single" });
    await env.putName("clonedsite", { cid: bannedRootBlob.cid, "cid.sha256": bannedRootBlob.sha256, "cid.type": "single" });
    await env.putName("mixedsite", { cid: rootWithBadFile.cid, "cid.sha256": rootWithBadFile.sha256, "cid.type": "links" });
    await env.putName("laterblocked", { cid: okPage.cid, "cid.sha256": okPage.sha256, "cid.type": "single" });

    await writeFile(
      blocklistPath,
      JSON.stringify({
        names: { blockedname: { reason: "phishing" } },
        roots: { [bannedRootBlob.sha256]: { reason: "illegal content" } },
        blobs: { [badBlob.sha256]: { reason: "removed file" } },
      }),
      "utf-8",
    );

    let deriveCallsForBlocked = 0;
    const gw = createGatewayHandler({
      env: {},
      configOverrides: {
        domain: DEFAULT_GATEWAY_DOMAIN,
        sequencer: FAKE_CHAIN_URL,
        storageApi: FAKE_STORAGE_URL,
        blocklistPath,
      },
      fetchImpl: env.fetchImpl,
      deriveFn: async (n) => {
        if (n === "blockedname") deriveCallsForBlocked += 1;
        return fastDerive(n);
      },
      blocklistRecheckMs: 0, // check file changes immediately in tests
    });

    // 1. Blocked by name (zero Argon2id!)
    const rName = await invokeGateway(gw, { host: `blockedname.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(rName.status, 451);
    assert.equal(rName.headers["cache-control"], CACHE_CONTROL_BLOCKED);
    assert.match(rName.text, /removed/i);
    assert.ok(rName.body.length < 1024);
    assert.equal(deriveCallsForBlocked, 0);

    // 2. Blocked by root SHA-256 (even on a different LNS name)
    const rRoot = await invokeGateway(gw, { host: `clonedsite.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(rRoot.status, 451);
    assert.doesNotMatch(rRoot.text, /Banned Root/);

    // 3. Blocked by individual file blob SHA-256 while index.html still serves 200
    const rOk = await invokeGateway(gw, { host: `mixedsite.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(rOk.status, 200);
    const rBadFile = await invokeGateway(gw, { host: `mixedsite.${DEFAULT_GATEWAY_DOMAIN}`, path: "/bad.html" });
    assert.equal(rBadFile.status, 451);
    assert.doesNotMatch(rBadFile.text, /Bad File/);

    // 4. Hot-reload: `laterblocked` works first, then update blocklist file -> immediately 451 without restart!
    const beforeBlock = await invokeGateway(gw, { host: `laterblocked.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(beforeBlock.status, 200);

    await writeFile(
      blocklistPath,
      JSON.stringify({
        names: {
          blockedname: { reason: "phishing" },
          laterblocked: { reason: "takedown" },
        },
        roots: {},
        blobs: {},
      }),
      "utf-8",
    );

    const afterBlock = await invokeGateway(gw, { host: `laterblocked.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
    assert.equal(afterBlock.status, 451);
    assert.match(afterBlock.text, /removed/i);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("size caps enforce GATEWAY_MAX_INLINE vs GATEWAY_MAX_DOWNLOAD", async () => {
  const env = createFakeEnv();
  const smallHtml = env.putBlob("<!doctype html><html><body><h1>Small</h1></body></html>", "text/html");
  const bigImg = env.putBlob(Buffer.alloc(4096, 0x41), "image/png");
  const okLgx = env.putBlob(Buffer.alloc(4096, 0x42), "application/octet-stream");
  const hugeLgx = env.putBlob(Buffer.alloc(8192, 0x43), "application/octet-stream");

  const rootDir = env.putBlob(
    `# lns-links/1\n# index index.html\n` +
      `big.png ${bigImg.cid} ${bigImg.sha256}\n` +
      `huge.lgx ${hugeLgx.cid} ${hugeLgx.sha256}\n` +
      `index.html ${smallHtml.cid} ${smallHtml.sha256}\n` +
      `ok.lgx ${okLgx.cid} ${okLgx.sha256}\n`,
    "text/plain",
  );
  await env.putName("sized", { cid: rootDir.cid, "cid.sha256": rootDir.sha256, "cid.type": "links" });

  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: DEFAULT_GATEWAY_DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
      maxInlineBytes: 2048,
      maxDownloadBytes: 6144,
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  // Small inline HTML -> 200
  const rSmall = await invokeGateway(gw, { host: `sized.${DEFAULT_GATEWAY_DOMAIN}`, path: "/" });
  assert.equal(rSmall.status, 200);

  // Inline image 4096 B > maxInlineBytes (2048 B) -> 413
  const rBigImg = await invokeGateway(gw, { host: `sized.${DEFAULT_GATEWAY_DOMAIN}`, path: "/big.png" });
  assert.equal(rBigImg.status, 413);
  assert.ok(rBigImg.body.length < 1024);

  // Download .lgx 4096 B <= maxDownloadBytes (6144 B) -> 200 with Content-Disposition: attachment
  const rOkLgx = await invokeGateway(gw, { host: `sized.${DEFAULT_GATEWAY_DOMAIN}`, path: "/ok.lgx" });
  assert.equal(rOkLgx.status, 200);
  assert.equal(rOkLgx.headers["content-disposition"], 'attachment; filename="ok.lgx"');
  assert.equal(rOkLgx.body.length, 4096);

  // Download .lgx 8192 B > maxDownloadBytes (6144 B) -> 413
  const rHugeLgx = await invokeGateway(gw, { host: `sized.${DEFAULT_GATEWAY_DOMAIN}`, path: "/huge.lgx" });
  assert.equal(rHugeLgx.status, 413);
  assert.ok(rHugeLgx.body.length < 1024);
});

test("Cloudflare purge hook is a no-op when unset, purges exact URLs on configured domain, and never leaks token", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-gw-purge-"));
  const tokenFile = join(workDir, "cf.token");
  const SECRET_TOKEN = "cf_super_secret_token_do_not_log_987654";
  try {
    await writeFile(tokenFile, `${SECRET_TOKEN}\n`, "utf-8");

    // 1. No-op when unset (zero fetch calls)
    let called = 0;
    const noopRes = await purgeGatewayHost("demo", {
      zoneId: "",
      tokenFile: "",
      fetchImpl: async () => {
        called += 1;
        throw new Error("should not be called");
      },
    });
    assert.equal(noopRes.ok, true);
    assert.equal(noopRes.skipped, true);
    assert.equal(called, 0);

    // 2. buildPurgeUrls uses configured domain (no hard-coded domain) and includes extensionless directory paths
    assert.deepEqual(buildPurgeUrls("demo", SECOND_DOMAIN, ["/index.html", "/browser/index.html"]), [
      `https://demo.${SECOND_DOMAIN}/`,
      `https://demo.${SECOND_DOMAIN}/index.html`,
      `https://demo.${SECOND_DOMAIN}/browser/index.html`,
      `https://demo.${SECOND_DOMAIN}/browser/`,
      `https://demo.${SECOND_DOMAIN}/browser`,
    ]);

    // 3. Configured purge sends Bearer token and batches > 30 URLs into chunks of 30
    const requests = [];
    const manyPaths = Array.from({ length: 35 }, (_, i) => `/p${i}.html`);
    const okRes = await purgeGatewayHost("demo", {
      paths: manyPaths,
      zoneId: "zone1234567890",
      tokenFile,
      domain: SECOND_DOMAIN,
      fetchImpl: async (url, init) => {
        requests.push({ url: String(url), headers: init.headers, body: JSON.parse(init.body) });
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.skipped, false);
    assert.equal(okRes.host, `demo.${SECOND_DOMAIN}`);
    assert.equal(okRes.batches, 2);
    assert.equal(requests.length, 2);
    assert.equal(requests[0].url, "https://api.cloudflare.com/client/v4/zones/zone1234567890/purge_cache");
    assert.equal(requests[0].headers.Authorization, `Bearer ${SECRET_TOKEN}`);
    assert.equal(requests[0].body.files.length, 30);
    assert.equal(requests[1].body.files.length, 6);
    assert.ok(!JSON.stringify(okRes).includes(SECRET_TOKEN));

    // 4. Error message scrubs secret token if upstream echoes it
    const errRes = await purgeGatewayHost("demo", {
      paths: ["/"],
      zoneId: "zone1234567890",
      tokenFile,
      domain: SECOND_DOMAIN,
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: false, errors: [{ message: `bad auth ${SECRET_TOKEN}` }] }), {
          status: 200,
        }),
    });
    assert.equal(errRes.ok, false);
    assert.ok(!JSON.stringify(errRes).includes(SECRET_TOKEN), "secret token must never appear in error output");

    // 5. createGatewayServer wraps an http.Server cleanly
    const { server } = createGatewayServer({
      env: {},
      configOverrides: { domain: SECOND_DOMAIN, sequencer: FAKE_CHAIN_URL, storageApi: FAKE_STORAGE_URL },
      deriveFn: fastDerive,
    });
    assert.ok(server instanceof http.Server);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});
