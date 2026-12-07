// Regression tests for GATEWAY-REVIEW.md Medium & Low findings (10-17) and the double-escaped <title> entity fix.
import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Blocklist, parseBlocklistContent } from "../blocklist.mjs";
import {
  DEFAULT_CONFIG,
  deriveFromMaster,
  encodeNameRecord,
  encodeProfile,
  readActorState,
  recordAddress,
  seal,
  sha256Bytes,
  sha256Hex,
} from "../derive.mjs";
import { KnownNamesIndex } from "../flood.mjs";
import { loadGatewayConfig } from "../gateway-config.mjs";
import { parseLinksList } from "../links.mjs";
import { buildPurgeUrls, invalidateOriginCache, purgeGatewayHost } from "../purge.mjs";
import { sanitizeCss, sanitizeHtml } from "../sanitize.mjs";
import {
  ByteBoundedLruCache,
  CACHE_CONTROL_IMMUTABLE,
  CACHE_CONTROL_NO_STORE,
  CACHE_CONTROL_NOT_FOUND,
  createGatewayHandler,
  createGatewayServer,
} from "../serve.mjs";
import { StorageClient } from "../storage.mjs";

const FAKE_CHAIN_URL = "fake://chain";
const FAKE_STORAGE_URL = "fake://storage/api/storage/v1";
const DOMAIN = "nameswallet.app";
const HASH = "c".repeat(64);
const utf8 = new TextEncoder();

function fastDerive(name) {
  return deriveFromMaster(sha256Bytes(utf8.encode(`test-medlow:${name}`)));
}

function createFakeEnv({ cfPurgeLog = null } = {}) {
  const accounts = new Map();
  const blobs = new Map();
  const storageCalls = [];
  let seq = 0;

  async function putName(name, texts = {}) {
    const { id, key } = await fastDerive(name);
    const addr = recordAddress(DEFAULT_CONFIG.registry, id);
    accounts.set(addr, encodeNameRecord({ version: 6, sealed: seal(key, encodeProfile({ name, texts }), "record") }));
  }

  function putBlob(content, contentType = "application/octet-stream") {
    const bytes = typeof content === "string" ? Buffer.from(content, "utf-8") : Buffer.from(content);
    const sha256 = sha256Hex(bytes);
    seq += 1;
    const cid = `z4W2jMed${String(seq).padStart(4, "0")}${sha256.slice(0, 20)}`;
    blobs.set(cid, { bytes, contentType });
    return { cid, sha256, size: bytes.length, contentType };
  }

  async function fetchImpl(url, init = {}) {
    const target = String(url);
    if (target === FAKE_CHAIN_URL) {
      const body = JSON.parse(init.body || "{}");
      const { account_id, program_account_id } = body.params[0];
      const state = accounts.get(account_id);
      const result = state ? { data: { actor_states: { [program_account_id]: Array.from(state) } } } : null;
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), { status: 200 });
    }
    if (target.startsWith(FAKE_STORAGE_URL)) {
      storageCalls.push(target);
      const m = target.slice(FAKE_STORAGE_URL.length).match(/^\/data\/([A-Za-z0-9]+)(\/network\/stream)?$/);
      const cid = m ? m[1] : "";
      const item = blobs.get(cid);
      if (!item) return new Response("not found", { status: 404 });
      return new Response(item.bytes, { status: 200, headers: { "Content-Type": item.contentType } });
    }
    if (cfPurgeLog && target.startsWith("https://api.cloudflare.com/client/v4/zones/")) {
      cfPurgeLog.push({
        url: target,
        method: init.method,
        headers: init.headers,
        body: JSON.parse(init.body || "{}"),
      });
      return new Response(JSON.stringify({ success: true }), { status: 200 });
    }
    throw new Error(`unexpected fetch URL in offline test: ${target}`);
  }

  return { accounts, blobs, storageCalls, putName, putBlob, fetchImpl };
}

async function invoke(gw, { host, path = "/", method = "GET", headers = {}, body = undefined, remoteAddress = undefined }) {
  const resHeaders = {};
  const chunks = [];
  const res = new EventEmitter();
  Object.assign(res, {
    statusCode: 200,
    headersSent: false,
    writableFinished: false,
    setHeader(k, v) {
      resHeaders[String(k).toLowerCase()] = v;
    },
    getHeader(k) {
      return resHeaders[String(k).toLowerCase()];
    },
    removeHeader(k) {
      delete resHeaders[String(k).toLowerCase()];
    },
    end(chunk) {
      if (chunk !== undefined && chunk !== null) chunks.push(Buffer.from(chunk));
      this.headersSent = true;
      this.writableFinished = true;
      this.emit("close");
    },
  });
  const normHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    normHeaders[k.toLowerCase()] = v;
  }
  if (host !== undefined) normHeaders.host = host;
  const req = {
    method,
    url: path,
    headers: normHeaders,
    ...(body !== undefined ? { body } : {}),
    ...(remoteAddress !== undefined ? { socket: { remoteAddress } } : {}),
  };
  await gw.handleRequest(req, res);
  const buf = Buffer.concat(chunks);
  return { status: res.statusCode, headers: resHeaders, body: buf, text: buf.toString("utf-8") };
}

// ---------------------------------------------------------------------------------------------------------------
// Finding 10 (Medium): Byte-bounded folderCache + tiny 502 error pages on huge malformed tokens
// ---------------------------------------------------------------------------------------------------------------

test("Finding 10: folderCache enforces byte cap and malformed huge tokens still yield <1 KB 502 errors", async () => {
  const env = createFakeEnv();
  const rootLines = ["# lns-links/1", "# index index.html"];
  const home = env.putBlob("<h1>Home</h1>", "text/html");
  rootLines.push(`index.html ${home.cid} ${home.sha256}`);

  // Create 6 subfolders, each with 8 files (~850 bytes raw / ~2048 B estimated heap each)
  for (let d = 0; d < 6; d += 1) {
    const subLines = ["# lns-links/1", "# index index.html"];
    const p = env.putBlob(`<p>dir ${d}</p>`, "text/html");
    subLines.push(`index.html ${p.cid} ${p.sha256}`);
    for (let f = 0; f < 7; f += 1) {
      subLines.push(`file-${f}.txt ${p.cid} ${p.sha256}`);
    }
    const subBlob = env.putBlob(subLines.join("\n") + "\n", "text/plain");
    rootLines.push(`d${d}/ ${subBlob.cid} ${subBlob.sha256}`);
  }

  // Also add a malformed subfolder with a 100 KB invalid single token
  const hugeToken = "a".repeat(100_000);
  const badSub = env.putBlob(`# lns-links/1\n${hugeToken} ${home.cid} ${home.sha256}\n`, "text/plain");
  rootLines.push(`badsub/ ${badSub.cid} ${badSub.sha256}`);

  const root = env.putBlob(rootLines.join("\n") + "\n", "text/plain");
  await env.putName("bigfolders", { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "links" });

  // parseLinksList itself caps huge offending tokens in error messages
  const parsedBad = parseLinksList(`# lns-links/1\n${hugeToken} ${home.cid}\n`);
  assert.equal(parsedBad.ok, false);
  assert.ok(parsedBad.error.length < 256, `parseLinksList error must be short (got ${parsedBad.error.length})`);

  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
      folderCacheMaxBytes: 4096, // holds at most 2 of our 2048-B estimated subfolders
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  const host = `bigfolders.${DOMAIN}`;
  for (let d = 0; d < 6; d += 1) {
    const r = await invoke(gw, { host, path: `/d${d}/` });
    assert.equal(r.status, 200);
    assert.ok(
      gw.folderCache.totalBytes <= 4096,
      `folderCache totalBytes (${gw.folderCache.totalBytes}) exceeded cap (4096)`,
    );
  }
  assert.ok(gw.folderCache.size <= 2, `oldest subfolders must be evicted (size=${gw.folderCache.size})`);

  // Malformed subfolder with 100 KB invalid token returns tiny (< 1 KB) no-store 502
  const rBad = await invoke(gw, { host, path: "/badsub/" });
  assert.equal(rBad.status, 502);
  assert.equal(rBad.headers["cache-control"], CACHE_CONTROL_NO_STORE);
  assert.ok(rBad.body.length < 1024, `502 body must be < 1 KB (got ${rBad.body.length})`);

  // Direct ByteBoundedLruCache byte eviction sanity check
  const cache = new ByteBoundedLruCache({ maxBytes: 100, sizeOf: (v) => v.length });
  cache.set("a", Buffer.alloc(60));
  cache.set("b", Buffer.alloc(60));
  assert.equal(cache.size, 1);
  assert.equal(cache.totalBytes, 60);
  assert.equal(cache.get("a"), undefined);
  assert.ok(cache.get("b"));
});

// ---------------------------------------------------------------------------------------------------------------
// Finding 11 (Medium): Cached subfolder hash blocks, transient ENOENT grace, parse error logs, takedown CF purge
// ---------------------------------------------------------------------------------------------------------------

test("Finding 11: cached subfolder hash blocks return 451, transient ENOENT preserves blocklist, errors log, and takedown purges CDN", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-f11-"));
  const blocklistPath = join(workDir, "blocklist.json");
  const cfTokenFile = join(workDir, "cf.token");
  try {
    await writeFile(cfTokenFile, "cf-takedown-secret\n", "utf-8");
    await writeFile(blocklistPath, JSON.stringify({ names: {}, roots: {}, blobs: {} }), "utf-8");

    const cfPurges = [];
    const env = createFakeEnv({ cfPurgeLog: cfPurges });
    const home = env.putBlob("<h1>Home</h1>", "text/html");
    const subPage = env.putBlob("<h1>Sub Page</h1>", "text/html");
    const subImg = env.putBlob(Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4]), "image/png");
    const subDir = env.putBlob(
      `# lns-links/1\n# index index.html\nindex.html ${subPage.cid} ${subPage.sha256}\npic.png ${subImg.cid} ${subImg.sha256}\n`,
      "text/plain",
    );
    const rootDir = env.putBlob(
      `# lns-links/1\n# index index.html\nindex.html ${home.cid} ${home.sha256}\nsub/ ${subDir.cid} ${subDir.sha256}\n`,
      "text/plain",
    );
    await env.putName("victim", { cid: rootDir.cid, "cid.sha256": rootDir.sha256, "cid.type": "links" });

    let nowMs = 1_000_000;
    const blocklistLogs = [];
    const gw = createGatewayHandler({
      env: {},
      configOverrides: {
        domain: DOMAIN,
        sequencer: FAKE_CHAIN_URL,
        storageApi: FAKE_STORAGE_URL,
        blocklistPath,
        cfZoneId: "zone1234567890",
        cfTokenFile,
      },
      fetchImpl: env.fetchImpl,
      deriveFn: fastDerive,
      now: () => nowMs,
      blocklistRecheckMs: 0,
      blocklistEnoentGraceMs: 10_000,
      blocklistLogError: (msg) => blocklistLogs.push(msg),
    });

    const host = `victim.${DOMAIN}`;

    // 1. Warm `/sub/` so `subDir` is cached in `folderCache` and `pic.png` is registered in `immEntries`
    assert.equal((await invoke(gw, { host, path: "/sub/" })).status, 200);
    assert.ok(gw.folderCache.size >= 1);
    assert.equal((await invoke(gw, { host, path: `/_imm/${subImg.sha256}/pic.png` })).status, 200);

    // 2. Block `subDir`'s SHA-256 in blocklist.json -> cached subfolder MUST immediately return 451
    //    AND its registered `/_imm/` asset MUST also return 451 AND trigger Cloudflare purge!
    await writeFile(
      blocklistPath,
      JSON.stringify({ names: {}, roots: {}, blobs: { [subDir.sha256]: { reason: "abusive folder" } } }),
      "utf-8",
    );
    const rBlockedSub = await invoke(gw, { host, path: "/sub/" });
    assert.equal(rBlockedSub.status, 451, "blocking cached subfolder hash must return 451");
    assert.doesNotMatch(rBlockedSub.text, /Sub Page/);

    const rBlockedImm = await invoke(gw, { host, path: `/_imm/${subImg.sha256}/pic.png` });
    assert.equal(rBlockedImm.status, 451, "/_imm/ asset under blocked subfolder must return 451");

    await gw.flushPurges();
    assert.ok(cfPurges.length >= 1, "takedown must trigger Cloudflare purge");
    const purgedAll = cfPurges.flatMap((p) => p.body.files || []);
    assert.ok(
      purgedAll.includes(`https://victim.${DOMAIN}/_imm/${subImg.sha256}/pic.png`),
      `expected blocked /_imm/ URL in CF purge, got ${JSON.stringify(purgedAll)}`,
    );

    // 3. Transient ENOENT (non-atomic editor save) preserves blocklist during grace window and logs warning
    await rm(blocklistPath);
    const duringEnoent1 = await invoke(gw, { host, path: "/sub/" });
    assert.equal(duringEnoent1.status, 451, "transient ENOENT must preserve previous blocklist");
    assert.ok(blocklistLogs.some((m) => /missing/i.test(m)), "ENOENT must be logged");

    nowMs += 5_000; // still within 10s grace window
    const duringEnoent2 = await invoke(gw, { host, path: "/sub/" });
    assert.equal(duringEnoent2.status, 451);

    // Restoring file within grace window keeps blocking and resets missing timer
    await writeFile(
      blocklistPath,
      JSON.stringify({ names: { victim: { reason: "takedown" } }, roots: {}, blobs: {} }),
      "utf-8",
    );
    assert.equal((await invoke(gw, { host, path: "/" })).status, 451);

    // 4. Malformed JSON logs error and preserves previous blocklist
    const logsBeforeSyntax = blocklistLogs.length;
    await writeFile(blocklistPath, "{ invalid json !!!", "utf-8");
    assert.equal((await invoke(gw, { host, path: "/" })).status, 451, "malformed JSON must keep previous blocklist");
    assert.ok(blocklistLogs.length > logsBeforeSyntax, "JSON syntax error must be logged");

    // 5. Typo'd lines in plain-text format & invalid JSON keys emit warnings while keeping valid entries
    const parsedText = parseBlocklistContent("sha256:tooshort\nname:BAD_NAME!\nnot_valid!!\ngoodname spam\n");
    assert.equal(parsedText.names.has("goodname"), true);
    assert.equal(parsedText.warnings.length, 3);

    const parsedJson = parseBlocklistContent(JSON.stringify({ names: { "BAD!": "x", okname: "y" }, typoKey: 1 }));
    assert.equal(parsedJson.names.has("okname"), true);
    assert.equal(parsedJson.warnings.length, 2);

    // 6. Permanent deletion beyond enoentGraceMs eventually clears the blocklist
    const bl = new Blocklist(blocklistPath, {
      recheckIntervalMs: 0,
      enoentGraceMs: 5_000,
      now: () => nowMs,
      logError: () => {},
    });
    await writeFile(blocklistPath, JSON.stringify({ names: { demo: "x" } }), "utf-8");
    await bl.reload();
    assert.equal(bl.isNameBlocked("demo").blocked, true);
    await rm(blocklistPath);
    await bl.maybeReload();
    assert.equal(bl.isNameBlocked("demo").blocked, true);
    nowMs += 6_000;
    await bl.maybeReload();
    assert.equal(bl.isNameBlocked("demo").blocked, false);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Finding 12 (Medium): KnownNamesIndex._scheduleSave() catches flush failures (no unhandled rejection)
// ---------------------------------------------------------------------------------------------------------------

test("Finding 12: KnownNamesIndex._scheduleSave catches disk write errors without unhandledRejection", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-f12-"));
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  try {
    // Make parent a regular file so mkdir/writeFile deterministically fails with ENOTDIR/EEXIST (even as root)
    const blockerFile = join(workDir, "not-a-dir");
    await writeFile(blockerFile, "file", "utf-8");
    const impossiblePath = join(blockerFile, "known-names.json");

    const errors = [];
    const idx = new KnownNamesIndex({
      filePath: impossiblePath,
      logError: (msg) => errors.push(msg),
    });

    idx.add("demo", fastDerive("demo"));
    await idx.flush();
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(unhandled.length, 0, `expected zero unhandled rejections, got ${unhandled.length}`);
    assert.ok(errors.some((m) => /known-names flush failed/i.test(m)), "disk error must be logged");
    // In-memory entry remains usable despite disk failure
    assert.equal(idx.has("demo"), true);
  } finally {
    process.off("unhandledRejection", onUnhandled);
    await rm(workDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Finding 13 (Medium): Cold-start /_imm/ 404 returns Cache-Control: no-store for valid existing sites
// ---------------------------------------------------------------------------------------------------------------

test("Finding 13: cold-start /_imm/ 404 on a valid site returns no-store instead of poisoning CDN cache", async () => {
  const env = createFakeEnv();
  const home = env.putBlob("<h1>Home</h1>", "text/html");
  const subPage = env.putBlob('<img src="shot.png">', "text/html");
  const shot = env.putBlob(Buffer.from([0x89, 0x50, 0x4e, 0x47, 9, 9]), "image/png");
  const browserDir = env.putBlob(
    `# lns-links/1\n# index index.html\nindex.html ${subPage.cid} ${subPage.sha256}\nshot.png ${shot.cid} ${shot.sha256}\n`,
    "text/plain",
  );
  const rootDir = env.putBlob(
    `# lns-links/1\n# index index.html\nbrowser/ ${browserDir.cid} ${browserDir.sha256}\nindex.html ${home.cid} ${home.sha256}\n`,
    "text/plain",
  );
  await env.putName("coldsite", { cid: rootDir.cid, "cid.sha256": rootDir.sha256, "cid.type": "links" });

  const gw = createGatewayHandler({
    env: {},
    configOverrides: { domain: DOMAIN, sequencer: FAKE_CHAIN_URL, storageApi: FAKE_STORAGE_URL },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  // Cold-start request for subfolder /_imm/ asset BEFORE /browser/ is visited
  const coldMiss = await invoke(gw, {
    host: `coldsite.${DOMAIN}`,
    path: `/_imm/${shot.sha256}/shot.png`,
  });
  assert.equal(coldMiss.status, 404);
  assert.equal(coldMiss.headers["cache-control"], CACHE_CONTROL_NO_STORE);

  // Visiting /browser/ registers shot.png; subsequent /_imm/ request succeeds with immutable cache
  assert.equal((await invoke(gw, { host: `coldsite.${DOMAIN}`, path: "/browser/" })).status, 200);
  const warmHit = await invoke(gw, {
    host: `coldsite.${DOMAIN}`,
    path: `/_imm/${shot.sha256}/shot.png`,
  });
  assert.equal(warmHit.status, 200);
  assert.equal(warmHit.headers["cache-control"], CACHE_CONTROL_IMMUTABLE);

  // Nonexistent site still gets cacheable 404 (not no-store)
  const noSite = await invoke(gw, {
    host: `doesnotexist.${DOMAIN}`,
    path: `/_imm/${shot.sha256}/shot.png`,
  });
  assert.equal(noSite.status, 404);
  assert.equal(noSite.headers["cache-control"], CACHE_CONTROL_NOT_FOUND);
});

// ---------------------------------------------------------------------------------------------------------------
// Finding 14 (Medium): Origin siteCache invalidation before Cloudflare purge + non-ASCII & extensionless folder URLs
// ---------------------------------------------------------------------------------------------------------------

test("Finding 14: buildPurgeUrls percent-encodes non-ASCII & adds /sub; purge invalidates origin siteCache before CF purge", async () => {
  // 1. Non-ASCII encoding and extensionless directory paths
  const urls = buildPurgeUrls("demo", DOMAIN, ["/café.html", "/café/index.html", "/docs/", "/my dir/page.html"]);
  assert.ok(urls.includes(`https://demo.${DOMAIN}/`));
  assert.ok(urls.includes(`https://demo.${DOMAIN}/caf%C3%A9.html`));
  assert.ok(urls.includes(`https://demo.${DOMAIN}/caf%C3%A9/index.html`));
  assert.ok(urls.includes(`https://demo.${DOMAIN}/caf%C3%A9/`));
  assert.ok(urls.includes(`https://demo.${DOMAIN}/caf%C3%A9`));
  assert.ok(urls.includes(`https://demo.${DOMAIN}/docs/`));
  assert.ok(urls.includes(`https://demo.${DOMAIN}/docs`));
  assert.ok(urls.includes(`https://demo.${DOMAIN}/my%20dir/page.html`));

  // 2. Origin loopback invalidation endpoint + ordering before Cloudflare purge
  const workDir = await mkdtemp(join(tmpdir(), "lns-f14-"));
  try {
    const adminToken = "origin-admin-secret-xyz";
    const cfToken = "cf-secret-abc";
    const adminTokenFile = join(workDir, "admin.token");
    const cfTokenFile = join(workDir, "cf.token");
    await writeFile(adminTokenFile, `${adminToken}\n`, "utf-8");
    await writeFile(cfTokenFile, `${cfToken}\n`, "utf-8");

    const env = createFakeEnv();
    const v1 = env.putBlob("<!doctype html><html><body><h1>Version 1</h1></body></html>", "text/html");
    const v2 = env.putBlob("<!doctype html><html><body><h1>Version 2</h1></body></html>", "text/html");
    await env.putName("fresh", { cid: v1.cid, "cid.sha256": v1.sha256, "cid.type": "single" });

    let nowMs = 2_000_000;
    const gw = createGatewayHandler({
      env: {},
      configOverrides: {
        domain: DOMAIN,
        sequencer: FAKE_CHAIN_URL,
        storageApi: FAKE_STORAGE_URL,
        adminTokenFile,
        nameCacheTtlMs: 60_000,
      },
      fetchImpl: env.fetchImpl,
      deriveFn: fastDerive,
      now: () => nowMs,
    });

    // Warm siteCache with Version 1
    const r1 = await invoke(gw, { host: `fresh.${DOMAIN}`, path: "/" });
    assert.equal(r1.status, 200);
    assert.match(r1.text, /Version 1/);

    // Update chain to Version 2 (still inside 60s TTL window)
    await env.putName("fresh", { cid: v2.cid, "cid.sha256": v2.sha256, "cid.type": "single" });
    nowMs += 5_000;

    // Public subdomain host CANNOT hit /_admin/invalidate even with the right token
    const pubAttempt = await invoke(gw, {
      method: "POST",
      host: `fresh.${DOMAIN}`,
      path: "/_admin/invalidate",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ name: "fresh" }),
    });
    assert.equal(pubAttempt.status, 405);

    // Loopback with wrong token gets 403
    const badTok = await invoke(gw, {
      method: "POST",
      host: "127.0.0.1:8787",
      path: "/_admin/invalidate",
      headers: { authorization: "Bearer wrong-token" },
      body: JSON.stringify({ name: "fresh" }),
      // The loopback check now fails closed without a peer address (2026-11-27 re-check New #9).
      remoteAddress: "127.0.0.1",
    });
    assert.equal(badTok.status, 403);

    // purgeGatewayHost calls origin invalidation FIRST, then Cloudflare purge
    const callOrder = [];
    const purgeFetch = async (url, init) => {
      const u = String(url);
      if (u === "http://127.0.0.1:8787/_admin/invalidate") {
        callOrder.push("origin");
        assert.equal(init.redirect, "error");
        const resp = await invoke(gw, {
          method: init.method,
          host: "127.0.0.1:8787",
          path: "/_admin/invalidate",
          headers: init.headers,
          body: init.body,
          remoteAddress: "127.0.0.1",
        });
        return new Response(resp.body, { status: resp.status, headers: resp.headers });
      }
      if (u.startsWith("https://api.cloudflare.com/client/v4/zones/")) {
        callOrder.push("cloudflare");
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      }
      throw new Error(`unexpected URL: ${u}`);
    };

    const purgeRes = await purgeGatewayHost("fresh", {
      paths: ["/"],
      zoneId: "zone1234567890",
      tokenFile: cfTokenFile,
      domain: DOMAIN,
      originUrl: "http://127.0.0.1:8787",
      adminTokenFile,
      fetchImpl: purgeFetch,
    });
    assert.equal(purgeRes.ok, true);
    assert.equal(purgeRes.originInvalidated, true);
    assert.deepEqual(callOrder, ["origin", "cloudflare"]);

    // Origin immediately serves Version 2 (no 60s stale window!)
    const r2 = await invoke(gw, { host: `fresh.${DOMAIN}`, path: "/" });
    assert.equal(r2.status, 200);
    assert.match(r2.text, /Version 2/);

    // Standalone invalidateOriginCache refuses non-loopback plain http://
    const badOrigin = await invalidateOriginCache("fresh", {
      originUrl: "http://evil.example:8787",
      adminTokenFile,
      fetchImpl: purgeFetch,
    });
    assert.equal(badOrigin.ok, false);
    assert.equal(badOrigin.reason, "invalid_origin");
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Finding 15 (Low): image-set(url(...) ...) truncation bypass & <meta name="referrer"> smuggling
// ---------------------------------------------------------------------------------------------------------------

test("Finding 15: sanitizeCss strips external URLs after nested url() inside image-set; meta referrer cannot be smuggled", () => {
  const css = [
    'a { background-image: image-set(url("a.png") 1x, "https://evil.test/b.png" 2x); }',
    'b { background-image: -webkit-image-set(url(ok.png) 1x, url("https://evil.test/c.png") 2x, "https://evil.test/d.png" 3x); }',
    'c { background-image: image-set(url("a.png") type("image/png") 1x, "https://evil.test/e.png" 2x); }',
  ].join("\n");
  const outCss = sanitizeCss(css, "demo", { urlMode: "subdomain" });
  assert.doesNotMatch(outCss, /evil\.test/i);
  assert.match(outCss, /url\("\/a\.png"\)/);
  assert.match(outCss, /url\("\/ok\.png"\)/);

  const html =
    '<!doctype html><html><head>' +
    '<meta charset="utf-8">' +
    '<meta name="description" content="Safe">' +
    '<meta name="referrer" content="unsafe-url">' +
    '<meta charset="utf-8" name="referrer" content="unsafe-url">' +
    '<meta name="description" name="referrer" content="unsafe-url">' +
    '<meta charset="utf-8" name="viewport" content="width=5000">' +
    '</head><body><p>hi</p></body></html>';
  const outHtml = sanitizeHtml(html, { name: "demo", hash: HASH, source: "cid", urlMode: "subdomain", gatewayDomain: DOMAIN });
  assert.doesNotMatch(outHtml, /unsafe-url/i);
  assert.doesNotMatch(outHtml, /width=5000/i);
  assert.match(outHtml, /<meta charset="utf-8">/);
  assert.match(outHtml, /<meta name="description" content="Safe">/);
  assert.equal((outHtml.match(/name="referrer"/gi) || []).length, 1, "only gateway's own no-referrer meta");
});

// ---------------------------------------------------------------------------------------------------------------
// Finding 16 (Low): .js/.mjs served as text/plain attachments without ACAO; ACAO restricted to CSS/images/fonts/media
// ---------------------------------------------------------------------------------------------------------------

test("Finding 16: .js/.mjs are text/plain attachments without ACAO; ACAO:* is limited to CSS, images, fonts, and media", async () => {
  const env = createFakeEnv();
  const files = {
    "index.html": env.putBlob("<h1>Home</h1>", "text/html"),
    "payload.js": env.putBlob("alert('gadget')", "text/javascript"),
    "mod.mjs": env.putBlob("export const x = 1;", "text/javascript"),
    "notes.txt": env.putBlob("plain", "text/plain"),
    "data.json": env.putBlob('{"a":1}', "application/json"),
    "site.css": env.putBlob("body{color:#111}", "text/css"),
    "pic.png": env.putBlob(Buffer.from([0x89, 0x50, 0x4e, 0x47]), "image/png"),
    "icon.svg": env.putBlob('<svg xmlns="http://www.w3.org/2000/svg"></svg>', "image/svg+xml"),
    "font.woff2": env.putBlob(Buffer.from("wOF2"), "font/woff2"),
    "clip.mp4": env.putBlob(Buffer.from("ftypmp42"), "video/mp4"),
  };
  const lines = ["# lns-links/1", "# index index.html"];
  for (const [fname, b] of Object.entries(files)) {
    lines.push(`${fname} ${b.cid} ${b.sha256}`);
  }
  const root = env.putBlob(lines.join("\n") + "\n", "text/plain");
  await env.putName("cors", { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "links" });

  const gw = createGatewayHandler({
    env: {},
    configOverrides: { domain: DOMAIN, sequencer: FAKE_CHAIN_URL, storageApi: FAKE_STORAGE_URL },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });
  const host = `cors.${DOMAIN}`;

  for (const scriptPath of ["/payload.js", "/mod.mjs"]) {
    const r = await invoke(gw, { host, path: scriptPath });
    assert.equal(r.status, 200, scriptPath);
    assert.equal(r.headers["content-type"], "text/plain; charset=utf-8", scriptPath);
    assert.match(String(r.headers["content-disposition"]), /^attachment; filename="/, `${scriptPath} must be attachment`);
    assert.equal(r.headers["access-control-allow-origin"], undefined, `${scriptPath} must not emit ACAO:*`);
  }

  for (const noCorsPath of ["/", "/notes.txt", "/data.json"]) {
    const r = await invoke(gw, { host, path: noCorsPath });
    assert.equal(r.status, 200, noCorsPath);
    assert.equal(r.headers["access-control-allow-origin"], undefined, `${noCorsPath} must not emit ACAO:*`);
  }

  for (const corsPath of ["/site.css", "/pic.png", "/icon.svg", "/font.woff2", "/clip.mp4"]) {
    const r = await invoke(gw, { host, path: corsPath });
    assert.equal(r.status, 200, corsPath);
    assert.equal(r.headers["access-control-allow-origin"], "*", `${corsPath} must emit ACAO:*`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Finding 17 (Low): cancel non-OK bodies, server timeouts/maxConnections, renderCache LRU, libuv Argon2 cap
// ---------------------------------------------------------------------------------------------------------------

test("Finding 17: non-OK upstream bodies are cancelled, HTTP server has timeouts/maxConnections, renderCache works, and Argon2 cap protects libuv pool", async () => {
  // 1. Non-OK response body cancellation across StorageClient (info, upload retry, download) and readActorState
  let cancelCount = 0;
  function makeTrackedResponse(status, text = "err") {
    const stream = new ReadableStream({
      start(c) {
        c.enqueue(utf8.encode(text));
      },
      cancel() {
        cancelCount += 1;
      },
    });
    return new Response(stream, { status });
  }

  const sc = new StorageClient("http://127.0.0.1:18183", {
    fetchImpl: async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith("/debug/info")) return makeTrackedResponse(503);
      if (u.endsWith("/data") && init.method === "POST") {
        if (init.headers["Content-Type"] === "text/css") return makeTrackedResponse(422);
        return new Response("z4W2jUploadCid123456", { status: 200 });
      }
      return makeTrackedResponse(404);
    },
  });
  await assert.rejects(() => sc.info(), /HTTP 503/);
  assert.equal(cancelCount, 1, "StorageClient.info must cancel non-OK body");

  sc._verifiedRealNode = true;
  await sc.upload(Buffer.from("body{}"), { filename: "a.css", contentType: "text/css" });
  assert.equal(cancelCount, 2, "StorageClient.upload 422 retry must cancel rejected body");

  await assert.rejects(() => sc.download("z4W2jMissingCid123456"), /not found/i);
  assert.equal(cancelCount, 4, "StorageClient.download must cancel both 404 endpoint bodies");

  await assert.rejects(
    () => readActorState("https://rpc.example/", "P", "A", async () => makeTrackedResponse(500)),
    /HTTP 500/,
  );
  assert.equal(cancelCount, 5, "readActorState must cancel non-OK body");

  // 2. createGatewayServer sets bounded requestTimeout, headersTimeout, keepAliveTimeout, and maxConnections
  const { server } = createGatewayServer({
    env: {},
    configOverrides: {
      domain: DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
      requestTimeoutMs: 25_000,
      maxConnections: 128,
    },
    deriveFn: fastDerive,
  });
  assert.equal(server.requestTimeout, 25_000);
  assert.equal(server.headersTimeout, 10_000);
  assert.equal(server.keepAliveTimeout, 15_000);
  assert.equal(server.maxConnections, 128);

  // 3. Sanitized renderCache avoids re-sanitizing on repeat hits, skips work on 304, and respects byte cap
  const env = createFakeEnv();
  const page1 = env.putBlob("<!doctype html><html><head><title>One</title></head><body><h1>One</h1></body></html>", "text/html");
  const page2 = env.putBlob("<!doctype html><html><head><title>Two</title></head><body><h1>Two</h1></body></html>", "text/html");
  const root = env.putBlob(
    `# lns-links/1\n# index index.html\nindex.html ${page1.cid} ${page1.sha256}\ntwo.html ${page2.cid} ${page2.sha256}\n`,
    "text/plain",
  );
  await env.putName("cached", { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "links" });

  const gw = createGatewayHandler({
    env: {},
    configOverrides: {
      domain: DOMAIN,
      sequencer: FAKE_CHAIN_URL,
      storageApi: FAKE_STORAGE_URL,
      renderCacheMaxBytes: 8192,
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });
  const host = `cached.${DOMAIN}`;

  const first = await invoke(gw, { host, path: "/" });
  assert.equal(first.status, 200);
  assert.equal(gw.renderCache.misses, 1);
  assert.equal(gw.renderCache.hits, 0);

  const second = await invoke(gw, { host, path: "/" });
  assert.equal(second.status, 200);
  assert.equal(second.text, first.text);
  assert.equal(gw.renderCache.hits, 1);
  assert.equal(gw.renderCache.misses, 1);

  // 304 Not Modified never renders again: it reads the cached render only to send the page's own CSP
  // (a PDF host page gets frame-src 'self' without sandbox, and a 304's headers replace the stored ones).
  const missesBefore304 = gw.renderCache.misses;
  const notMod = await invoke(gw, { host, path: "/", headers: { "if-none-match": first.headers.etag } });
  assert.equal(notMod.status, 304);
  assert.equal(gw.renderCache.misses, missesBefore304);
  assert.equal(notMod.headers["content-security-policy"], first.headers["content-security-policy"]);

  // Second page also respects renderCacheMaxBytes
  const p2Res = await invoke(gw, { host, path: "/two.html" });
  assert.equal(p2Res.status, 200);
  assert.ok(gw.renderCache.totalBytes <= 8192);

  // 4. GATEWAY_ARGON2_CONCURRENCY cannot starve Node's libuv threadpool (default UV_THREADPOOL_SIZE=4 -> max 3)
  assert.equal(loadGatewayConfig({ GATEWAY_ARGON2_CONCURRENCY: "3" }).argon2Concurrency, 3);
  assert.throws(() => loadGatewayConfig({ GATEWAY_ARGON2_CONCURRENCY: "4" }), /between 1 and 3/);
  assert.equal(
    loadGatewayConfig({ UV_THREADPOOL_SIZE: "8", GATEWAY_ARGON2_CONCURRENCY: "7" }).argon2Concurrency,
    7,
  );
  assert.throws(
    () => loadGatewayConfig({ UV_THREADPOOL_SIZE: "8", GATEWAY_ARGON2_CONCURRENCY: "8" }),
    /between 1 and 7/,
  );
});

// ---------------------------------------------------------------------------------------------------------------
// Title entity fix: page titles must not double-escape `&middot;` into `&amp;middot;`
// ---------------------------------------------------------------------------------------------------------------

test("Title entities: valid HTML entities like &middot; are preserved (no &amp;middot;), while tag breakouts stay escaped", async () => {
  const html =
    "<!doctype html><html><head>" +
    "<title>Names Wallet &middot; Browser &mdash; A &amp; B & C &#183; &#xB7; &amp;middot;</title>" +
    "</head><body><h1>Hi</h1></body></html>";
  const out = sanitizeHtml(html, { name: "nameswallet", hash: HASH, source: "cid", urlMode: "subdomain", gatewayDomain: DOMAIN });
  assert.match(
    out,
    /<title>Names Wallet &middot; Browser &mdash; A &amp; B &amp; C &#183; &#xB7; &amp;middot;<\/title>/,
  );

  // Tag breakout attempts inside <title> and self-closing <title/> remain completely neutralized
  const breakout = sanitizeHtml(
    "<!doctype html><html><head><title><head><script>alert(1)</script></title></head><body>Hi</body></html>",
    { name: "evil", hash: HASH, source: "cid", urlMode: "subdomain", gatewayDomain: DOMAIN },
  );
  assert.match(breakout, /<title>&lt;head&gt;&lt;script&gt;alert\(1\)&lt;\/script&gt;<\/title>/);

  const selfClose = sanitizeHtml(
    "<!doctype html><html><head></head><title/><body></title><h1>Official</h1></html>",
    { name: "evil", hash: HASH, source: "cid", urlMode: "subdomain", gatewayDomain: DOMAIN },
  );
  assert.match(selfClose, /<title>&lt;body&gt;<\/title>/);
  assert.ok(selfClose.includes('id="lns-gateway-bar"'));

  // End-to-end through gateway HTTP handler
  const env = createFakeEnv();
  const page = env.putBlob(
    "<!doctype html><html><head><title>Names Wallet &middot; Browser</title></head><body><h1>OK</h1></body></html>",
    "text/html",
  );
  await env.putName("titletest", { cid: page.cid, "cid.sha256": page.sha256, "cid.type": "single" });
  const gw = createGatewayHandler({
    env: {},
    configOverrides: { domain: DOMAIN, sequencer: FAKE_CHAIN_URL, storageApi: FAKE_STORAGE_URL },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });
  const res = await invoke(gw, { host: `titletest.${DOMAIN}`, path: "/" });
  assert.equal(res.status, 200);
  assert.match(res.text, /<title>Names Wallet &middot; Browser<\/title>/);
  assert.doesNotMatch(res.text, /&amp;middot;/);
});
