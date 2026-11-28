// Regression tests for the 2026-11-26 gateway security hotfix (GATEWAY-REVIEW.md findings 1, 2, 4, 5, 6, 7, 9).
import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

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
import { loadGatewayConfig } from "../gateway-config.mjs";
import { purgeGatewayHost } from "../purge.mjs";
import {
  extractCidReferences,
  sanitizeCss,
  sanitizeHtml,
  sanitizeSvg,
  USER_Z_INDEX_MAX,
} from "../sanitize.mjs";
import { createGatewayHandler, isCanonicalRequestPath } from "../serve.mjs";
import { MANIFEST_KIND, StorageClient } from "../storage.mjs";

const FAKE_CHAIN_URL = "fake://chain";
const FAKE_STORAGE_URL = "fake://storage/api/storage/v1";
const DOMAIN = "nameswallet.app";
const HASH = "b".repeat(64);
const utf8 = new TextEncoder();

function fastDerive(name) {
  return deriveFromMaster(sha256Bytes(utf8.encode(`test-argon2:${name}`)));
}

/** In-memory fake LEZ chain + Logos Storage. `hang` CIDs block until released or until the fetch is aborted. */
function createFakeEnv() {
  const accounts = new Map();
  const blobs = new Map();
  const storageCalls = [];
  const storageInits = [];
  const timeoutCids = new Set();
  const hangCids = new Set();
  const pendingHangs = [];
  let active = 0;
  let maxActive = 0;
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
    const cid = `z4W2jHot${String(seq).padStart(4, "0")}${sha256.slice(0, 20)}`;
    blobs.set(cid, { bytes, contentType });
    return { cid, sha256, size: bytes.length, contentType };
  }

  async function putLinksSite(name, files) {
    const lines = ["# lns-links/1", "# index index.html"];
    const out = {};
    for (const [fname, spec] of Object.entries(files)) {
      const b = putBlob(spec.content ?? spec, spec.contentType);
      out[fname] = b;
      lines.push(`${fname} ${b.cid} ${b.sha256}`);
    }
    const root = putBlob(lines.join("\n") + "\n", "text/plain");
    await putName(name, { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "links" });
    return out;
  }

  async function putManifestSite(name, fileSpecs, { index = "/index.html" } = {}) {
    const files = {};
    for (const [sitePath, spec] of Object.entries(fileSpecs)) {
      const b = putBlob(spec.content, spec.contentType);
      files[sitePath] = { cid: b.cid, sha256: b.sha256, size: b.size, contentType: spec.contentType };
    }
    const root = putBlob(JSON.stringify({ kind: MANIFEST_KIND, version: 1, title: "x", index, files }));
    await putName(name, { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "manifest" });
    return files;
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
      storageInits.push(init);
      const m = target.slice(FAKE_STORAGE_URL.length).match(/^\/data\/([A-Za-z0-9]+)(\/network\/stream)?$/);
      const cid = m ? m[1] : "";
      if (timeoutCids.has(cid)) {
        const err = new Error("The operation was aborted due to timeout");
        err.name = "TimeoutError";
        throw err;
      }
      if (hangCids.has(cid)) {
        active += 1;
        maxActive = Math.max(maxActive, active);
        try {
          await new Promise((resolve, reject) => {
            pendingHangs.push(resolve);
            init.signal?.addEventListener("abort", () => reject(init.signal.reason ?? new Error("aborted")), {
              once: true,
            });
          });
        } finally {
          active -= 1;
        }
      }
      const item = blobs.get(cid);
      if (!item) return new Response("not found", { status: 404 });
      return new Response(item.bytes, { status: 200, headers: { "Content-Type": item.contentType } });
    }
    throw new Error(`unexpected fetch URL in offline test: ${target}`);
  }

  return {
    putName,
    putBlob,
    putLinksSite,
    putManifestSite,
    fetchImpl,
    storageCalls,
    storageInits,
    timeoutCids,
    hangCids,
    releaseHangs() {
      while (pendingHangs.length) pendingHangs.shift()();
    },
    get maxActive() {
      return maxActive;
    },
    get active() {
      return active;
    },
  };
}

function makeGateway(env, overrides = {}, extra = {}) {
  return createGatewayHandler({
    env: {},
    configOverrides: { domain: DOMAIN, sequencer: FAKE_CHAIN_URL, storageApi: FAKE_STORAGE_URL, ...overrides },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
    ...extra,
  });
}

/** Minimal in-process request; `res` is an EventEmitter so client disconnects can be simulated. */
async function invoke(gw, { host, path = "/", method = "GET", headers = {}, disconnectAfterMs = null }) {
  const resHeaders = {};
  const chunks = [];
  const res = new EventEmitter();
  Object.assign(res, {
    statusCode: 200,
    headersSent: false,
    writableFinished: false,
    destroyed: false,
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
    destroy() {
      this.destroyed = true;
    },
  });
  const req = { method, url: path, headers: { host, ...headers } };
  let timer = null;
  if (disconnectAfterMs !== null) {
    timer = setTimeout(() => res.emit("close"), disconnectAfterMs);
  }
  await gw.handleRequest(req, res);
  if (timer) clearTimeout(timer);
  const body = Buffer.concat(chunks);
  return { status: res.statusCode, headers: resHeaders, body, text: body.toString("utf-8"), destroyed: res.destroyed };
}

function timed(fn) {
  const t0 = performance.now();
  fn();
  return performance.now() - t0;
}

// ---------------------------------------------------------------------------------------------------------------
// Critical 1: ReDoS
// ---------------------------------------------------------------------------------------------------------------

test("Critical 1: sanitizeCss / sanitizeHtml / sanitizeSvg / extractCidReferences stay linear on attack input", () => {
  const N = 500_000;
  const cssAttacks = {
    "unclosed url( + 500k spaces": "a{b:url(" + " ".repeat(N),
    "many url(": "a{b:" + "url(".repeat(N / 4),
    "many unclosed comments": "/*".repeat(N / 2),
    "unclosed attribute selectors": "[".repeat(N),
    "many @import \"": '@import "'.repeat(N / 9),
    "many image-set(": "image-set(".repeat(N / 10),
    "nested src(": "src(".repeat(N / 4) + ")".repeat(N / 4),
    "z-index ! + spaces": "a{z-index:!" + " ".repeat(N),
  };
  for (const [label, css] of Object.entries(cssAttacks)) {
    const ms = timed(() => sanitizeCss(css, "evil", { urlMode: "subdomain" }));
    assert.ok(ms < 1000, `sanitizeCss "${label}" took ${ms.toFixed(0)} ms`);
  }

  const htmlAttacks = {
    "inline <style> url( + spaces": "<style>a{b:url(" + " ".repeat(N) + "</style>",
    "many '</style ' without >": "<style>" + "</style ".repeat(N / 8),
    "many '<svg ' without >": "<svg>" + "<svg ".repeat(N / 5),
    "many '< ' then one >": "< ".repeat(N / 2) + ">",
    "many unclosed <script": "<script>".repeat(N / 8),
  };
  for (const [label, html] of Object.entries(htmlAttacks)) {
    const ms = timed(() => sanitizeHtml(html, { name: "evil", hash: HASH, source: "cid", urlMode: "subdomain" }));
    assert.ok(ms < 1000, `sanitizeHtml "${label}" took ${ms.toFixed(0)} ms`);
    const ms2 = timed(() => extractCidReferences(html, "html"));
    assert.ok(ms2 < 1000, `extractCidReferences "${label}" took ${ms2.toFixed(0)} ms`);
  }
  const svgMs = timed(() => sanitizeSvg("<svg>" + "<foreignObject>".repeat(N / 15), "evil"));
  assert.ok(svgMs < 1000, `sanitizeSvg took ${svgMs.toFixed(0)} ms`);

  // Behaviour on the attack input: the unterminated url() becomes `none`.
  assert.equal(sanitizeCss("a{b:url(" + " ".repeat(1000), "evil"), "a{b:none");
});

// ---------------------------------------------------------------------------------------------------------------
// Critical 2: Content-Type only from the extension allowlist
// ---------------------------------------------------------------------------------------------------------------

test("Critical 2: manifest contentType is ignored; unknown extensions are octet-stream attachments", async () => {
  const env = createFakeEnv();
  const xhtml =
    '<html xmlns="http://www.w3.org/1999/xhtml"><head><meta http-equiv="refresh" content="0;url=https://evil.example/drain"/></head><body>Fake</body></html>';
  await env.putManifestSite(
    "legacyevil",
    {
      "/p.bin": { content: xhtml, contentType: "application/vnd.wap.xhtml+xml" },
      "/doc.pdf": { content: "%PDF-1.7 /OpenAction", contentType: "application/pdf" },
      "/m.mml": { content: "<math><mi>x</mi></math>", contentType: "application/mathml+xml" },
      "/feed.atom": { content: "<feed/>", contentType: "application/atom+xml" },
      "/page.html": { content: "<p>ok</p><script>alert(1)</script>", contentType: "application/octet-stream" },
      "/x.js": { content: "alert(1)", contentType: "text/javascript" },
      "/a.png": { content: Buffer.from([0x89, 0x50, 0x4e, 0x47]), contentType: "text/html" },
    },
    { index: "/p.bin" },
  );
  const gw = makeGateway(env);
  const host = `legacyevil.${DOMAIN}`;

  for (const path of ["/", "/p.bin", "/doc.pdf", "/m.mml", "/feed.atom"]) {
    const r = await invoke(gw, { host, path });
    assert.equal(r.status, 200, path);
    assert.equal(r.headers["content-type"], "application/octet-stream", `${path} content-type`);
    assert.match(String(r.headers["content-disposition"]), /^attachment; filename="/, `${path} must be a download`);
    assert.match(r.headers["content-security-policy"], /sandbox/);
  }

  const page = await invoke(gw, { host, path: "/page.html" });
  assert.equal(page.headers["content-type"], "text/html; charset=utf-8");
  assert.doesNotMatch(page.text, /<script/i);
  assert.match(page.text, /id="lns-gateway-bar"/);

  const js = await invoke(gw, { host, path: "/x.js" });
  assert.equal(js.headers["content-type"], "text/plain; charset=utf-8");

  const png = await invoke(gw, { host, path: "/a.png" });
  assert.equal(png.headers["content-type"], "image/png");

  // lns-links/1: an extensionless or unknown-extension file is a download, never sniffed into HTML/SVG.
  const env2 = createFakeEnv();
  await env2.putLinksSite("linksevil", {
    "index.html": { content: "<p>home</p>", contentType: "text/html" },
    LICENSE: { content: "<!doctype html><html><body>sniff me</body></html>", contentType: "text/html" },
    "x.svgish": { content: "<svg onload=alert(1)>", contentType: "image/svg+xml" },
  });
  const gw2 = makeGateway(env2);
  for (const path of ["/LICENSE", "/x.svgish"]) {
    const r = await invoke(gw2, { host: `linksevil.${DOMAIN}`, path });
    assert.equal(r.status, 200, path);
    assert.equal(r.headers["content-type"], "application/octet-stream", path);
    assert.match(String(r.headers["content-disposition"]), /^attachment/, path);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Critical 4: SVG allowlist, and no meta refresh anywhere
// ---------------------------------------------------------------------------------------------------------------

test("Critical 4: SVG allowlist drops active/HTML tags, handlers and unsafe hrefs; no meta refresh survives anywhere", () => {
  const png = "data:image/png;base64,iVBORw0KGgo=";
  const hostile =
    `<svg xmlns="http://www.w3.org/2000/svg" xmlns:h="http://www.w3.org/1999/xhtml" onload="alert(1)">` +
    `<meta http-equiv="refresh" content="0;url=https://evil.example/"/>` +
    `<plaintext>raw</plaintext><link rel="stylesheet" href="https://evil.example/a.css"/>` +
    `<form action="https://evil.example/steal"><input name="seed"/></form>` +
    `<foreignObject><div>html</div></foreignObject><iframe src="https://evil.example/"></iframe>` +
    `<object data="https://evil.example/o"></object><embed src="https://evil.example/e"/><base href="https://evil.example/"/>` +
    `<script>alert(2)</script><h:meta http-equiv="refresh" content="0"/>` +
    `<style>@import url(https://evil.example/s.css); rect{fill:url(https://evil.example/f.svg#a)}</style>` +
    `<a href="javascript:alert(3)"><text>js</text></a><a href="data:text/html,hi"><text>data</text></a>` +
    `<a href="https://example.org/ok"><text>ok</text></a>` +
    `<image href="${png}" width="1" height="1"/><image href="data:image/svg+xml,&lt;svg onload=alert(4)&gt;"/>` +
    `<image href="https://evil.example/i.png"/><use href="https://evil.example/u.svg#a"/><use href="#ok"/>` +
    `<linearGradient id="g"><stop offset="0" stop-color="red"/></linearGradient>` +
    `<rect width="10" height="10" fill="url(#g)" onclick="alert(5)" style="z-index:2147483647"/>` +
    `<rect fill="url(https://evil.example/x.svg#g)" mask="url( 'https://evil.example/m' )"/>` +
    `<svg xmlns="http://www.w3.org/1999/xhtml"><circle r="1"/></svg>` +
    `</svg>`;
  const out = sanitizeSvg(hostile, "demo", { urlMode: "subdomain", gatewayDomain: DOMAIN });

  for (const bad of [/<meta/i, /<plaintext/i, /<link/i, /<form/i, /<input/i, /foreignObject/i, /<iframe/i, /<object/i,
    /<embed/i, /<base/i, /<script/i, /h:meta/i, /@import/i, /\bon[a-z]+=/i, /javascript:/i, /data:text/i,
    /data:image\/svg/i, /evil\.example/i, /refresh/i, /xhtml/i]) {
    assert.doesNotMatch(out, bad, `sanitized SVG must not contain ${bad}`);
  }
  assert.match(out, new RegExp(`<image href="${png.replace(/[+/]/g, "\\$&")}"`));
  assert.match(out, /<use href="#ok"\/>/);
  assert.match(out, /<linearGradient id="g">/, "SVG tag case is preserved for standalone XML");
  assert.match(out, /<rect width="10" height="10" fill="url\(#g\)" style="z-index:2147483000"\/>/);
  assert.match(out, /<a href="https:\/\/example\.org\/ok" rel="noopener noreferrer">/);
  assert.ok(out.endsWith("</svg>"));

  // meta refresh must not survive anywhere in a served HTML page (top level, inside SVG, desc, odd spellings).
  const variants = [
    '<meta http-equiv="refresh" content="0;url=https://evil.example/">',
    "<META HTTP-EQUIV=Refresh CONTENT='0;url=https://evil.example/'>",
    '<meta content="0;url=https://evil.example/" http-equiv=" refresh "/>',
    '<meta http-equiv="&#114;efresh" content="0;url=https://evil.example/">',
    '<svg><meta http-equiv="refresh" content="0;url=https://evil.example/"></svg>',
    '<svg><desc><meta http-equiv="refresh" content="0;url=https://evil.example/"></desc></svg>',
    '<svg><title><meta http-equiv="refresh" content="0"></title></svg>',
    '<noscript><meta http-equiv="refresh" content="0"></noscript>',
    '<meta name="referrer" content="unsafe-url"><meta name="viewport" content="width=5000">',
  ];
  for (const v of variants) {
    const html = sanitizeHtml(`<!doctype html><html><head>${v}</head><body>${v}<p>x</p></body></html>`, {
      name: "evil",
      hash: HASH,
      source: "cid",
      urlMode: "subdomain",
      gatewayDomain: DOMAIN,
    });
    assert.doesNotMatch(html, /refresh/i, v);
    assert.doesNotMatch(html, /evil\.example/i, v);
    assert.doesNotMatch(html, /unsafe-url|width=5000/i, v);
    assert.equal((html.match(/http-equiv=/gi) || []).length, 1, "only the gateway's own CSP meta");
  }
});

// ---------------------------------------------------------------------------------------------------------------
// High 5: redirect:"error" + byte caps; Critical 3 guard: the sequencer URL is only ever the configured one
// ---------------------------------------------------------------------------------------------------------------

test("High 5: RPC, purge and Storage fetches refuse redirects; RPC/JSON bodies are byte-capped", async () => {
  const inits = [];
  const okRpc = async (url, init) => {
    inits.push({ url: String(url), init });
    return new Response(JSON.stringify({ result: { data: { actor_states: { P: [1, 2, 3] } } } }), { status: 200 });
  };
  const bytes = await readActorState("https://rpc.example/", "P", "A", okRpc);
  assert.deepEqual(Array.from(bytes), [1, 2, 3]);
  assert.equal(inits[0].init.redirect, "error");

  // A 2 MiB body (no Content-Length, streamed) is refused before JSON.parse.
  const huge = async () =>
    new Response(
      new ReadableStream({
        start(c) {
          const chunk = new Uint8Array(64 * 1024).fill(0x20);
          for (let k = 0; k < 32; k += 1) c.enqueue(chunk);
          c.close();
        },
      }),
      { status: 200 },
    );
  await assert.rejects(readActorState("https://rpc.example/", "P", "A", huge), /exceeds limit/);
  const declared = async () => new Response("{}", { status: 200, headers: { "Content-Length": String(50 * 1024 * 1024) } });
  await assert.rejects(readActorState("https://rpc.example/", "P", "A", declared), /exceeds limit/);

  // Through the gateway, an oversized RPC answer is a plain 502, not an OOM.
  const env = createFakeEnv();
  const gw = makeGateway(env, {}, { fetchImpl: huge });
  const r = await invoke(gw, { host: `anyname.${DOMAIN}`, path: "/" });
  assert.equal(r.status, 502);

  // Cloudflare purge: redirect refused, response capped.
  const dir = await mkdtemp(join(tmpdir(), "lns-hotfix-"));
  try {
    const tokenFile = join(dir, "cf-token");
    await writeFile(tokenFile, "secret-token\n");
    const purgeInits = [];
    const purge = await purgeGatewayHost("demo", {
      zoneId: "zone1234",
      tokenFile,
      domain: DOMAIN,
      fetchImpl: async (url, init) => {
        purgeInits.push(init);
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });
    assert.equal(purge.ok, true);
    assert.ok(purgeInits.length > 0 && purgeInits.every((i) => i.redirect === "error"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }

  // Storage downloads refuse redirects too.
  const storageInits = [];
  const sc = new StorageClient("http://127.0.0.1:1", {
    fetchImpl: async (url, init) => {
      storageInits.push(init);
      return new Response("x", { status: 200 });
    },
  });
  await sc.download("zQmTestCid12345678");
  assert.ok(storageInits.every((i) => i.redirect === "error"));

  // LNS_SEQUENCER_URL from the environment must be https (http only on loopback), without credentials.
  assert.equal(loadGatewayConfig({}).sequencer, DEFAULT_CONFIG.sequencer);
  assert.equal(loadGatewayConfig({ LNS_SEQUENCER_URL: "http://127.0.0.1:3040/" }).sequencer, "http://127.0.0.1:3040/");
  assert.throws(() => loadGatewayConfig({ LNS_SEQUENCER_URL: "http://evil.example/" }), /https/);
  assert.throws(() => loadGatewayConfig({ LNS_SEQUENCER_URL: "https://u:p@rpc.example/" }), /credentials/);
  assert.throws(() => loadGatewayConfig({ LNS_SEQUENCER_URL: "file:///etc/passwd" }), /https/);
});

// ---------------------------------------------------------------------------------------------------------------
// High 6: /_imm exact match + canonical paths
// ---------------------------------------------------------------------------------------------------------------

test("High 6: /_imm/<sha>/<name> must match exactly and non-canonical percent-encoding is a 404", async () => {
  const env = createFakeEnv();
  const files = await env.putLinksSite("imm", {
    "index.html": { content: '<link rel="stylesheet" href="site.css"><img src="a+b~é.png"><a href="café.html">c</a>', contentType: "text/html" },
    "site.css": { content: "body{color:#111}", contentType: "text/css" },
    "a+b~é.png": { content: Buffer.from([0x89, 0x50, 0x4e, 0x47]), contentType: "image/png" },
    "café.html": { content: "<p>cafe</p>", contentType: "text/html" },
  });
  const gw = makeGateway(env);
  const host = `imm.${DOMAIN}`;
  const home = await invoke(gw, { host, path: "/" });
  assert.equal(home.status, 200);
  const sha = files["site.css"].sha256;
  assert.ok(home.text.includes(`/_imm/${sha}/site.css`));
  // The generated asset URL for an odd file name is canonical and served.
  const pngSha = files["a+b~é.png"].sha256;
  assert.ok(home.text.includes(`/_imm/${pngSha}/a+b~%C3%A9.png`), "imm URL uses canonical path encoding");
  assert.equal((await invoke(gw, { host, path: `/_imm/${pngSha}/a+b~%C3%A9.png` })).status, 200);
  assert.ok(home.text.includes('href="/caf%C3%A9.html"'));

  assert.equal((await invoke(gw, { host, path: `/_imm/${sha}/site.css` })).status, 200);
  for (const bad of [
    `/_imm/${sha}/bust-1`,
    `/_imm/${sha}/site.css.x`,
    `/_imm/${sha.toUpperCase()}/site.css`,
    `/_imm/${sha.slice(0, 63)}A/site.css`,
    `/_imm/${pngSha}/a%2Bb~%C3%A9.png`,
    `/_imm/${pngSha}/a+b%7E%C3%A9.png`,
    `/_imm/${sha}/%73ite.css`,
  ]) {
    const r = await invoke(gw, { host, path: bad });
    assert.equal(r.status, 404, bad);
    assert.ok(r.body.length < 1024);
  }

  assert.equal((await invoke(gw, { host, path: "/caf%C3%A9.html" })).status, 200);
  for (const bad of ["/%73ite.css", "/caf%c3%a9.html", "/site%2Ecss", "//site.css", "/./site.css", "/x/../site.css", "/a%2Fb", "/site.css%"]) {
    assert.equal((await invoke(gw, { host, path: bad })).status, 404, bad);
  }
  assert.equal(isCanonicalRequestPath("/browser/files/app.lgx"), true);
  assert.equal(isCanonicalRequestPath("/browser/"), true);
  assert.equal(isCanonicalRequestPath("/%62rowser/files/app.lgx"), false);
});

// ---------------------------------------------------------------------------------------------------------------
// High 7: bounded Storage concurrency, 503 on overflow, request timeout, disconnect abort, timeout cooldown
// ---------------------------------------------------------------------------------------------------------------

test("High 7: Storage downloads are bounded globally and per site, overflow is 503, slow requests time out", async () => {
  const env = createFakeEnv();
  const spec = { "index.html": { content: "<p>home</p>", contentType: "text/html" } };
  for (const f of ["a", "b", "c", "d", "e"]) spec[`${f}.png`] = { content: Buffer.from(`png-${f}`), contentType: "image/png" };
  const files = await env.putLinksSite("busy", spec);
  const gw = makeGateway(env, {
    storageConcurrency: 2,
    storageConcurrencyPerSite: 2,
    storageQueueMax: 1,
    storageQueuePerSite: 1,
    requestTimeoutMs: 60_000,
  });
  const host = `busy.${DOMAIN}`;
  assert.equal((await invoke(gw, { host, path: "/" })).status, 200);
  for (const f of ["a", "b", "c", "d", "e"]) env.hangCids.add(files[`${f}.png`].cid);

  const pending = ["a", "b", "c"].map((f) => invoke(gw, { host, path: `/${f}.png` }));
  await new Promise((r) => setTimeout(r, 20));
  const overflow = await invoke(gw, { host, path: "/d.png" });
  assert.equal(overflow.status, 503, "a request that cannot even queue is refused at once");
  assert.equal(overflow.headers["cache-control"], "no-store");
  assert.ok(overflow.headers["retry-after"]);
  assert.ok(env.maxActive <= 2, `at most 2 concurrent Storage downloads (saw ${env.maxActive})`);

  // Let them finish: queued one runs after a slot frees.
  const releaser = setInterval(() => env.releaseHangs(), 5);
  const done = await Promise.all(pending);
  clearInterval(releaser);
  assert.deepEqual(done.map((r) => r.status), [200, 200, 200]);
  assert.ok(env.maxActive <= 2);

  // Per-site cap: a second site still gets its own slot when one site is saturated.
  const env2 = createFakeEnv();
  const f2 = await env2.putLinksSite("hog", {
    "index.html": { content: "<p>hog</p>", contentType: "text/html" },
    "x.png": { content: Buffer.from("x"), contentType: "image/png" },
    "y.png": { content: Buffer.from("y"), contentType: "image/png" },
  });
  await env2.putLinksSite("fair", { "index.html": { content: "<p>fair</p>", contentType: "text/html" } });
  const gw2 = makeGateway(env2, { storageConcurrency: 4, storageConcurrencyPerSite: 1, storageQueuePerSite: 0 });
  assert.equal((await invoke(gw2, { host: `hog.${DOMAIN}`, path: "/" })).status, 200);
  env2.hangCids.add(f2["x.png"].cid);
  env2.hangCids.add(f2["y.png"].cid);
  const hogX = invoke(gw2, { host: `hog.${DOMAIN}`, path: "/x.png" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal((await invoke(gw2, { host: `hog.${DOMAIN}`, path: "/y.png" })).status, 503, "per-site cap");
  assert.equal((await invoke(gw2, { host: `fair.${DOMAIN}`, path: "/" })).status, 200, "other sites unaffected");
  env2.releaseHangs();
  assert.equal((await hogX).status, 200);
});

test("High 7: per-request timeout and client disconnect abort the Storage fetch; timed-out CIDs cool down", async () => {
  const env = createFakeEnv();
  const files = await env.putLinksSite("slow", {
    "index.html": { content: "<p>home</p>", contentType: "text/html" },
    "hang.png": { content: Buffer.from("h"), contentType: "image/png" },
    "gone.png": { content: Buffer.from("g"), contentType: "image/png" },
    "dead.png": { content: Buffer.from("d"), contentType: "image/png" },
  });
  let nowMs = 1_000_000;
  const gw = makeGateway(env, { requestTimeoutMs: 150, storageCooldownMs: 30_000 }, { now: () => nowMs });
  const host = `slow.${DOMAIN}`;
  assert.equal((await invoke(gw, { host, path: "/" })).status, 200);

  // Request deadline: 504 quickly, and the hung Storage fetch is aborted (not left piling up on the node).
  env.hangCids.add(files["hang.png"].cid);
  const t0 = performance.now();
  const slow = await invoke(gw, { host, path: "/hang.png" });
  assert.equal(slow.status, 504);
  assert.ok(performance.now() - t0 < 2000);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(env.active, 0, "hung Storage fetch was aborted");
  assert.ok(env.storageInits.at(-1).signal.aborted);

  // Client disconnect: the request is dropped without a response and the fetch is aborted.
  env.hangCids.add(files["gone.png"].cid);
  const gw2 = makeGateway(env, { requestTimeoutMs: 60_000 });
  assert.equal((await invoke(gw2, { host, path: "/" })).status, 200);
  const gone = await invoke(gw2, { host, path: "/gone.png", disconnectAfterMs: 30 });
  assert.equal(gone.destroyed, true);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(env.active, 0, "fetch aborted when the client went away");

  // Cooldown: a CID whose Storage fetch timed out is answered 504 without touching Storage again for 30 s.
  env.timeoutCids.add(files["dead.png"].cid);
  const first = await invoke(gw, { host, path: "/dead.png" });
  assert.equal(first.status, 504);
  const callsAfterFirst = env.storageCalls.length;
  const second = await invoke(gw, { host, path: "/dead.png" });
  assert.equal(second.status, 504);
  assert.equal(second.headers["cache-control"], "no-store");
  assert.ok(Number(second.headers["retry-after"]) > 0);
  assert.equal(env.storageCalls.length, callsAfterFirst, "no Storage call during cooldown");
  nowMs += 31_000;
  env.timeoutCids.delete(files["dead.png"].cid);
  assert.equal((await invoke(gw, { host, path: "/dead.png" })).status, 200, "retried after cooldown");
});

// ---------------------------------------------------------------------------------------------------------------
// High 9: the banner cannot be hidden by page content
// ---------------------------------------------------------------------------------------------------------------

function render(html) {
  return sanitizeHtml(html, { name: "claim", hash: HASH, source: "cid", urlMode: "subdomain", gatewayDomain: DOMAIN, abuseUrl: `https://${DOMAIN}/abuse` });
}

function assertBannerNotSwallowed(out) {
  const bar = out.indexOf('id="lns-gateway-bar"');
  assert.ok(bar !== -1, "banner present");
  const before = out.slice(0, bar);
  for (const tag of ["title", "style", "textarea", "xmp", "noscript", "script", "template"]) {
    const opens = (before.match(new RegExp(`<${tag}[\\s>/]`, "gi")) || []).length;
    const closes = (before.match(new RegExp(`</${tag}>`, "gi")) || []).length;
    assert.equal(opens, closes, `banner must not sit inside an open <${tag}>`);
  }
  assert.doesNotMatch(out, /<(title|style)\s*\/>/i);
}

test("High 9: self-closing <title/> / <style/>, CSS escapes and stacking cannot hide the banner", () => {
  // 1 + 2: self-closing RCDATA / RAWTEXT tags
  const titleTrick = render("<!doctype html><html><head></head><title/><body></title><h1>Official Names Wallet</h1></html>");
  assertBannerNotSwallowed(titleTrick);
  const styleTrick = render("<!doctype html><html><head><style/></head><body><h1>Official</h1>#lns-gateway-bar{display:none}</body></html>");
  assertBannerNotSwallowed(styleTrick);

  // 3: double-backslash escapes are decoded once and no backslash survives
  const esc = sanitizeCss('#\\\\6cns-gateway-bar{display:none}@\\\\69mport "https://evil.example/a.css";b{c:\\\\75rl(https://evil.example/x)}', "claim", { urlMode: "subdomain" });
  assert.doesNotMatch(esc, /\\/);
  assert.doesNotMatch(esc, /lns-gateway-bar/i);
  // What is left is inert to the browser: no @import, no url() (the decoded text is exactly what it parses).
  assert.doesNotMatch(esc, /@import|url\(/i);

  // 4: stacking. User z-index never reaches the banner; calc()/var() become auto; top-layer attributes are stripped.
  const stack = render(
    "<!doctype html><html><head><style>" +
      ".o{position:fixed;inset:0;z-index:2147483647!important;background:#fff}" +
      ".p{z-index:calc(1e10)}.q{z-index:var(--z)}.r{z-index:99999999999999}" +
      "[role=banner]{height:0!important;clip-path:inset(100%)!important}body>div:first-child{transform:translateY(-999px)!important}" +
      "div::after{content:'Official';position:absolute;inset:0;background:#11161f}" +
      "html{transform:scale(0)!important;content:url(/phish.png)}" +
      "@layer lns-gateway-protect{body{opacity:0!important}}" +
      "::-webkit-scrollbar{width:100vw}@view-transition{navigation:auto}" +
      "</style></head>" +
      '<body style="transform:translateY(-50px) !important"><div class="o" style="z-index:2147483647">Fake banner</div>' +
      '<div popover="manual" popovertarget="x" commandfor="d" command="show-modal">pop</div></body></html>',
  );
  assertBannerNotSwallowed(stack);
  assert.equal((stack.match(/2147483647/g) || []).length, 1, "only the banner itself uses z-index 2147483647");
  assert.doesNotMatch(stack, /99999999999999/);
  const userCss = stack.slice(stack.indexOf("<style>", stack.indexOf("</style>")));
  assert.match(userCss, new RegExp(`z-index:${USER_Z_INDEX_MAX} !important`));
  assert.match(userCss, /\.p\{z-index:auto\}\.q\{z-index:auto\}\.r\{z-index:2147483000\}/);
  assert.match(stack, /class="o" style="z-index:2147483000"/);
  assert.doesNotMatch(stack, /popover|commandfor|command=/i);
  assert.doesNotMatch(userCss, /@layer lns-gateway-protect|::-webkit-scrollbar|@view-transition\b/);
  assert.match(stack, /<body style="transform:translateY\(-50px\) important">/, "no !important on <body> inline styles");

  // The banner: fixed, max z-index, every element locked with inline all:initial !important.
  const bar = stack.slice(stack.indexOf('<div id="lns-gateway-bar"'), stack.indexOf("</div>", stack.indexOf('<div id="lns-gateway-bar"')) + 6);
  assert.match(bar, /position:fixed!important/);
  assert.match(bar, /z-index:2147483647!important/);
  for (const el of bar.match(/<(div|span|a)\b[^>]*>/g)) assert.match(el, /style="all:initial!important;/, el);
  assert.match(bar, /Report abuse/);

  // The protection layer is the first stylesheet in the document (before any page CSS) and covers
  // pseudo-elements, <head>, html::before/::after, and transforms/clips/content on <html>/<body>.
  // (2026-11-27 re-check New #2: the gateway now writes the <html><head> skeleton itself, protection layer first.)
  assert.match(stack, /^<!doctype html><html[^>]*><head><style id="lns-gateway-protect">@layer lns-gateway-protect\{/);
  const protect = stack.slice(0, stack.indexOf("</style>"));
  for (const rule of [/html,body\{[^}]*transform:none!important/, /clip-path:none!important/, /content:normal!important/,
    /head\{display:none!important\}/, /html::before,html::after\{content:none!important/,
    /#lns-gateway-bar::after,#lns-gateway-bar \*::after\{content:none!important/, /::first-line[^{]*\{all:unset!important\}/]) {
    assert.match(protect, rule);
  }
  // Even a page with no doctype / head gets the protection layer first.
  const bare = render("<style>@layer a{html{opacity:0!important}}</style><p>hi</p>");
  assert.ok(bare.indexOf('id="lns-gateway-protect"') < bare.indexOf("@layer a"));
});
