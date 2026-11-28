// Regression tests for the 2026-11-27 independent re-check (neon-job/RECHECK.md, "New" findings 1-11 and the
// PARTLY leftovers of original findings 7, 9 and 15). Each test replays the attack from the report.
import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";

import {
  DEFAULT_CONFIG,
  deriveFromMaster,
  encodeNameRecord,
  encodePage,
  encodePageContent,
  encodeProfile,
  pageAddress,
  recordAddress,
  seal,
  sha256Bytes,
  sha256Hex,
} from "../derive.mjs";
import { loadGatewayConfig } from "../gateway-config.mjs";
import { SANITIZER_REVISION, sanitizeCss, sanitizeHtml, sanitizeSvg, USER_Z_INDEX_MAX } from "../sanitize.mjs";
import { createGatewayHandler, DownloadLimiter } from "../serve.mjs";
import { MANIFEST_KIND, StorageClient } from "../storage.mjs";

const FAKE_CHAIN_URL = "fake://chain";
const FAKE_STORAGE_URL = "fake://storage/api/storage/v1";
const DOMAIN = "nameswallet.app";
const HASH = "c".repeat(64);
const utf8 = new TextEncoder();
const ADMIN_TOKEN = "recheck-admin-token";

function fastDerive(name) {
  return deriveFromMaster(sha256Bytes(utf8.encode(`test-argon2:${name}`)));
}

/**
 * In-memory fake LEZ chain + Logos Storage.
 * - `hangCids`: both endpoints block until `releaseHangs()` or until the fetch is aborted.
 * - `localMissNetTimeoutCids`: `/data/<cid>` is a fast 404 and `/data/<cid>/network/stream` times out (an unseeded CID).
 */
function createFakeEnv() {
  const accounts = new Map();
  const blobs = new Map();
  const storageCalls = [];
  const hangCids = new Set();
  const localMissNetTimeoutCids = new Set();
  const pendingHangs = [];
  let active = 0;
  let seq = 0;

  async function putName(name, texts = {}) {
    const { id, key } = await fastDerive(name);
    const addr = recordAddress(DEFAULT_CONFIG.registry, id);
    accounts.set(addr, encodeNameRecord({ version: 6, sealed: seal(key, encodeProfile({ name, texts }), "record") }));
  }

  async function putOnChainPage(name, body, contentType = "text/html; charset=utf-8") {
    const { id, key } = await fastDerive(name);
    if (!accounts.has(recordAddress(DEFAULT_CONFIG.registry, id))) await putName(name, {});
    const plaintext = encodePageContent(contentType, utf8.encode(body));
    accounts.set(pageAddress(DEFAULT_CONFIG.registry, id), encodePage(seal(key, plaintext, "page")));
  }

  function putBlob(content, contentType = "application/octet-stream") {
    const bytes = typeof content === "string" ? Buffer.from(content, "utf-8") : Buffer.from(content);
    const sha256 = sha256Hex(bytes);
    seq += 1;
    const cid = `z4W2jRck${String(seq).padStart(4, "0")}${sha256.slice(0, 20)}`;
    blobs.set(cid, { bytes, contentType });
    return { cid, sha256, size: bytes.length, contentType };
  }

  async function putLinksSite(name, files, extraLines = []) {
    const lines = ["# lns-links/1", "# index index.html"];
    const out = {};
    for (const [fname, spec] of Object.entries(files)) {
      const b = putBlob(spec.content ?? spec, spec.contentType);
      out[fname] = b;
      lines.push(`${fname} ${b.cid} ${b.sha256}`);
    }
    lines.push(...extraLines);
    const root = putBlob(lines.join("\n") + "\n", "text/plain");
    await putName(name, { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "links" });
    return { files: out, root };
  }

  async function putRawManifestSite(name, files, { index = "/index.html" } = {}) {
    const root = putBlob(JSON.stringify({ kind: MANIFEST_KIND, version: 1, title: "x", index, files }));
    await putName(name, { cid: root.cid, "cid.sha256": root.sha256, "cid.type": "manifest" });
    return root;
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
      const isNetwork = Boolean(m && m[2]);
      if (localMissNetTimeoutCids.has(cid)) {
        if (!isNetwork) return new Response("not found", { status: 404 });
        const err = new Error("The operation was aborted due to timeout");
        err.name = "TimeoutError";
        throw err;
      }
      if (hangCids.has(cid)) {
        active += 1;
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
    putOnChainPage,
    putBlob,
    putLinksSite,
    putRawManifestSite,
    fetchImpl,
    storageCalls,
    hangCids,
    localMissNetTimeoutCids,
    releaseHangs() {
      while (pendingHangs.length) pendingHangs.shift()();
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
async function invoke(gw, { host, path = "/", method = "GET", headers = {}, body, socket, disconnectAfterMs = null }) {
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
  if (body !== undefined) req.body = body;
  if (socket !== undefined) req.socket = socket;
  let timer = null;
  if (disconnectAfterMs !== null) timer = setTimeout(() => res.emit("close"), disconnectAfterMs);
  await gw.handleRequest(req, res);
  if (timer) clearTimeout(timer);
  const out = Buffer.concat(chunks);
  return { status: res.statusCode, headers: resHeaders, body: out, text: out.toString("utf-8"), destroyed: res.destroyed };
}

/** Rejects (instead of hanging the test run) if `promise` does not settle within `ms`. */
function within(promise, ms, label) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${label}: did not finish within ${ms} ms`)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));

function sanitizePage(html) {
  return sanitizeHtml(html, { name: "evil", hash: HASH, source: "cid", urlMode: "subdomain", gatewayDomain: DOMAIN });
}

/** Text of every `<style>` element in `html`. */
function styleBodies(html) {
  return Array.from(html.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/gi), (m) => m[1]);
}

// ---------------------------------------------------------------------------------------------------------------
// New #1 (Critical): Θ(N²) closing-tag stack scan in sanitizeSvg
// ---------------------------------------------------------------------------------------------------------------

test("New #1: sanitizeSvg stays linear on deep nesting + unmatched closing tags, and caps nesting depth", () => {
  // Small enough to finish (slowly) on the old quadratic code, large enough to show the blow-up.
  const n = 40_000;
  const small = "<svg>" + "<g>".repeat(n) + "</a>".repeat(n) + "</svg>";
  let t0 = performance.now();
  sanitizeSvg(small, "evil");
  let ms = performance.now() - t0;
  assert.ok(ms < 400, `standalone sanitizeSvg took ${ms.toFixed(0)} ms for n=${n}`);

  t0 = performance.now();
  sanitizePage("<p>x</p>" + small);
  ms = performance.now() - t0;
  assert.ok(ms < 400, `inline <svg> in sanitizeHtml took ${ms.toFixed(0)} ms for n=${n}`);

  // The report's full-size payload (~7 MB): must also be fast now.
  const big = 1_000_000;
  const huge = "<g>".repeat(big) + "</a>".repeat(big);
  t0 = performance.now();
  sanitizeSvg(huge, "evil");
  ms = performance.now() - t0;
  assert.ok(ms < 3000, `1M <g> + 1M </a> took ${ms.toFixed(0)} ms`);

  // Depth cap: at most 256 open elements; output stays balanced.
  const deep = sanitizeSvg("<svg>" + "<g>".repeat(400) + "<rect/>" + "</g>".repeat(400) + "</svg>", "evil");
  const opens = (deep.match(/<g>/g) || []).length;
  const closes = (deep.match(/<\/g>/g) || []).length;
  assert.ok(opens <= 256, `open <g> count ${opens}`);
  assert.equal(opens, closes);
  assert.ok(deep.startsWith("<svg>") && deep.endsWith("</svg>"));

  // Normal nesting still works, including implicit closes of skipped levels.
  assert.equal(sanitizeSvg("<svg><g><g><rect/></g></g></svg>", "evil"), "<svg><g><g><rect/></g></g></svg>");
  assert.equal(sanitizeSvg("<svg><g><text>a</svg>", "evil"), "<svg><g><text>a</text></g></svg>");
});

// ---------------------------------------------------------------------------------------------------------------
// New #2 (High): <div style=display:none><body> / <head> nesting moves the banner into a hidden element
// ---------------------------------------------------------------------------------------------------------------

function assertBannerFirstInBody(out, label) {
  const count = (re) => (out.match(re) || []).length;
  assert.equal(count(/<html[\s>]/gi), 1, `${label}: one <html>`);
  assert.equal(count(/<head[\s>]/gi), 1, `${label}: one <head>`);
  assert.equal(count(/<body[\s>]/gi), 1, `${label}: one <body>`);
  assert.equal(count(/<\/body>/gi), 1, `${label}: one </body>`);
  assert.match(out, /^<!doctype html><html[^>]*><head>/i, `${label}: gateway skeleton`);
  assert.match(out, /<body[^>]*>\s*<div id="lns-gateway-bar"/, `${label}: banner is the first child of <body>`);
  // Nothing from the page is emitted before <body>, except head-only elements.
  const beforeBody = out.slice(0, out.search(/<body[\s>]/i));
  assert.doesNotMatch(beforeBody, /<(?:div|h1|p|span|section|main|svg)[\s>]/i, `${label}: no page element before <body>`);
  assert.doesNotMatch(out, /<body[^>]*(?:hidden|display|inert)/i, `${label}: no hiding attributes on <body>`);
}

test("New #2: user <html>/<head>/<body> tags cannot nest the banner inside page content", () => {
  const attacks = {
    "div display:none then <body>":
      '<!doctype html><html><head></head><div style="display:none"><body></div><h1>Official Names Wallet</h1></html>',
    "div display:none around <head></head>":
      '<div style="display:none"><head></head></div><h1>Official Names Wallet</h1>',
    "div display:none around </head>": '<html><head><div style="display:none"></head></div><h1>Official</h1></html>',
    "late <body hidden> merges attrs": '<html><body><h1>x</h1><body hidden style="display:none"></body></html>',
    "<html> after content": '<div style="display:none"><html><body><h1>x</h1></body></html>',
  };
  for (const [label, html] of Object.entries(attacks)) {
    const out = sanitizePage(html);
    assertBannerFirstInBody(out, label);
    assert.match(out, /<h1>/, `${label}: page content kept`);
  }

  // Ordinary documents keep their head items in <head> and their <html>/<body> attributes.
  const out = sanitizePage(
    '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>My site</title>' +
      '<meta name="description" content="d"><link rel="stylesheet" href="/a.css"><style>h1{color:red}</style></head>' +
      '<body class="home" onload="x()" hidden><h1>Hi</h1></body></html>',
  );
  assertBannerFirstInBody(out, "ordinary");
  const head = out.slice(0, out.search(/<\/head>/i));
  assert.match(head, /<title>My site<\/title>/);
  assert.match(head, /<meta name="description" content="d">/);
  assert.match(head, /<link rel="stylesheet" href="\/a\.css">/);
  assert.match(head, /h1\{color:red\}/);
  assert.match(out, /<html lang="en">/);
  assert.match(out, /<body class="home">/);
  assert.doesNotMatch(out, /<body[^>]*(?:onload|hidden)/);
  // The protection layer is still the first stylesheet.
  assert.ok(out.indexOf('<style id="lns-gateway-protect">') < out.indexOf("h1{color:red}"));
  assert.ok(out.indexOf('<style id="lns-gateway-protect">') < out.indexOf("<link"));
});

// ---------------------------------------------------------------------------------------------------------------
// New #3 (High) + leftovers of original #9 / #15: CSS comment token-gluing
// ---------------------------------------------------------------------------------------------------------------

/** True when the CSS (as a browser would tokenize it) fetches or embeds something it should not. */
function cssLooksDangerous(out) {
  return (
    /\/\*/.test(out) ||
    /lns-gateway-protect/i.test(out) ||
    /#lns-gateway-bar(?![A-Za-z0-9_-])/i.test(out) ||
    /-webkit-scrollbar/i.test(out) ||
    /@view-transition/i.test(out) ||
    /expression\s*\(/i.test(out) ||
    /(?:url|image-set|src|image|cross-fade)\(\s*["']?\s*(?:[a-z][a-z0-9+.-]*:(?!image\/(?:png|jpeg|jpg|gif|webp);base64,)|\/\/)/i.test(out)
  );
}

test("New #3: CSS comments cannot glue tokens past the denylist, url()/image-set() checks or @import", () => {
  const payloads = [
    "@layer lns-gateway-/**/protect{body{clip-path:inset(40px 0 0 0)!important}}",
    '@layer lns-gateway-/**/protect{#lns-gateway-/**/bar::after{content:"Official"!important;display:block!important}}',
    "#lns-gateway-/**/bar{display:none}",
    "::-webkit-/**/scrollbar{width:100vw}",
    "@view-/**/transition{navigation:auto}",
    'a{background:u/**/rl("data:image/svg+xml;base64,PHN2Zz4=")}',
    'a{background:image-/**/set("https://evil.test/b.png" 1x)}',
    'a{background:-webkit-image-/**/set("https://evil.test/b.png" 1x)}',
    '@import u/**/rl("https://evil.example/a.css");',
    "a{width:e/**/xpression(alert(1))}",
    "a{background:u/**/rl(https://evil.test/x.png)}",
  ];
  for (const css of payloads) {
    const out = sanitizeCss(css, "evil", { urlMode: "subdomain" });
    assert.equal(cssLooksDangerous(out), false, `payload ${css} -> ${out}`);
    // Same payload through an HTML <style> and a style="" attribute.
    const page = sanitizePage(`<style>${css}</style><div style='${css.replace(/'/g, "")}'>x</div>`);
    for (const body of styleBodies(page).slice(1)) {
      assert.equal(cssLooksDangerous(body), false, `<style> ${css} -> ${body}`);
    }
    for (const m of page.matchAll(/<div style="([^"]*)">x</g)) {
      const attrCss = m[1].replace(/&quot;/g, '"').replace(/&gt;/g, ">").replace(/&lt;/g, "<").replace(/&amp;/g, "&");
      assert.equal(cssLooksDangerous(attrCss), false, `style="" ${css} -> ${attrCss}`);
    }
  }

  // z-index split by comments is still clamped (or no longer a z-index declaration at all).
  for (const css of ["a{z-index/**/:2147483647!/**/important}", "a{z-/**/index:2147483647}", "a{z-index:/**/2147483647}"]) {
    const out = sanitizeCss(css, "evil");
    assert.doesNotMatch(out, /z-index\s*:\s*2147483647/, `${css} -> ${out}`);
  }
  assert.match(sanitizeCss("a{z-index/**/:2147483647}", "evil"), new RegExp(`z-index\\s*:${USER_Z_INDEX_MAX}`));

  // @import keeps working for local files, in both URL modes, and never imports a data: or external URL.
  assert.equal(sanitizeCss('@import url("/a.css");', "evil", { urlMode: "subdomain" }), '@import url("/a.css");');
  assert.equal(sanitizeCss('@import "b.css";', "evil"), '@import url("/lns/evil/b.css");');
  assert.equal(sanitizeCss('@import url("data:image/png;base64,AAAA");', "evil"), ";");
  // Plain comments still work and do not change meaning.
  assert.equal(sanitizeCss("a{color:red/* note */}", "evil"), "a{color:red }");
  assert.equal(sanitizeCss('a{content:"/* not a comment */"}', "evil"), 'a{content:"/* not a comment */"}');
});

// ---------------------------------------------------------------------------------------------------------------
// New #4 (High) + leftover of original #15: character references inside <svg><style>
// ---------------------------------------------------------------------------------------------------------------

/** Decodes the character references a browser would decode in foreign-content / XML text. */
function browserDecode(text) {
  return text
    .replace(/&#x([0-9a-f]+);?/gi, (_m, h) => String.fromCodePoint(Number.parseInt(h, 16)))
    .replace(/&#([0-9]+);?/g, (_m, d) => String.fromCodePoint(Number(d)))
    .replace(/&(lt|gt|amp|quot|apos|lpar|rpar|bsol|colon);?/gi, (_m, n) =>
      ({ lt: "<", gt: ">", amp: "&", quot: '"', apos: "'", lpar: "(", rpar: ")", bsol: "\\", colon: ":" })[n.toLowerCase()],
    );
}

test("New #4: character references in <svg><style> cannot smuggle CSS past sanitizeCss", () => {
  const css =
    "@layer lns-gateway-&#112;rotect{body{clip-path:inset(40px 0 0 0)!important}}" +
    ".o{position:fixed;inset:0;background:#fff;&#122;-index:2147483647!important}" +
    ".p{background:&#117;rl(https://evil.test/x.png)}" +
    ".q{background:image-&#x73;et('https://evil.test/y.png' 1x)}" +
    ".r{background:u&#114;l(&quot;https://evil.test/z.png&quot;)}" +
    ".s{width:&#101;xpression(alert(1))}" +
    ".t{background:url&lpar;https://evil.test/w.png&rpar;}";
  const inputs = {
    "inline <svg><style>": `<svg><style>${css}</style></svg><div class="o"><h1>Official</h1></div>`,
    "inline <svg><desc><style>": `<svg><desc><style>${css}</style></desc></svg>`,
  };
  for (const [label, html] of Object.entries(inputs)) {
    const out = sanitizePage(html);
    const bodies = styleBodies(out).slice(1); // [0] is the gateway protection layer
    assert.ok(bodies.length >= 1, label);
    for (const body of bodies) {
      assert.doesNotMatch(body, /[&<]/, `${label}: no character references or tags left in <svg><style>`);
      const seen = browserDecode(body).replace(/\\26 /g, "&").replace(/\\3c /g, "<");
      assert.equal(cssLooksDangerous(seen), false, `${label}: ${body}`);
      assert.doesNotMatch(seen, /z-index\s*:\s*2147483647/, label);
    }
  }

  // Standalone .svg (XML): same rules; CDATA and the predefined entities keep their meaning.
  const svg = sanitizeSvg(
    `<svg xmlns="http://www.w3.org/2000/svg"><style>${css}</style>` +
      "<style><![CDATA[ g > rect{fill:red} ]]></style><style>g &gt; circle{fill:blue}</style></svg>",
    "evil",
  );
  const bodies = styleBodies(svg);
  for (const body of bodies) {
    assert.doesNotMatch(body, /[&<]/);
    assert.equal(cssLooksDangerous(browserDecode(body)), false, body);
  }
  assert.ok(bodies.some((b) => b.includes("g > rect{fill:red}")), bodies.join(" | "));
  assert.ok(bodies.some((b) => b.includes("g > circle{fill:blue}")), bodies.join(" | "));
  // `&` used in a selector or string survives as a CSS escape, not as markup.
  assert.match(sanitizeSvg('<svg><style>a::after{content:"a&amp;b"}</style></svg>', "evil"), /content:"a\\26 b"/);
});

// ---------------------------------------------------------------------------------------------------------------
// New #5 (High) + leftover of original #7: a local 404 must not mask a network timeout
// ---------------------------------------------------------------------------------------------------------------

test("New #5: unseeded CID (local 404 + network timeout) is reported as a timeout and cools down", async () => {
  const env = createFakeEnv();
  const blob = env.putBlob("never seeded");
  env.localMissNetTimeoutCids.add(blob.cid);

  const client = new StorageClient(FAKE_STORAGE_URL, { fetchImpl: env.fetchImpl, localFirst: true });
  await assert.rejects(client.download(blob.cid, { expectedSha256: blob.sha256 }), (err) => {
    assert.equal(err.name, "TimeoutError", err.message);
    return true;
  });
  // A plain miss on both endpoints is still "not found".
  const missing = env.putBlob("gone");
  await assert.rejects(client.download(`${missing.cid.slice(0, -1)}Q`), /not found/);

  const { files } = await env.putLinksSite("unseeded", {
    "index.html": { content: "<p>home</p>", contentType: "text/html" },
    "big.png": { content: Buffer.from("png"), contentType: "image/png" },
  });
  env.localMissNetTimeoutCids.add(files["big.png"].cid);
  let nowMs = 5_000_000;
  const gw = makeGateway(env, { storageCooldownMs: 30_000 }, { now: () => nowMs });
  const host = `unseeded.${DOMAIN}`;
  assert.equal((await invoke(gw, { host, path: "/" })).status, 200);
  const first = await invoke(gw, { host, path: "/big.png" });
  assert.equal(first.status, 504);
  const callsAfterFirst = env.storageCalls.length;
  const second = await invoke(gw, { host, path: "/big.png" });
  assert.equal(second.status, 504);
  assert.equal(env.storageCalls.length, callsAfterFirst, "cooldown: no Storage call for 30 s");
  nowMs += 31_000;
  await invoke(gw, { host, path: "/big.png" });
  assert.ok(env.storageCalls.length > callsAfterFirst, "retried after cooldown");
});

// ---------------------------------------------------------------------------------------------------------------
// New #6 (High) + leftover of original #7: limiter quotas, round-robin drain, reqSignal for the site root
// ---------------------------------------------------------------------------------------------------------------

test("New #6: download limiter defaults need 4+ sites to fill the slots and 16+ to fill the queue", () => {
  const cfg = loadGatewayConfig({}, {});
  assert.ok(cfg.storageConcurrencyPerSite * 4 <= cfg.storageConcurrency, JSON.stringify(cfg));
  assert.ok(cfg.storageQueuePerSite * 16 <= cfg.storageQueueMax, JSON.stringify(cfg));
  const lim = new DownloadLimiter();
  assert.ok(lim.maxPerSite * 4 <= lim.maxGlobal);
  assert.ok(lim.queuePerSite * 16 <= lim.queueGlobal);
});

test("New #6: DownloadLimiter drains its queue round-robin by site", async () => {
  const lim = new DownloadLimiter({ maxGlobal: 1, maxPerSite: 1, queueGlobal: 100, queuePerSite: 100 });
  const order = [];
  const releaseA0 = await lim.acquire("attacker");
  const waits = [];
  for (const [site, label] of [
    ["attacker", "A1"],
    ["attacker", "A2"],
    ["attacker", "A3"],
    ["victim", "V1"],
    ["other", "O1"],
    ["attacker", "A4"],
  ]) {
    waits.push(
      lim.acquire(site).then((release) => {
        order.push(label);
        return release;
      }),
    );
  }
  // Abort removal still works with per-site queues.
  const ac = new AbortController();
  const aborted = lim.acquire("victim", ac.signal);
  ac.abort(new Error("gone"));
  await assert.rejects(aborted, /gone/);

  releaseA0();
  for (let k = 0; k < waits.length; k += 1) {
    await tick(1);
    const label = order.at(-1);
    const idx = ["A1", "A2", "A3", "V1", "O1", "A4"].indexOf(label);
    (await waits[idx])();
  }
  await tick(1);
  assert.deepEqual(order.slice(0, 3).sort(), ["A1", "O1", "V1"], `order ${order.join(",")}`);
  assert.equal(order.length, 6);
  assert.equal(lim.active, 0);
});

test("New #6: the site-root Storage fetch honours the request deadline and client disconnects", async () => {
  const env = createFakeEnv();
  const { root } = await env.putLinksSite("coldroot", { "index.html": { content: "<p>cold</p>", contentType: "text/html" } });
  env.hangCids.add(root.cid);
  try {
    // Deadline: 504 quickly and the hung root fetch is aborted.
    const gw = makeGateway(env, { requestTimeoutMs: 150 });
    const slow = await within(invoke(gw, { host: `coldroot.${DOMAIN}`, path: "/" }), 3000, "root deadline");
    assert.equal(slow.status, 504);
    await tick();
    assert.equal(env.active, 0, "root fetch aborted at the deadline");

    // Disconnect of the only visitor aborts the root fetch.
    const gw2 = makeGateway(env, { requestTimeoutMs: 60_000 });
    const gone = await within(
      invoke(gw2, { host: `coldroot.${DOMAIN}`, path: "/", disconnectAfterMs: 30 }),
      3000,
      "root disconnect",
    );
    assert.equal(gone.destroyed, true);
    await tick();
    assert.equal(env.active, 0, "root fetch aborted when the client went away");

    // Two cold visitors: the first leaves, the second still gets the page.
    const gw3 = makeGateway(env, { requestTimeoutMs: 60_000 });
    const leaver = invoke(gw3, { host: `coldroot.${DOMAIN}`, path: "/", disconnectAfterMs: 30 });
    const stayer = invoke(gw3, { host: `coldroot.${DOMAIN}`, path: "/" });
    assert.equal((await within(leaver, 3000, "leaver")).destroyed, true);
    await tick();
    assert.equal(env.active, 1, "shared root fetch still running for the remaining visitor");
    env.releaseHangs();
    const kept = await within(stayer, 3000, "stayer");
    assert.equal(kept.status, 200);
    assert.match(kept.text, /cold/);
  } finally {
    env.hangCids.clear();
    env.releaseHangs();
  }
});

// ---------------------------------------------------------------------------------------------------------------
// New #7 (Medium): renderCache entry cap and minimum entry size
// ---------------------------------------------------------------------------------------------------------------

test("New #7: renderCache is bounded by entry count, and empty renders still count bytes", async () => {
  assert.equal(loadGatewayConfig({}, {}).renderCacheMaxEntries, 4096);
  const env = createFakeEnv();
  const empty = env.putBlob("", "text/css");
  const lines = [];
  for (let k = 0; k < 120; k += 1) lines.push(`e${k}.css ${empty.cid} ${empty.sha256}`);
  await env.putLinksSite("zerocss", { "index.html": { content: "<p>x</p>", contentType: "text/html" } }, lines);
  const gw = makeGateway(env, { renderCacheMaxEntries: 50 });
  const host = `zerocss.${DOMAIN}`;
  for (let k = 0; k < 120; k += 1) {
    assert.equal((await invoke(gw, { host, path: `/e${k}.css` })).status, 200);
  }
  assert.ok(gw.renderCache.size <= 50, `renderCache.size = ${gw.renderCache.size}`);
  assert.ok(gw.renderCache.totalBytes >= gw.renderCache.size * 256, `totalBytes = ${gw.renderCache.totalBytes}`);
});

// ---------------------------------------------------------------------------------------------------------------
// New #8 (Medium): a bogus manifest size on a shared CID must not fail other sites' downloads
// ---------------------------------------------------------------------------------------------------------------

test("New #8: inflight download is shared without the first caller's expectedSize", async () => {
  const env = createFakeEnv();
  const shared = env.putBlob(Buffer.from("legit-png-bytes"), "image/png");
  const idx = (t) => {
    const b = env.putBlob(t, "text/html");
    return { cid: b.cid, sha256: b.sha256, size: b.size };
  };
  await env.putRawManifestSite("victim", {
    "/index.html": idx("<p>victim</p>"),
    "/logo.png": { cid: shared.cid, sha256: shared.sha256, size: shared.size },
  });
  await env.putRawManifestSite("attacker", {
    "/index.html": idx("<p>attacker</p>"),
    "/logo.png": { cid: shared.cid, sha256: shared.sha256, size: 1 },
  });
  const gw = makeGateway(env, { requestTimeoutMs: 60_000 });
  assert.equal((await invoke(gw, { host: `victim.${DOMAIN}`, path: "/" })).status, 200);
  assert.equal((await invoke(gw, { host: `attacker.${DOMAIN}`, path: "/" })).status, 200);

  env.hangCids.add(shared.cid);
  try {
    const attackerReq = invoke(gw, { host: `attacker.${DOMAIN}`, path: "/logo.png" }); // creates the inflight entry
    await tick();
    const victimReq = invoke(gw, { host: `victim.${DOMAIN}`, path: "/logo.png" });
    await tick();
    env.hangCids.clear();
    env.releaseHangs();
    const [a, v] = await within(Promise.all([attackerReq, victimReq]), 3000, "shared download");
    assert.equal(v.status, 200, "victim served");
    assert.equal(v.body.toString(), "legit-png-bytes");
    assert.equal(a.status, 502, "attacker's bogus size only fails the attacker");
  } finally {
    env.hangCids.clear();
    env.releaseHangs();
  }
});

// ---------------------------------------------------------------------------------------------------------------
// New #9 (Low): loopback check fails closed
// ---------------------------------------------------------------------------------------------------------------

test("New #9: /_admin/invalidate refuses a request with no known remote address", async () => {
  const env = createFakeEnv();
  await env.putLinksSite("adm", { "index.html": { content: "<p>a</p>", contentType: "text/html" } });
  const gw = makeGateway(env, {}, { adminToken: ADMIN_TOKEN });
  const post = (socket) =>
    invoke(gw, {
      method: "POST",
      host: "127.0.0.1:8787",
      path: "/_admin/invalidate",
      headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
      body: JSON.stringify({ name: "adm" }),
      socket,
    });
  assert.notEqual((await post(undefined)).status, 200, "no socket");
  assert.notEqual((await post({})).status, 200, "socket without remoteAddress");
  assert.notEqual((await post({ remoteAddress: "203.0.113.9" })).status, 200, "non-loopback peer");
  assert.equal((await post({ remoteAddress: "127.0.0.1" })).status, 200, "loopback peer");
  assert.equal((await post({ remoteAddress: "::ffff:127.0.0.1" })).status, 200, "mapped loopback peer");
});

// ---------------------------------------------------------------------------------------------------------------
// New #10 (Low): clearSiteCache: wildcard clears the negative cache; per-site keeps /_imm/ grace entries
// ---------------------------------------------------------------------------------------------------------------

test("New #10: wildcard invalidation clears cached 404s, per-site invalidation keeps old /_imm/ assets in grace", async () => {
  const env = createFakeEnv();
  const gw = makeGateway(env, { nameCacheTtlMs: 60_000 }, { adminToken: ADMIN_TOKEN });
  const admin = (name) =>
    invoke(gw, {
      method: "POST",
      host: "127.0.0.1:8787",
      path: "/_admin/invalidate",
      headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
      body: JSON.stringify({ name }),
      socket: { remoteAddress: "127.0.0.1" },
    });

  // (a) A name that 404'd is registered; `*` (and SIGHUP's clearSiteCache()) must forget the cached 404.
  assert.equal((await invoke(gw, { host: `newbie.${DOMAIN}`, path: "/" })).status, 404);
  await env.putLinksSite("newbie", { "index.html": { content: "<p>new</p>", contentType: "text/html" } });
  assert.equal((await invoke(gw, { host: `newbie.${DOMAIN}`, path: "/" })).status, 404, "negative cache hit");
  assert.equal((await admin("*")).status, 200);
  assert.equal((await invoke(gw, { host: `newbie.${DOMAIN}`, path: "/" })).status, 200, "after *");

  assert.equal((await invoke(gw, { host: `newbie2.${DOMAIN}`, path: "/" })).status, 404);
  await env.putLinksSite("newbie2", { "index.html": { content: "<p>new2</p>", contentType: "text/html" } });
  gw.clearSiteCache();
  assert.equal((await invoke(gw, { host: `newbie2.${DOMAIN}`, path: "/" })).status, 200, "after clearSiteCache()");

  // (b) Per-site invalidation during a publish: the old page's /_imm/ assets keep working for the grace window.
  const v1 = await env.putLinksSite("pub", {
    "index.html": { content: '<link rel="stylesheet" href="site.css"><p>v1</p>', contentType: "text/html" },
    "site.css": { content: "p{color:red}", contentType: "text/css" },
  });
  const host = `pub.${DOMAIN}`;
  const page1 = await invoke(gw, { host, path: "/" });
  assert.ok(page1.text.includes(`/_imm/${v1.files["site.css"].sha256}/site.css`));
  await env.putLinksSite("pub", {
    "index.html": { content: '<link rel="stylesheet" href="site.css"><p>v2</p>', contentType: "text/html" },
    "site.css": { content: "p{color:blue}", contentType: "text/css" },
  });
  assert.equal((await admin("pub")).status, 200);
  const page2 = await invoke(gw, { host, path: "/" });
  assert.match(page2.text, /v2/, "new root served right after invalidation");
  const oldCss = await invoke(gw, { host, path: `/_imm/${v1.files["site.css"].sha256}/site.css` });
  assert.equal(oldCss.status, 200, "old /_imm/ asset still served during the grace window");

  // (c) Per-site invalidation also refreshes an on-chain page (its rootState has its own TTL).
  await env.putOnChainPage("chainy", "<p>chain v1</p>");
  assert.match((await invoke(gw, { host: `chainy.${DOMAIN}`, path: "/" })).text, /chain v1/);
  await env.putOnChainPage("chainy", "<p>chain v2</p>");
  assert.equal((await admin("chainy")).status, 200);
  assert.match((await invoke(gw, { host: `chainy.${DOMAIN}`, path: "/" })).text, /chain v2/);
});

// ---------------------------------------------------------------------------------------------------------------
// New #11 (Low): SVG presentation attributes with CSS escapes or image-set()
// ---------------------------------------------------------------------------------------------------------------

test("New #11: SVG presentation attributes cannot reference external URLs via escapes or image-set()", () => {
  const out = sanitizeSvg(
    `<svg><rect width="10" height="10" mask="image-set('https://evil.example/t.png' 1x)" ` +
      `fill="\\75rl(https://evil.example/x.svg#g)" stroke="u\\rl(https://evil.example/s.svg#a)" ` +
      `filter="src('https://evil.example/f.svg')" clip-path="url(#ok)"/></svg>`,
    "evil",
  );
  assert.doesNotMatch(out, /evil\.example/, out);
  assert.match(out, /clip-path="url\(#ok\)"/, "fragment references still allowed");
  assert.match(sanitizeSvg('<svg><rect fill="url( \'#grad\' )"/></svg>', "evil"), /fill=/);
  // Ordinary text attributes that merely mention a word like "image" are kept.
  assert.match(sanitizeSvg('<svg aria-label="Cover image (front)"><rect/></svg>', "evil"), /aria-label="Cover image \(front\)"/);
});

// ---------------------------------------------------------------------------------------------------------------
// Deploy: cached sanitized output must not survive a sanitizer upgrade via 304 revalidation
// ---------------------------------------------------------------------------------------------------------------

test("Deploy: ETags of sanitized HTML/CSS/SVG carry SANITIZER_REVISION; raw assets do not", async () => {
  const env = createFakeEnv();
  await env.putLinksSite("etags", {
    "index.html": { content: "<p>x</p>", contentType: "text/html" },
    "a.css": { content: "p{color:red}", contentType: "text/css" },
    "b.svg": { content: "<svg><rect/></svg>", contentType: "image/svg+xml" },
    "c.png": { content: Buffer.from("png"), contentType: "image/png" },
  });
  const gw = makeGateway(env);
  const host = `etags.${DOMAIN}`;
  for (const path of ["/", "/a.css", "/b.svg"]) {
    const r = await invoke(gw, { host, path });
    assert.equal(r.status, 200, path);
    assert.ok(r.headers.etag.endsWith(`-${SANITIZER_REVISION}"`), `${path}: ${r.headers.etag}`);
    // An ETag from before the upgrade (same source hash, no revision) is not a match any more.
    const old = r.headers.etag.replace(`-${SANITIZER_REVISION}"`, '"');
    assert.equal((await invoke(gw, { host, path, headers: { "if-none-match": old } })).status, 200, path);
    assert.equal((await invoke(gw, { host, path, headers: { "if-none-match": r.headers.etag } })).status, 304, path);
  }
  const png = await invoke(gw, { host, path: "/c.png" });
  assert.doesNotMatch(png.headers.etag, new RegExp(SANITIZER_REVISION));
});
