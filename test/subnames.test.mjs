// Subname support tests for the LNS v8 HTTPS subdomain gateway (`blog--alice.<GATEWAY_DOMAIN>`, e.g. `blog--alice.nameswallet.app`).
// Run with: node --test test/subnames.test.mjs

import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  DEFAULT_CONFIG,
  encodeNameRecord,
  encodePage,
  encodePageContent,
  encodeProfile,
  encodeSubnameRecord,
  gatewaySubdomainToName,
  isValidLabel,
  isValidName,
  nameToGatewaySubdomain,
  recordAddress,
  seal,
  sha256Hex,
  splitSubname,
  subnamePageAddress,
  subnameRecordAddress,
  tieredId,
  priceTierForLen,
} from "../derive.mjs";
import { buildPurgeUrls } from "../purge.mjs";
import { parseGatewayHost } from "../reserved.mjs";
import { rewriteHref } from "../sanitize.mjs";
import { createGatewayHandler } from "../serve.mjs";

const RPC_URL = "https://rpc.example.test/";
const PROGRAM = DEFAULT_CONFIG.registry;
const DOMAIN = "lnsweb.online";
const NOW = 1_750_000_000_000;
const EXPIRES = NOW + 365 * 86_400_000;
const GRACE_MS = 30 * 86_400_000;

function fakeDerived(name) {
  const hash = (tag) => {
    const out = new Uint8Array(32);
    const str = `${tag}:${name}`;
    for (let i = 0; i < str.length; i += 1) out[i % 32] = (out[i % 32] + str.charCodeAt(i) * (i + 7)) & 0xff;
    return out;
  };
  const id = hash("id");
  const key = hash("key");
  const sub = splitSubname(name);
  if (sub === null) {
    return { id, key, slotId: tieredId(id, priceTierForLen(name.length)) };
  }
  const parentBase = fakeDerived(sub.parent);
  return { id, key, parentSlotId: parentBase.slotId };
}

function makeRpcFetch(accounts) {
  return async (_url, { body }) => {
    const { id, params } = JSON.parse(body);
    const { account_id: acc, program_account_id: prog } = params[0];
    const state = accounts[acc];
    if (!state) return Response.json({ jsonrpc: "2.0", id, result: null });
    return Response.json({ jsonrpc: "2.0", id, result: { nonce: 0, data: { actor_states: { [prog]: [...state] } } } });
  };
}

async function runGatewayRequest(gateway, host, path = "/") {
  let statusCode = 0;
  const headers = {};
  let body = Buffer.alloc(0);
  const req = {
    method: "GET",
    url: path,
    headers: { host },
    socket: { remoteAddress: "203.0.113.10" },
  };
  const res = {
    headersSent: false,
    set statusCode(code) { statusCode = code; },
    get statusCode() { return statusCode; },
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    end(chunk) {
      this.headersSent = true;
      if (chunk) body = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    },
  };
  await gateway.handleRequest(req, res);
  return { statusCode, headers, body: body.toString("utf-8") };
}

test("subname host parsing maps blog--alice.lnsweb.online -> blog.alice and enforces -- & length bounds", () => {
  // Valid subname even though `blog` is in PHISHING_LURE_LABELS for top-level names
  const ok = parseGatewayHost(`blog--alice.${DOMAIN}`, DOMAIN);
  assert.equal(ok.ok, true);
  assert.equal(ok.name, "blog.alice");
  assert.equal(ok.isSubname, true);
  assert.equal(ok.label, "blog");
  assert.equal(ok.parent, "alice");

  // Top-level `blog` is still reserved
  assert.deepEqual(parseGatewayHost(`blog.${DOMAIN}`, DOMAIN), { ok: false, status: 404, reason: "reserved" });
  // Subname under a reserved parent (`admin`, `lez`) is refused
  assert.deepEqual(parseGatewayHost(`blog--admin.${DOMAIN}`, DOMAIN), { ok: false, status: 404, reason: "reserved" });
  assert.deepEqual(parseGatewayHost(`blog--lez.${DOMAIN}`, DOMAIN), { ok: false, status: 404, reason: "reserved" });

  // Multiple `--` or triple dash refused
  assert.equal(parseGatewayHost(`a--b--c.${DOMAIN}`, DOMAIN).ok, false);
  assert.equal(parseGatewayHost(`a---b.${DOMAIN}`, DOMAIN).ok, false);
  assert.equal(parseGatewayHost(`--alice.${DOMAIN}`, DOMAIN).ok, false);
  assert.equal(parseGatewayHost(`blog--.${DOMAIN}`, DOMAIN).ok, false);

  // Punycode still refused
  assert.deepEqual(parseGatewayHost(`xn--alice.${DOMAIN}`, DOMAIN), { ok: false, status: 404, reason: "punycode" });

  // Multi-level dots refused
  assert.deepEqual(parseGatewayHost(`blog.alice.${DOMAIN}`, DOMAIN), { ok: false, status: 404, reason: "multi_level" });

  // 62-char subname (`a*30.b*31`) -> 63-char DNS label (`a*30--b*31`) is allowed; 63-char subname (`a*31.b*31`) is rejected
  const maxSub = `${"a".repeat(30)}.${"b".repeat(31)}`;
  assert.equal(maxSub.length, 62);
  assert.equal(isValidName(maxSub), true);
  const maxHost = nameToGatewaySubdomain(maxSub);
  assert.equal(maxHost.length, 63);
  assert.equal(parseGatewayHost(`${maxHost}.${DOMAIN}`, DOMAIN).name, maxSub);

  const tooLongSub = `${"a".repeat(31)}.${"b".repeat(31)}`;
  assert.equal(isValidName(tooLongSub), false);
  assert.equal(gatewaySubdomainToName(`${"a".repeat(31)}--${"b".repeat(31)}`), null);

  // `--` banned inside labels
  assert.equal(isValidLabel("a--b"), false);
  assert.equal(isValidName("a--b"), false);
});

test("sanitizer and cache purge rewrite subname links using --", () => {
  assert.equal(
    rewriteHref("lns://blog.alice/posts/1#top", "alice", { urlMode: "subdomain", gatewayDomain: DOMAIN }),
    `https://blog--alice.${DOMAIN}/posts/1#top`,
  );
  assert.equal(
    rewriteHref("lns://blog.alice/about", "blog.alice", { urlMode: "subdomain", gatewayDomain: DOMAIN }),
    "/about",
  );
  assert.deepEqual(
    buildPurgeUrls("blog.alice", DOMAIN, ["/index.html"]),
    [`https://blog--alice.${DOMAIN}/`, `https://blog--alice.${DOMAIN}/index.html`],
  );
});

test("gateway serves permanent & revocable subnames, keeps identical no-site 404 for dead/off/missing, and serves discover=off", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-gw-sub-"));
  try {
    const blocklistPath = join(workDir, "blocklist.json");
    await writeFile(blocklistPath, JSON.stringify({ names: ["blockedparent"], roots: [], blobs: [] }));

    const alice = fakeDerived("alice");
    const permSub = fakeDerived("perm.alice");
    const revSub = fakeDerived("blog.alice");
    const staleRevSub = fakeDerived("old.alice");
    const offSub = fakeDerived("hidden.alice");
    const noSiteSub = fakeDerived("empty.alice");
    const discoverOffSub = fakeDerived("unlisted.alice");
    const blockedChild = fakeDerived("sub.blockedparent");

    const gen = new Uint8Array(32).fill(0x42);
    const oldGen = new Uint8Array(32).fill(0x11);

    const makeSubPage = (derived, html) =>
      encodePage(seal(derived.key, encodePageContent("text/html", Buffer.from(html, "utf-8")), "page"), 8);
    const makeSubRec = (derived, name, kind, texts = {}) =>
      encodeSubnameRecord({
        version: 8,
        kind,
        sealed: seal(derived.key, encodeProfile({ name, texts }), "record"),
      });

    const accounts = {
      [recordAddress(PROGRAM, alice.slotId)]: encodeNameRecord({
        version: 8,
        expires: EXPIRES,
        sealed: seal(alice.key, encodeProfile({ name: "alice" }), "record"),
        generation: gen,
      }),
      // Permanent subname with on-chain HTML page
      [subnameRecordAddress(PROGRAM, alice.slotId, permSub.id)]: makeSubRec(permSub, "perm.alice", { type: "permanent" }),
      [subnamePageAddress(PROGRAM, alice.slotId, permSub.id)]: makeSubPage(permSub, "<h1>Permanent subname</h1>"),
      // Active revocable subname matching parent's generation
      [subnameRecordAddress(PROGRAM, alice.slotId, revSub.id)]: makeSubRec(revSub, "blog.alice", { type: "revocable", parentGeneration: gen }),
      [subnamePageAddress(PROGRAM, alice.slotId, revSub.id)]: makeSubPage(revSub, "<h1>Alice blog</h1>"),
      // Detached revocable subname (parent generation rotated)
      [subnameRecordAddress(PROGRAM, alice.slotId, staleRevSub.id)]: makeSubRec(staleRevSub, "old.alice", { type: "revocable", parentGeneration: oldGen }),
      [subnamePageAddress(PROGRAM, alice.slotId, staleRevSub.id)]: makeSubPage(staleRevSub, "<h1>Should not show</h1>"),
      // Subname with gateway=off
      [subnameRecordAddress(PROGRAM, alice.slotId, offSub.id)]: makeSubRec(offSub, "hidden.alice", { type: "permanent" }, { gateway: "off" }),
      [subnamePageAddress(PROGRAM, alice.slotId, offSub.id)]: makeSubPage(offSub, "<h1>Hidden</h1>"),
      // Registered subname with no site
      [subnameRecordAddress(PROGRAM, alice.slotId, noSiteSub.id)]: makeSubRec(noSiteSub, "empty.alice", { type: "permanent" }),
      // Subname with discover=off MUST still serve normally on the gateway!
      [subnameRecordAddress(PROGRAM, alice.slotId, discoverOffSub.id)]: makeSubRec(discoverOffSub, "unlisted.alice", { type: "permanent" }, { discover: "off" }),
      [subnamePageAddress(PROGRAM, alice.slotId, discoverOffSub.id)]: makeSubPage(discoverOffSub, "<h1>Unlisted but live</h1>"),
      // Subname under a blocklisted parent
      [subnameRecordAddress(PROGRAM, blockedChild.parentSlotId, blockedChild.id)]: makeSubRec(blockedChild, "sub.blockedparent", { type: "permanent" }),
      [subnamePageAddress(PROGRAM, blockedChild.parentSlotId, blockedChild.id)]: makeSubPage(blockedChild, "<h1>Blocked</h1>"),
    };

    let clock = NOW;
    const gateway = createGatewayHandler({
      configOverrides: {
        domain: DOMAIN,
        sequencer: RPC_URL,
        registry: PROGRAM,
        storageApi: "http://127.0.0.1:1/api/storage/v1",
        blocklistPath,
        knownNamesPath: "",
        nameCacheTtlMs: 0,
      },
      fetchImpl: makeRpcFetch(accounts),
      deriveFn: async (name) => fakeDerived(name),
      now: () => clock,
    });
    await gateway.ensureInitialized();

    // 1. Permanent subname serves 200 with zero JS (CSP script-src 'none')
    const rPerm = await runGatewayRequest(gateway, `perm--alice.${DOMAIN}`);
    assert.equal(rPerm.statusCode, 200);
    assert.match(rPerm.body, /Permanent subname/);
    assert.match(rPerm.headers["content-security-policy"], /script-src 'none'/);

    // 2. Active revocable subname serves 200
    const rRev = await runGatewayRequest(gateway, `blog--alice.${DOMAIN}`);
    assert.equal(rRev.statusCode, 200);
    assert.match(rRev.body, /Alice blog/);

    // 3. discover=off subname serves normally on the gateway
    const rDiscoverOff = await runGatewayRequest(gateway, `unlisted--alice.${DOMAIN}`);
    assert.equal(rDiscoverOff.statusCode, 200);
    assert.match(rDiscoverOff.body, /Unlisted but live/);

    // 4. All no-site cases return the EXACT identical 404 body ("There's no site here.")
    const rMissing = await runGatewayRequest(gateway, `nope--alice.${DOMAIN}`);
    const rStale = await runGatewayRequest(gateway, `old--alice.${DOMAIN}`);
    const rOff = await runGatewayRequest(gateway, `hidden--alice.${DOMAIN}`);
    const rEmpty = await runGatewayRequest(gateway, `empty--alice.${DOMAIN}`);
    // ...and the same page a missing top-level name gets, so a subname host reveals nothing more.
    const rTopMissing = await runGatewayRequest(gateway, `nobodyhere.${DOMAIN}`);
    for (const [label, res] of [["missing", rMissing], ["stale", rStale], ["gateway=off", rOff], ["no-site", rEmpty], ["top-level missing", rTopMissing]]) {
      assert.equal(res.statusCode, 404, label);
      assert.match(res.body, /There's no site here/, label);
      assert.equal(res.body, rMissing.body, `${label} must be byte-identical to unregistered`);
    }

    // 5. After parent lapses past grace, revocable subname returns identical 404 while permanent subname STILL serves!
    clock = EXPIRES + GRACE_MS + 1000;
    gateway.clearSiteCache();
    const rRevAfterLapse = await runGatewayRequest(gateway, `blog--alice.${DOMAIN}`);
    assert.equal(rRevAfterLapse.statusCode, 404);
    assert.equal(rRevAfterLapse.body, rMissing.body);
    const rPermAfterLapse = await runGatewayRequest(gateway, `perm--alice.${DOMAIN}`);
    assert.equal(rPermAfterLapse.statusCode, 200);
    assert.match(rPermAfterLapse.body, /Permanent subname/);

    // 6. Blocklisted parent blocks its subname with 451
    const rBlocked = await runGatewayRequest(gateway, `sub--blockedparent.${DOMAIN}`);
    assert.equal(rBlocked.statusCode, 451);

    await gateway.close();
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});
