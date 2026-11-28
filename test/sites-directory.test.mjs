// Tests for the static, zero-JS LNS sites directory generator (`sites-directory.mjs`).
// Run with: node --test test/sites-directory.test.mjs

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  DEFAULT_CONFIG,
  encodeNameRecord,
  encodePage,
  encodePageContent,
  encodeProfile,
  encodeSiteBucket,
  encodeSiteDirHeader,
  priceTierForLen,
  recordAddress,
  seal,
  siteBucketAddress,
  siteDirHeaderAddress,
  tieredId,
} from "../derive.mjs";
import {
  collectDirectorySites,
  renderSitesDirectoryHtml,
  sanitizeDisplayText,
  writeSitesDirectory,
} from "../sites-directory.mjs";

const RPC_URL = "https://rpc.example.test/";
const PROGRAM = DEFAULT_CONFIG.registry;
const DOMAIN = "lnsweb.online";
const NOW = 1_750_000_000_000;
const EXPIRES = NOW + 365 * 86_400_000;

function fakeDerived(name) {
  const hash = (tag) => {
    const out = new Uint8Array(32);
    const str = `${tag}:${name}`;
    for (let i = 0; i < str.length; i += 1) out[i % 32] = (out[i % 32] + str.charCodeAt(i) * (i + 13)) & 0xff;
    return out;
  };
  const id = hash("id");
  const key = hash("key");
  return { id, key, slotId: tieredId(id, priceTierForLen(name.length)) };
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

test("collectDirectorySites verifies Argon2id slot IDs, drops spoofed/expired/discover=off/blocked/no-site, and writes zero-JS HTML", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sites-dir-"));
  try {
    const blocklistPath = join(workDir, "blocklist.json");
    await writeFile(blocklistPath, JSON.stringify({ names: ["blockedsite"], roots: [], blobs: [] }));

    const alice = fakeDerived("alice");
    const bob = fakeDerived("bobsite");
    const optOut = fakeDerived("privateone");
    const blocked = fakeDerived("blockedsite");
    const noSite = fakeDerived("emptyname");
    const expired = fakeDerived("oldsite");
    const spoofHolder = fakeDerived("evilholder");

    const addSiteRec = (derived, name, texts = {}, expires = EXPIRES) =>
      encodeNameRecord({
        version: 8,
        expires,
        sealed: seal(derived.key, encodeProfile({ name, texts }), "record"),
        siteListed: 0,
      });

    const bAlice = alice.slotId[0] & 0x0f;
    const bBob = bob.slotId[0] & 0x0f;
    const bucketEntries = new Map();
    const pushEntry = (bucket, entry) => {
      const list = bucketEntries.get(bucket) || [];
      list.push(entry);
      bucketEntries.set(bucket, list);
    };

    pushEntry(bAlice, { id: alice.slotId, name: "alice", title: "Alice's\u202E Site <script>", updatedAt: NOW - 1000, nameExpires: EXPIRES });
    pushEntry(bBob, { id: bob.slotId, name: "bobsite", title: "Bob's Notes", updatedAt: NOW - 500, nameExpires: 0xffffffffffffffffn });
    pushEntry(optOut.slotId[0] & 0x0f, { id: optOut.slotId, name: "privateone", title: "Opted out", updatedAt: NOW, nameExpires: EXPIRES });
    pushEntry(blocked.slotId[0] & 0x0f, { id: blocked.slotId, name: "blockedsite", title: "Blocked", updatedAt: NOW, nameExpires: EXPIRES });
    pushEntry(noSite.slotId[0] & 0x0f, { id: noSite.slotId, name: "emptyname", title: "No site", updatedAt: NOW, nameExpires: EXPIRES });
    pushEntry(expired.slotId[0] & 0x0f, { id: expired.slotId, name: "oldsite", title: "Expired", updatedAt: NOW - 9999, nameExpires: NOW - 40 * 86_400_000 });
    // Spoof attempt: evilholder's slotId claiming name "nameswallet"!
    pushEntry(spoofHolder.slotId[0] & 0x0f, { id: spoofHolder.slotId, name: "nameswallet", title: "Fake Wallet", updatedAt: NOW, nameExpires: EXPIRES });

    const accounts = {
      [siteDirHeaderAddress(PROGRAM)]: encodeSiteDirHeader({ version: 8, activePage: new Array(16).fill(0), totalListed: 7 }),
      [recordAddress(PROGRAM, alice.slotId)]: addSiteRec(alice, "alice", { cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi", "cid.type": "links" }),
      [recordAddress(PROGRAM, bob.slotId)]: addSiteRec(bob, "bobsite", { cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzd2", "cid.type": "links" }, 0xffffffffffffffffn),
      [recordAddress(PROGRAM, optOut.slotId)]: addSiteRec(optOut, "privateone", { cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzd3", discover: "off" }),
      [recordAddress(PROGRAM, blocked.slotId)]: addSiteRec(blocked, "blockedsite", { cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzd4" }),
      [recordAddress(PROGRAM, noSite.slotId)]: addSiteRec(noSite, "emptyname", {}),
      [recordAddress(PROGRAM, expired.slotId)]: addSiteRec(expired, "oldsite", { cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzd5" }, NOW - 40 * 86_400_000),
    };
    for (const [bucket, entries] of bucketEntries.entries()) {
      accounts[siteBucketAddress(PROGRAM, bucket, 0)] = encodeSiteBucket({ version: 8, entries });
    }

    const outDir = join(workDir, "sites-out");
    const res1 = await writeSitesDirectory({
      outPath: outDir,
      rpc: RPC_URL,
      registry: PROGRAM,
      gatewayDomain: DOMAIN,
      blocklistPath,
      abuseUrl: `https://${DOMAIN}/abuse`,
      now: NOW,
      fetchImpl: makeRpcFetch(accounts),
      deriveFn: async (name) => fakeDerived(name),
    });

    assert.equal(res1.ok, true);
    assert.equal(res1.unchanged, false);
    assert.equal(res1.count, 2);
    // Newest first: bobsite then alice
    assert.deepEqual(res1.sites.map((s) => s.name), ["bobsite", "alice"]);
    // BiDi override stripped from title
    assert.equal(res1.sites[1].title, "Alice's Site <script>");

    const html = await readFile(res1.file, "utf-8");
    // Zero JavaScript: no <script> tags, no inline on* handlers, strict CSP script-src 'none'
    assert.doesNotMatch(html, /<script\b/i);
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
    assert.match(html, /script-src 'none'/);
    assert.ok(html.includes(`https://bobsite.${DOMAIN}/`));
    assert.ok(html.includes(`https://alice.${DOMAIN}/`));
    assert.ok(html.includes("Alice&#39;s Site &lt;script&gt;"));
    // No domain but the configured one (and its abuse page) appears in the output.
    assert.ok(!html.includes("nameswallet"));
    assert.ok(!html.includes("privateone"));
    assert.ok(!html.includes("blockedsite"));
    assert.ok(!html.includes("emptyname"));
    assert.ok(!html.includes("oldsite"));

    // Second cron run with identical state is idempotent (unchanged: true)
    const res2 = await writeSitesDirectory({
      outPath: outDir,
      rpc: RPC_URL,
      registry: PROGRAM,
      gatewayDomain: DOMAIN,
      blocklistPath,
      abuseUrl: `https://${DOMAIN}/abuse`,
      now: NOW,
      fetchImpl: makeRpcFetch(accounts),
      deriveFn: async (name) => fakeDerived(name),
    });
    assert.equal(res2.unchanged, true);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("sanitizeDisplayText strips control and BiDi characters, and empty directory renders clean zero-JS page", () => {
  assert.equal(sanitizeDisplayText("Hello\x00\x1f\u202EWorld\u2066!"), "HelloWorld!");
  const html = renderSitesDirectoryHtml({ sites: [], gatewayDomain: DOMAIN, generatedAt: NOW });
  assert.doesNotMatch(html, /<script\b/i);
  assert.match(html, /No sites are listed/);
});
