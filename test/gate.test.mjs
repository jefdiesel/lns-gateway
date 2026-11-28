import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  DEFAULT_CONFIG,
  deriveFromMaster,
  deriveName,
  encodeNameRecord,
  encodeProfile,
  recordAddress,
  seal,
  sha256Bytes,
  sha256Hex,
} from "../derive.mjs";
import {
  buildRingFiles,
  computeHeadCommitHex,
  decodeRing,
  decryptGatedFile,
  decryptGatedMap,
  deriveEpochKey,
  deriveOlderEpochKey,
  encodeRing,
  encryptGatedFile,
  encryptGatedMap,
  GATE_FILE_MAGIC,
  GATE_MAP_FILENAME,
  GATE_RING_FILENAME,
  GATE_RING_MAGIC,
  generateHolderKeyPair,
  ML_KEM_768_PK_LEN,
  normalizeGatePaths,
  openRingForTicket,
  parseGateProfileTexts,
  prevEpochKey,
  SEALED_WRAP_LEN,
  tryUnwrapEpochKey,
  unwrapEpochKey,
  wrapEpochKey,
} from "../gate.mjs";
import { parseLinksList, walkLinksTree } from "../links.mjs";
import { publishSite } from "../publish.mjs";
import {
  CACHE_CONTROL_IMMUTABLE,
  CACHE_CONTROL_SHORT,
  createGatewayHandler,
  RAW_HTTP_CSP,
} from "../serve.mjs";
import { loadConfig, singlePublish } from "../single-publish.mjs";
import { StorageClient } from "../storage.mjs";
import { NFT_PROGRAM, putGatedCollection } from "./gate-chain-fixture.mjs";

const COLLECTION_ID = "aa".repeat(32);
const TOKEN_ALICE = "11".repeat(32);
const TOKEN_BOB = "22".repeat(32);
const TOKEN_HOUSE = "00".repeat(32);
const SEED_HEX = "55".repeat(32);
const FAKE_STORAGE_HOST = "fake://storage:18183";
const FAKE_STORAGE_API = "fake://storage:18183/api/storage/v1";
const FAKE_RPC_URL = "fake://lez-rpc";

function cleanPage(title, body) {
  return (
    `<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>${title}</title>\n` +
    `<style>body{color:#1c2230;background:#ffffff}@media(prefers-color-scheme:dark){body{color:#e6edf7;background:#0f172a}}</style>\n` +
    `</head>\n<body>\n${body}\n</body>\n</html>\n`
  );
}

function createFakeStorageEnv() {
  const blobs = new Map();
  const uploads = [];
  let seq = 0;

  async function fetchImpl(url, init = {}) {
    const target = String(url);
    const method = (init.method || "GET").toUpperCase();
    if (!target.startsWith(FAKE_STORAGE_API)) {
      return new Response("not found", { status: 404 });
    }
    const route = target.slice(FAKE_STORAGE_API.length);
    if (route === "/debug/info" && method === "GET") {
      return new Response(
        JSON.stringify({ id: "16Uiu2HAmGateTestNode111111111111111111111111", mock: false }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (route === "/data" && method === "POST") {
      const ct = String(init.headers?.["Content-Type"] || "");
      if (ct.includes(";")) return new Response("bad ct", { status: 422 });
      const bytes = Buffer.from(init.body);
      const sha256 = sha256Hex(bytes);
      seq += 1;
      const cid = `z4W2jGate${String(seq).padStart(4, "0")}${sha256.slice(0, 19)}`;
      blobs.set(cid, { bytes, contentType: ct });
      uploads.push({ cid, contentType: ct, size: bytes.length, sha256 });
      return new Response(cid, { status: 200, headers: { "Content-Type": "text/plain" } });
    }
    const dm = route.match(/^\/data\/([A-Za-z0-9]+)(?:\/network\/stream)?$/);
    if (dm && method === "GET") {
      const item = blobs.get(dm[1]);
      if (!item) return new Response("not found", { status: 404 });
      return new Response(item.bytes, {
        status: 200,
        headers: { "Content-Type": item.contentType, "Content-Length": String(item.bytes.length) },
      });
    }
    return new Response("not found", { status: 404 });
  }

  return { blobs, uploads, fetchImpl };
}

async function invokeGateway(gateway, { method = "GET", host, path = "/", headers = {} }) {
  const reqHeaders = {};
  for (const [k, v] of Object.entries(headers)) reqHeaders[k.toLowerCase()] = v;
  if (host !== undefined) reqHeaders.host = host;
  const req = { method, url: path, headers: reqHeaders };

  const resHeaders = {};
  const chunks = [];
  let resolveDone;
  const done = new Promise((r) => {
    resolveDone = r;
  });
  const res = {
    statusCode: 200,
    headersSent: false,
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
      if (chunk !== undefined && chunk !== null) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      this.headersSent = true;
      resolveDone();
    },
  };
  await gateway.handleRequest(req, res);
  await done;
  const body = Buffer.concat(chunks);
  return { status: res.statusCode, headers: resHeaders, body, text: body.toString("utf-8") };
}

// ---------------------------------------------------------------------------
// 1. Crypto round trips, backward epoch hash chain, and wrong-key refusal
// ---------------------------------------------------------------------------

test("encrypt/decrypt round trip for files, map, ML-KEM-768 wrap, and LNSR1 ring", () => {
  const aliceKeys = generateHolderKeyPair();
  const bobKeys = generateHolderKeyPair();
  assert.equal(aliceKeys.publicKey.length, ML_KEM_768_PK_LEN);

  const seed = Buffer.from(SEED_HEX, "hex");
  const k1 = deriveEpochKey(COLLECTION_ID, seed, 1, 64);
  const k2 = deriveEpochKey(COLLECTION_ID, seed, 2, 64);
  const k3 = deriveEpochKey(COLLECTION_ID, seed, 3, 64);

  // Backward chain invariant: prev(K(e)) == K(e-1)
  assert.deepEqual(prevEpochKey(k3), k2);
  assert.deepEqual(prevEpochKey(k2), k1);
  assert.deepEqual(deriveOlderEpochKey(k3, 3, 1), k1);
  assert.deepEqual(deriveOlderEpochKey(k3, 3, 2), k2);
  assert.equal(deriveOlderEpochKey(k1, 1, 2), null, "older key cannot derive newer epoch");

  // File encrypt/decrypt round trip (with LNSG1 header)
  const plainHtml = Buffer.from(cleanPage("Secret", "<h1>Members Issue #1</h1>"), "utf-8");
  const ctFile = encryptGatedFile(plainHtml, {
    epoch: 1,
    epochKey: k1,
    sitePath: "/members/issue-1.html",
  });
  assert.deepEqual(ctFile.subarray(0, 5), GATE_FILE_MAGIC);
  assert.equal(ctFile.readUInt32LE(5), 1);
  assert.equal(ctFile.includes(Buffer.from("Members Issue #1")), false);

  // Exact epoch key decrypts
  const dec1 = decryptGatedFile(ctFile, { epochKey: k1, heldEpoch: 1, sitePath: "/members/issue-1.html" });
  assert.equal(dec1.epoch, 1);
  assert.deepEqual(dec1.plaintext, plainHtml);

  // Newer epoch key (K(3)) also decrypts epoch 1 file via backward derivation
  const decFromNewer = decryptGatedFile(ctFile, {
    epochKey: k3,
    heldEpoch: 3,
    sitePath: "/members/issue-1.html",
  });
  assert.deepEqual(decFromNewer.plaintext, plainHtml);

  // Map encrypt/decrypt round trip
  const mapObj = {
    version: 1,
    collection: COLLECTION_ID,
    epoch: 2,
    folder: "/members/",
    index: "index.html",
    files: { "issue-1.html": { opaque: "g-deadbeef00112233.bin", epoch: 1 } },
  };
  const ctMap = encryptGatedMap(mapObj, { epoch: 2, epochKey: k2, folderPath: "/members/" });
  const decMap = decryptGatedMap(ctMap, { epochKey: k3, heldEpoch: 3, folderPath: "/members/" });
  assert.equal(decMap.epoch, 2);
  assert.deepEqual(decMap.map, mapObj);

  // Single sealed wrap (NftRecord.sealed format) round trip
  const wrapped = wrapEpochKey(k2, aliceKeys.publicKey, { tokenId: TOKEN_ALICE, epoch: 2 });
  assert.equal(wrapped.sealed.length, SEALED_WRAP_LEN);
  const unwrapped = unwrapEpochKey(wrapped.sealed, aliceKeys.privateKey, { tokenId: TOKEN_ALICE });
  assert.equal(unwrapped.epoch, 2);
  assert.deepEqual(unwrapped.key, k2);

  // Ring encode/decode + expired ticket exclusion
  const nowMs = 1_000_000;
  const ringRes = encodeRing({
    collectionId: COLLECTION_ID,
    epoch: 2,
    epochKey: k2,
    nowMs,
    holders: [
      { tokenId: TOKEN_ALICE, serial: 1, holderKey: aliceKeys.publicKey, expires: nowMs + 60_000 },
      { tokenId: TOKEN_BOB, serial: 2, holderKey: bobKeys.publicKey, expires: nowMs - 1 }, // expired!
    ],
  });
  assert.deepEqual(ringRes.bytes.subarray(0, 5), GATE_RING_MAGIC);
  assert.equal(ringRes.liveCount, 1);
  assert.equal(ringRes.skippedExpiredCount, 1);
  assert.equal(ringRes.headCommit, computeHeadCommitHex(k2));

  const decodedRing = decodeRing(ringRes.bytes);
  assert.equal(decodedRing.count, 1);
  assert.equal(decodedRing.findEntry(TOKEN_BOB), null, "expired ticket has no ring entry");

  const opened = openRingForTicket(ringRes.bytes, TOKEN_ALICE, aliceKeys.privateKey);
  assert.ok(opened);
  assert.equal(opened.epoch, 2);
  assert.deepEqual(opened.key, k2);
  assert.equal(opened.headCommit, computeHeadCommitHex(k2));
});

test("wrong keys, wrong paths, wrong tokenId AAD, future epochs, and tampered ciphertexts are refused", () => {
  const aliceKeys = generateHolderKeyPair();
  const bobKeys = generateHolderKeyPair();
  const seed = Buffer.from(SEED_HEX, "hex");
  const k1 = deriveEpochKey(COLLECTION_ID, seed, 1, 32);
  const k2 = deriveEpochKey(COLLECTION_ID, seed, 2, 32);
  const wrongKey = Buffer.alloc(32, 0x99);

  const ctFile = encryptGatedFile(Buffer.from("top secret"), {
    epoch: 2,
    epochKey: k2,
    sitePath: "/members/secret.txt",
  });

  // Wrong epoch key refused
  assert.throws(() =>
    decryptGatedFile(ctFile, { epochKey: wrongKey, heldEpoch: 2, sitePath: "/members/secret.txt" }),
  );
  // Older epoch key cannot open newer epoch file
  assert.throws(
    () => decryptGatedFile(ctFile, { epochKey: k1, heldEpoch: 1, sitePath: "/members/secret.txt" }),
    /too old/i,
  );
  // Wrong sitePath AAD refused (cannot swap ciphertext across paths)
  assert.throws(() =>
    decryptGatedFile(ctFile, { epochKey: k2, heldEpoch: 2, sitePath: "/members/other.txt" }),
  );
  // Tampered ciphertext byte refused
  const tampered = Buffer.from(ctFile);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() =>
    decryptGatedFile(tampered, { epochKey: k2, heldEpoch: 2, sitePath: "/members/secret.txt" }),
  );

  // Wrong ML-KEM private key refused
  const wrapped = wrapEpochKey(k2, aliceKeys.publicKey, { tokenId: TOKEN_ALICE, epoch: 2 });
  assert.throws(() => unwrapEpochKey(wrapped.sealed, bobKeys.privateKey, { tokenId: TOKEN_ALICE }));
  assert.equal(tryUnwrapEpochKey(wrapped.sealed, bobKeys.privateKey, { tokenId: TOKEN_ALICE }), null);

  // Wrong tokenId AAD refused (wrap cannot be transplanted to another token)
  assert.throws(() => unwrapEpochKey(wrapped.sealed, aliceKeys.privateKey, { tokenId: TOKEN_BOB }));

  // Ring opened with wrong holder private key refused
  const ring = encodeRing({
    collectionId: COLLECTION_ID,
    epoch: 2,
    epochKey: k2,
    holders: [{ tokenId: TOKEN_ALICE, serial: 1, holderKey: aliceKeys.publicKey, expires: null }],
  });
  assert.throws(() => openRingForTicket(ring.bytes, TOKEN_ALICE, bobKeys.privateKey));

  // Ring sharding kicks in cleanly above maxEntriesPerShard
  const sharded = buildRingFiles({
    collectionId: COLLECTION_ID,
    epoch: 2,
    epochKey: k2,
    maxEntriesPerShard: 1,
    holders: [
      { tokenId: TOKEN_ALICE, serial: 1, holderKey: aliceKeys.publicKey, expires: null },
      { tokenId: TOKEN_BOB, serial: 2, holderKey: bobKeys.publicKey, expires: null },
    ],
  });
  assert.equal(sharded.sharded, true);
  assert.deepEqual(
    sharded.files.map((f) => f.name),
    [GATE_RING_FILENAME, `${GATE_RING_FILENAME}.0`, `${GATE_RING_FILENAME}.1`],
  );
});

// ---------------------------------------------------------------------------
// 2. `publishSite` + `singlePublish` gated fixtures (public untouched, a11y on plaintext!)
// ---------------------------------------------------------------------------

test("publishSite encrypts gated folders, leaves public files untouched, and supports full ticket unlock", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lns-gate-pub-"));
  try {
    await mkdir(join(dir, "assets"), { recursive: true });
    await mkdir(join(dir, "members", "2026"), { recursive: true });

    const publicIndex = cleanPage("Alice Home", "<h1>Welcome to Alice</h1><p>Public page.</p>");
    const publicCss = "body { font-family: sans-serif; }\n";
    const memberIndex = cleanPage("Members Home", "<h1>Members Lounge</h1><p>Exclusive member dispatch.</p>");
    const memberPost = cleanPage("Issue 1", "<h1>Issue 1</h1><p>Hidden nested dispatch.</p>");

    await writeFile(join(dir, "index.html"), publicIndex, "utf-8");
    await writeFile(join(dir, "assets", "site.css"), publicCss, "utf-8");
    await writeFile(join(dir, "members", "index.html"), memberIndex, "utf-8");
    await writeFile(join(dir, "members", "2026", "issue-1.html"), memberPost, "utf-8");

    const aliceKeys = generateHolderKeyPair();
    const expiredBobKeys = generateHolderKeyPair();
    const houseKeys = generateHolderKeyPair();
    const seed = Buffer.from(SEED_HEX, "hex");
    const epoch1Key = deriveEpochKey(COLLECTION_ID, seed, 1, 64);
    const nowMs = 2_000_000;

    const fake = createFakeStorageEnv();
    const storage = new StorageClient(FAKE_STORAGE_API, { fetchImpl: fake.fetchImpl });

    const res = await publishSite(dir, "alice", {
      storage,
      noDiff: true,
      gate: {
        collection: COLLECTION_ID,
        paths: ["members/"],
        epoch: 1,
        epochKey: epoch1Key,
        nowMs,
        holders: [
          { tokenId: TOKEN_HOUSE, serial: 0, holderKey: houseKeys.publicKey, expires: null },
          { tokenId: TOKEN_ALICE, serial: 1, holderKey: aliceKeys.publicKey, expires: nowMs + 86_400_000 },
          { tokenId: TOKEN_BOB, serial: 2, holderKey: expiredBobKeys.publicKey, expires: nowMs - 1000 },
        ],
      },
    });

    assert.ok(res.gate);
    assert.equal(res.gate.epoch, 1);
    assert.equal(res.gate.liveTickets, 2);
    assert.equal(res.gate.skippedExpiredTickets, 1);
    assert.equal(res.gate.encryptedFiles.length, 2);
    assert.match(res.namesCommand, /--set gate=nft/);
    assert.match(res.namesCommand, new RegExp(`--set gate\\.collection=${COLLECTION_ID}`));
    assert.match(res.namesCommand, /--set gate\.paths=members\//);

    // No uploaded blob contains member plaintext or real member filenames!
    for (const [, blob] of fake.blobs) {
      assert.equal(blob.bytes.includes(Buffer.from("Exclusive member dispatch")), false);
      assert.equal(blob.bytes.includes(Buffer.from("Hidden nested dispatch")), false);
      assert.equal(blob.bytes.includes(Buffer.from("issue-1.html")), false);
    }

    // Walk published `lns-links/1` tree: every folder list (including `members/`) is plain parseable `lns-links/1`!
    const rootList = parseLinksList(res.rootText);
    assert.equal(rootList.ok, true);
    const walked = await walkLinksTree(rootList, async (cid) => {
      const item = fake.blobs.get(cid);
      assert.ok(item);
      return { list: parseLinksList(item.bytes.toString("utf-8")), sha256: sha256Hex(item.bytes) };
    });

    // Public files are completely untouched!
    const pubIndexEntry = walked.files.get("/index.html");
    const pubCssEntry = walked.files.get("/assets/site.css");
    assert.ok(pubIndexEntry && pubCssEntry);
    assert.equal(fake.blobs.get(pubIndexEntry.cid).bytes.toString("utf-8"), publicIndex);
    assert.equal(fake.blobs.get(pubCssEntry.cid).bytes.toString("utf-8"), publicCss);

    // Root contains `lns-gate.ring`, and `members/` contains `lns-gate.map` + opaque `.bin` blobs only.
    const ringEntry = walked.files.get(`/${GATE_RING_FILENAME}`);
    const mapEntry = walked.files.get(`/members/${GATE_MAP_FILENAME}`);
    assert.ok(ringEntry, "lns-gate.ring published at root");
    assert.ok(mapEntry, "members/lns-gate.map published inside members/");

    // Alice opens ring -> decrypts map -> decrypts both member pages!
    const opened = openRingForTicket(fake.blobs.get(ringEntry.cid).bytes, TOKEN_ALICE, aliceKeys.privateKey);
    assert.ok(opened);
    const { map } = decryptGatedMap(fake.blobs.get(mapEntry.cid).bytes, {
      epochKey: opened.key,
      heldEpoch: opened.epoch,
      folderPath: "/members/",
    });
    assert.equal(map.index, "index.html");
    assert.ok(map.files["index.html"] && map.files["2026/issue-1.html"]);

    const idxOpaque = walked.files.get(`/members/${map.files["index.html"].opaque}`);
    const postOpaque = walked.files.get(`/members/${map.files["2026/issue-1.html"].opaque}`);
    assert.ok(idxOpaque && postOpaque);

    const decIdx = decryptGatedFile(fake.blobs.get(idxOpaque.cid).bytes, {
      epochKey: opened.key,
      heldEpoch: opened.epoch,
      sitePath: "/members/index.html",
    });
    const decPost = decryptGatedFile(fake.blobs.get(postOpaque.cid).bytes, {
      epochKey: opened.key,
      heldEpoch: opened.epoch,
      sitePath: "/members/2026/issue-1.html",
    });
    assert.equal(decIdx.plaintext.toString("utf-8"), memberIndex);
    assert.equal(decPost.plaintext.toString("utf-8"), memberPost);

    // Expired Bob has no entry in the ring
    assert.equal(
      openRingForTicket(fake.blobs.get(ringEntry.cid).bytes, TOKEN_BOB, expiredBobKeys.privateKey),
      null,
    );

    // Plaintext on disk was never modified
    assert.equal(await readFile(join(dir, "members", "index.html"), "utf-8"), memberIndex);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("singlePublish runs a11y checks on gated plaintext BEFORE encryption and advances epochs on holder expiry", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-gate-sp-"));
  try {
    const realWork = await realpath(workDir);
    const repoDir = join(realWork, "repo");
    const siteDir = join(repoDir, "site");
    const binDir = join(realWork, "bin");
    await mkdir(join(siteDir, "members"), { recursive: true });
    await mkdir(binDir, { recursive: true });

    // Clean public index, but gated `/members/index.html` has a11y errors (no <html lang>, missing img alt, low contrast)
    await writeFile(join(siteDir, "index.html"), cleanPage("Alice", "<h1>Public Home</h1>"), "utf-8");
    await writeFile(
      join(siteDir, "members", "index.html"),
      '<!doctype html><html><head><title>VIP</title></head><body><h1>VIP</h1><p style="color:#aaa;background:#fff">Hard to read</p><img src="chart.png"></body></html>\n',
      "utf-8",
    );

    // The tickets live on the (fake) chain: lns publish reads them, no holder list is written.
    const aliceKeys = generateHolderKeyPair();
    const bobKeys = generateHolderKeyPair();
    const houseKeys = generateHolderKeyPair();

    const cfgPath = join(repoDir, "lns.json");
    await writeFile(
      cfgPath,
      JSON.stringify(
        {
          name: "alice",
          folder: "site",
          storage: FAKE_STORAGE_HOST,
          rpc: FAKE_RPC_URL,
          gate: {
            collection: COLLECTION_ID,
            paths: ["members/"],
            seedFile: ".lns-gate-seed",
            stateFile: ".lns-gate-state.json",
            nftProgram: NFT_PROGRAM,
            maxEpochs: 64,
          },
        },
        null,
        2,
      ),
      "utf-8",
    );

    // Safety check: seedFile inside site/ is refused by loadConfig
    const badCfgPath = join(repoDir, "bad-lns.json");
    await writeFile(
      badCfgPath,
      JSON.stringify({
        name: "alice",
        folder: "site",
        gate: { collection: COLLECTION_ID, paths: ["members/"], seedFile: "site/seed.hex", nftProgram: NFT_PROGRAM },
      }),
      "utf-8",
    );
    await assert.rejects(() => loadConfig(badCfgPath), /must not be placed inside the published site folder/i);

    // A hand-written holder list is refused: tickets come from chain only.
    const fileCfgPath = join(repoDir, "file-lns.json");
    await writeFile(
      fileCfgPath,
      JSON.stringify({ name: "alice", folder: "site", gate: { collection: COLLECTION_ID, paths: ["members/"], holdersFile: "h.json", nftProgram: NFT_PROGRAM } }),
      "utf-8",
    );
    await assert.rejects(() => loadConfig(fileCfgPath), /holdersFile" is no longer read: lns publish reads the collection's tickets from chain/);

    const fake = createFakeStorageEnv();
    const chainAccounts = new Map();
    const tickets = [
      { tokenId: TOKEN_ALICE, holderKey: aliceKeys.publicKey, expires: 5_000_000 },
      { tokenId: TOKEN_BOB, holderKey: bobKeys.publicKey, expires: 2_000_000 },
    ];
    putGatedCollection(chainAccounts, { collectionId: COLLECTION_ID, houseKey: houseKeys.publicKey, tickets });
    const fetchImpl = async (url, init = {}) => {
      if (String(url) === FAKE_RPC_URL) {
        const body = JSON.parse(init.body || "{}");
        const { account_id, program_account_id } = body.params[0];
        const stateBytes = chainAccounts.get(account_id);
        const result = stateBytes
          ? { data: { actor_states: { [program_account_id]: Array.from(stateBytes) } } }
          : null;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return fake.fetchImpl(url, init);
    };

    const recordedNamesArgs = [];
    const runNames = async (_bin, args) => {
      recordedNamesArgs.push(args);
      const texts = {};
      for (let i = 2; i < args.length; i += 1) {
        if (args[i] === "--cid") texts.cid = args[++i];
        else if (args[i] === "--set") {
          const kv = args[++i];
          const eq = kv.indexOf("=");
          texts[kv.slice(0, eq)] = kv.slice(eq + 1);
        }
      }
      const { id, key } = await deriveName("alice");
      const addr = recordAddress(DEFAULT_CONFIG.registry, id);
      chainAccounts.set(addr, encodeNameRecord({ version: 6, sealed: seal(key, encodeProfile({ name: "alice", texts }), "record") }));
      return { code: 0, signal: null, stdout: "", stderr: "", error: null };
    };

    const recordedHeadCommits = [];
    const runLezNft = async (_bin, args) => {
      recordedHeadCommits.push(args);
      return { code: 0, signal: null, stdout: "", stderr: "", error: null };
    };

    // 1. `--strict` MUST fail Step 1 because a11y checks run on gated plaintext BEFORE encryption!
    const blocked = await singlePublish({
      configPath: cfgPath,
      cwd: repoDir,
      lnsOnly: true,
      yes: true,
      strict: true,
      fetchImpl,
      runNames,
      runLezNft,
      now: () => 1_000_000,
      log: () => {},
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.failedStep, "check");
    assert.ok(blocked.steps.a11y.errors >= 3, "caught lang, contrast, and alt errors on gated plaintext");
    assert.equal(fake.uploads.length, 0, "nothing encrypted or uploaded when a11y fails");

    // 2. Fix gated plaintext a11y issues -> publish succeeds at epoch 1 with 2 live tickets!
    await writeFile(
      join(siteDir, "members", "index.html"),
      cleanPage("VIP", "<h1>Members Dispatch</h1><p>Accessible members-only article.</p>"),
      "utf-8",
    );
    const pub1 = await singlePublish({
      configPath: cfgPath,
      cwd: repoDir,
      lnsOnly: true,
      yes: true,
      strict: true,
      fetchImpl,
      runNames,
      runLezNft,
      now: () => 1_000_000,
      log: () => {},
    });
    assert.equal(pub1.ok, true, pub1.message);
    assert.equal(pub1.steps.a11y.errors, 0);
    assert.equal(pub1.steps.gate.epoch, 1);
    assert.equal(pub1.steps.gate.liveTickets, 3, "house ticket + alice + bob, read from chain");
    assert.equal(recordedHeadCommits.length, 1);
    assert.ok(recordedNamesArgs[0].includes("gate=nft"));
    assert.ok(recordedNamesArgs[0].includes(`gate.collection=${COLLECTION_ID}`));
    assert.ok(recordedNamesArgs[0].includes("gate.paths=members/"));

    // 3. Re-publish after Bob's ticket expires (now = 3_000_000 > 2_000_000) -> epoch advances to 2!
    const pub2 = await singlePublish({
      configPath: cfgPath,
      cwd: repoDir,
      lnsOnly: true,
      yes: true,
      strict: true,
      fetchImpl,
      runNames,
      runLezNft,
      now: () => 3_000_000,
      log: () => {},
    });
    assert.equal(pub2.ok, true, pub2.message);
    assert.equal(pub2.steps.gate.epoch, 2, "epoch advanced when Bob expired");
    assert.equal(pub2.steps.gate.liveTickets, 2);
    assert.equal(pub2.steps.gate.skippedExpiredTickets, 1);
    assert.equal(recordedHeadCommits.length, 2);

    // 4. Alice resells on chain (her ticket now carries carol's holder key): the next publish
    //    starts a new epoch, wraps it to carol's key, and alice's old key no longer opens the ring.
    const carolKeys = generateHolderKeyPair();
    tickets[0] = { ...tickets[0], holderKey: carolKeys.publicKey };
    putGatedCollection(chainAccounts, { collectionId: COLLECTION_ID, houseKey: houseKeys.publicKey, tickets });
    const pub3 = await singlePublish({
      configPath: cfgPath,
      cwd: repoDir,
      lnsOnly: true,
      yes: true,
      strict: true,
      fetchImpl,
      runNames,
      runLezNft,
      now: () => 3_000_000,
      log: () => {},
    });
    assert.equal(pub3.ok, true, pub3.message);
    assert.equal(pub3.steps.gate.epoch, 3, "a resale on chain starts a new epoch");
    const root3 = parseLinksList(pub3.steps.lnsUpload.rootText);
    assert.equal(root3.ok, true);
    const ring = fake.blobs.get(root3.byName[GATE_RING_FILENAME].cid).bytes;
    assert.equal(openRingForTicket(ring, TOKEN_ALICE, carolKeys.privateKey).epoch, 3, "carol opens epoch 3");
    assert.throws(() => openRingForTicket(ring, TOKEN_ALICE, aliceKeys.privateKey), "alice is cut off");
    assert.equal(openRingForTicket(ring, TOKEN_BOB, bobKeys.privateKey), null, "expired bob has no ring entry");
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. HTTPS gateway (`serve.mjs`): members-only notice on gated paths, raw route intact
// ---------------------------------------------------------------------------

test("gateway serves static CDN-cached members-only notice for gated paths and keeps raw route + public pages working", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lns-gate-gw-"));
  try {
    await mkdir(join(dir, "members"), { recursive: true });
    const publicHtml = cleanPage("Alice", "<h1>Public Front Page</h1><p>Open to everyone.</p>");
    const memberHtml = cleanPage("Members", "<h1>Members Secret</h1><p>Private essay.</p>");
    await writeFile(join(dir, "index.html"), publicHtml, "utf-8");
    await writeFile(join(dir, "members", "index.html"), memberHtml, "utf-8");

    const aliceKeys = generateHolderKeyPair();
    const epoch1Key = deriveEpochKey(COLLECTION_ID, Buffer.from(SEED_HEX, "hex"), 1, 64);

    const fake = createFakeStorageEnv();
    const storage = new StorageClient(FAKE_STORAGE_API, { fetchImpl: fake.fetchImpl });
    const pub = await publishSite(dir, "alice", {
      storage,
      noDiff: true,
      gate: {
        collection: COLLECTION_ID,
        paths: ["members/"],
        epoch: 1,
        epochKey: epoch1Key,
        holders: [{ tokenId: TOKEN_ALICE, serial: 1, holderKey: aliceKeys.publicKey, expires: null }],
      },
    });

    const fastDerive = (name) => deriveFromMaster(sha256Bytes(Buffer.from(`gw-test:${name}`, "utf-8")));
    const accounts = new Map();
    const { id, key } = fastDerive("alice");
    const addr = recordAddress(DEFAULT_CONFIG.registry, id);
    const profileBytes = encodeProfile({
      name: "alice",
      texts: {
        cid: pub.rootCid,
        "cid.sha256": pub.rootSha256,
        "cid.type": "links",
        gate: "nft",
        "gate.collection": COLLECTION_ID,
        "gate.paths": "members/",
      },
    });
    accounts.set(addr, encodeNameRecord({ version: 6, sealed: seal(key, profileBytes, "record") }));

    const fetchImpl = async (url, init = {}) => {
      if (String(url) === FAKE_RPC_URL) {
        const body = JSON.parse(init.body || "{}");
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
      return fake.fetchImpl(url, init);
    };

    const gateway = createGatewayHandler({
      configOverrides: {
        domain: "nameswallet.app",
        sequencer: FAKE_RPC_URL,
        storageApi: FAKE_STORAGE_API,
      },
      fetchImpl,
      deriveFn: fastDerive,
    });

    // 1. Public page `/` serves normally
    const home = await invokeGateway(gateway, { host: "alice.nameswallet.app", path: "/" });
    assert.equal(home.status, 200);
    assert.match(home.text, /Public Front Page/);

    // 2. Every path under `gate.paths` serves the fixed, CDN-cached members-only notice (no unlock on HTTPS!)
    for (const p of ["/members", "/members/", "/members/index.html", "/members/lns-gate.map"]) {
      const res = await invokeGateway(gateway, { host: "alice.nameswallet.app", path: p });
      assert.equal(res.status, 200, p);
      assert.equal(res.headers["cache-control"], CACHE_CONTROL_SHORT);
      assert.match(res.headers["content-security-policy"], /script-src 'none'/);
      assert.match(res.text, /Members only/);
      assert.match(res.text, /href="lns:\/\/alice\/members\/">Open in the Names Browser</);
      assert.equal(res.text.includes("Private essay"), false);
      assert.equal(res.text.includes("LNSG1"), false);
    }

    // 3. Raw route (`/.lns/raw/<cid>`) STILL serves ring, plain folder list, map, and ciphertext blobs to apps!
    const rootList = parseLinksList(pub.rootText);
    const ringCid = rootList.byName[GATE_RING_FILENAME].cid;
    const membersDirCid = rootList.byName["members"].cid;

    const rawRing = await invokeGateway(gateway, {
      host: "alice.nameswallet.app",
      path: `/.lns/raw/${ringCid}`,
    });
    assert.equal(rawRing.status, 200);
    assert.equal(rawRing.headers["cache-control"], CACHE_CONTROL_IMMUTABLE);
    assert.equal(rawRing.headers["content-security-policy"], RAW_HTTP_CSP);
    assert.equal(rawRing.headers["x-lns-sha256"], rootList.byName[GATE_RING_FILENAME].sha256);

    const rawMembersList = await invokeGateway(gateway, {
      host: "alice.nameswallet.app",
      path: `/.lns/raw/${membersDirCid}`,
    });
    assert.equal(rawMembersList.status, 200);
    const membersList = parseLinksList(rawMembersList.text);
    assert.equal(membersList.ok, true);

    const rawMap = await invokeGateway(gateway, {
      host: "alice.nameswallet.app",
      path: `/.lns/raw/${membersList.byName[GATE_MAP_FILENAME].cid}`,
    });
    assert.equal(rawMap.status, 200);

    // End-to-end phone/browser unlock using ONLY bytes fetched from `/.lns/raw/<cid>`!
    const opened = openRingForTicket(rawRing.body, TOKEN_ALICE, aliceKeys.privateKey);
    assert.ok(opened);
    const { map } = decryptGatedMap(rawMap.body, {
      epochKey: opened.key,
      heldEpoch: opened.epoch,
      folderPath: "/members/",
    });
    const opaqueCid = membersList.byName[map.files["index.html"].opaque].cid;
    const rawCiphertext = await invokeGateway(gateway, {
      host: "alice.nameswallet.app",
      path: `/.lns/raw/${opaqueCid}`,
    });
    assert.equal(rawCiphertext.status, 200);
    const dec = decryptGatedFile(rawCiphertext.body, {
      epochKey: opened.key,
      heldEpoch: opened.epoch,
      sitePath: "/members/index.html",
    });
    assert.equal(dec.plaintext.toString("utf-8"), memberHtml);

    // 4. `parseGateProfileTexts` helper sanity
    assert.deepEqual(parseGateProfileTexts({ gate: "nft", "gate.collection": COLLECTION_ID, "gate.paths": "members/" }), {
      enabled: true,
      collection: COLLECTION_ID,
      paths: ["members/"],
    });
    assert.deepEqual(normalizeGatePaths(["/members", "vip/"]), ["members/", "vip/"]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// HTTPS never shows members' pages: bypass attempts, missing gate texts, snapshots, https deploy
// ---------------------------------------------------------------------------

/** Publishes a gated site to the fake storage and returns a gateway whose record carries `texts`. */
async function gatedGateway({ withGateTexts }) {
  const dir = await mkdtemp(join(tmpdir(), "lns-gate-https-"));
  await mkdir(join(dir, "members"), { recursive: true });
  await writeFile(join(dir, "index.html"), cleanPage("Alice", "<h1>Public Front Page</h1>"), "utf-8");
  await writeFile(join(dir, "members", "index.html"), cleanPage("Members", "<p>Private essay.</p>"), "utf-8");
  const aliceKeys = generateHolderKeyPair();
  const epochKey = deriveEpochKey(COLLECTION_ID, Buffer.from(SEED_HEX, "hex"), 1, 64);
  const fake = createFakeStorageEnv();
  const storage = new StorageClient(FAKE_STORAGE_API, { fetchImpl: fake.fetchImpl });
  const pub = await publishSite(dir, "alice", {
    storage,
    noDiff: true,
    gate: {
      collection: COLLECTION_ID,
      paths: ["members/"],
      epoch: 1,
      epochKey,
      holders: [{ tokenId: TOKEN_ALICE, serial: 1, holderKey: aliceKeys.publicKey, expires: null }],
    },
  });
  await rm(dir, { recursive: true, force: true });
  const fastDerive = (name) => deriveFromMaster(sha256Bytes(Buffer.from(`gw-test:${name}`, "utf-8")));
  const { id, key } = fastDerive("alice");
  const texts = { cid: pub.rootCid, "cid.sha256": pub.rootSha256, "cid.type": "links" };
  if (withGateTexts) Object.assign(texts, { gate: "nft", "gate.collection": COLLECTION_ID, "gate.paths": "members/" });
  const accounts = new Map([
    [
      recordAddress(DEFAULT_CONFIG.registry, id),
      encodeNameRecord({ version: 6, sealed: seal(key, encodeProfile({ name: "alice", texts }), "record") }),
    ],
  ]);
  const fetchImpl = async (url, init = {}) => {
    if (String(url) === FAKE_RPC_URL) {
      const body = JSON.parse(init.body || "{}");
      const { account_id, program_account_id } = body.params[0];
      const stateBytes = accounts.get(account_id);
      const result = stateBytes ? { data: { actor_states: { [program_account_id]: Array.from(stateBytes) } } } : null;
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return fake.fetchImpl(url, init);
  };
  const gateway = createGatewayHandler({
    configOverrides: { domain: "nameswallet.app", sequencer: FAKE_RPC_URL, storageApi: FAKE_STORAGE_API },
    fetchImpl,
    deriveFn: fastDerive,
  });
  const membersList = parseLinksList(
    new TextDecoder().decode(fake.blobs.get(parseLinksList(pub.rootText).byName["members"].cid).bytes),
  );
  return { gateway, pub, membersList };
}

function assertNoticeOrRefusal(res, label) {
  assert.notEqual(res.body.subarray(0, 5).toString("latin1"), "LNSG1", `${label}: ciphertext served`);
  assert.notEqual(res.body.subarray(0, 5).toString("latin1"), "LNSR1", `${label}: ring served`);
  assert.equal(res.text.includes("Private essay"), false, `${label}: plaintext served`);
  assert.ok(res.status === 200 || res.status === 404, `${label}: status ${res.status}`);
  if (res.status === 200) assert.match(res.text, /Members only/, label);
}

test("gateway notice has the no-site look, a real lns:// link, and holds against path tricks, HEAD and Range", async () => {
  const { gateway, membersList } = await gatedGateway({ withGateTexts: true });
  const host = "alice.nameswallet.app";
  const notice = await invokeGateway(gateway, { host, path: "/members/" });
  assert.equal(notice.status, 200);
  assert.match(notice.text, /<a class="btn primary" href="lns:\/\/alice\/members\/">Open in the Names Browser<\/a>/);
  assert.match(notice.text, /--accent:#1d5bbf/, "same palette as the no-site page");
  assert.match(notice.text, /<html lang="en">/);
  assert.equal(/<script/i.test(notice.text), false);
  assert.match(notice.headers["content-security-policy"], /script-src 'none'/);

  const opaque = membersList.entries.find((e) => e.name.startsWith("g-")).name;
  const tricks = [
    "/members/index.html",
    `/members/${opaque}`,
    "/%6Dembers/",
    "/%6dembers/index.html",
    "//members/",
    "/members//index.html",
    "/members/../members/index.html",
    "/./members/",
    "/Members/",
    "/MEMBERS/index.html",
    "/members/%2e%2e/members/",
    "/lns-gate.ring",
    `/members/${GATE_MAP_FILENAME}`,
  ];
  for (const path of tricks) {
    assertNoticeOrRefusal(await invokeGateway(gateway, { host, path }), path);
  }
  const head = await invokeGateway(gateway, { method: "HEAD", host, path: "/members/index.html" });
  assert.equal(head.status, 200);
  assert.equal(head.body.length, 0);
  assert.match(head.headers["content-type"], /text\/html/);
  const ranged = await invokeGateway(gateway, { host, path: `/members/${opaque}`, headers: { Range: "bytes=0-4" } });
  assert.equal(ranged.status, 200, "a Range request gets the whole notice, never a slice of ciphertext");
  assert.equal(ranged.headers["content-range"], undefined);
  assertNoticeOrRefusal(ranged, "range");

  // The public part of the same site is unaffected.
  const home = await invokeGateway(gateway, { host, path: "/" });
  assert.equal(home.status, 200);
  assert.match(home.text, /Public Front Page/);
});

test("ciphertext never loads over HTTPS even when the record lacks the gate texts", async () => {
  const { gateway, membersList } = await gatedGateway({ withGateTexts: false });
  const host = "alice.nameswallet.app";
  const opaque = membersList.entries.find((e) => e.name.startsWith("g-")).name;
  for (const path of [`/members/${opaque}`, `/members/${GATE_MAP_FILENAME}`, "/lns-gate.ring"]) {
    const res = await invokeGateway(gateway, { host, path });
    assertNoticeOrRefusal(res, path);
  }
  const home = await invokeGateway(gateway, { host, path: "/" });
  assert.equal(home.status, 200);
  assert.match(home.text, /Public Front Page/);
  // The raw route still hands apps the ciphertext bytes.
  const raw = await invokeGateway(gateway, { host, path: `/.lns/raw/${membersList.byName[opaque].cid}` });
  assert.equal(raw.status, 200);
  assert.equal(raw.body.subarray(0, 5).toString("latin1"), "LNSG1");
});

test("static snapshots drop members' files and the ring, and put the notice in each gated folder", async () => {
  const { stripGatedFromSnapshot } = await import("../snapshot.mjs");
  const files = new Map([
    ["/index.html", Buffer.from("<p>public</p>")],
    ["/members/index.html", Buffer.from("<p>Private essay.</p>")],
    ["/members/g-0011223344556677.bin", Buffer.concat([GATE_FILE_MAGIC, Buffer.alloc(40)])],
    ["/lns-gate.ring", Buffer.concat([GATE_RING_MAGIC, Buffer.alloc(80)])],
    ["/other/stray.bin", Buffer.concat([GATE_FILE_MAGIC, Buffer.alloc(40)])],
  ]);
  const gated = stripGatedFromSnapshot(
    { name: "alice", files },
    { gate: "nft", "gate.collection": COLLECTION_ID, "gate.paths": "members/" },
  );
  assert.deepEqual([...gated.files.keys()].sort(), ["/index.html", "/members/index.html"]);
  const notice = gated.files.get("/members/index.html").toString("utf-8");
  assert.match(notice, /Members only/);
  assert.equal(notice.includes("Private essay"), false);
  // No gate texts: ciphertext is still dropped, everything else stays.
  const ungated = stripGatedFromSnapshot({ name: "alice", files }, {});
  assert.deepEqual([...ungated.files.keys()].sort(), ["/index.html", "/members/index.html"]);
});

test("lns publish refuses the plaintext https deploy on a gated site unless lns.json says it leaves the gated folders out", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-gate-https-cfg-"));
  try {
    const repoDir = await realpath(workDir);
    await mkdir(join(repoDir, "site", "members"), { recursive: true });
    await writeFile(join(repoDir, "site", "index.html"), cleanPage("Alice", "<h1>Home</h1>"), "utf-8");
    await writeFile(join(repoDir, "site", "members", "index.html"), cleanPage("Members", "<p>Private essay.</p>"), "utf-8");
    const base = {
      name: "alice",
      folder: "site",
      storage: FAKE_STORAGE_HOST,
      rpc: FAKE_RPC_URL,
      https: { url: "https://alice.example", command: "./deploy.sh" },
    };
    const cfgPath = join(repoDir, "lns.json");
    await writeFile(cfgPath, JSON.stringify({ ...base, gate: { collection: COLLECTION_ID, paths: ["members/"], nftProgram: NFT_PROGRAM } }), "utf-8");
    const ran = [];
    const runCommand = async (cmd) => {
      ran.push(cmd);
      return { code: 0 };
    };
    for (const httpsOnly of [false, true]) {
      await assert.rejects(
        () => singlePublish({ configPath: cfgPath, cwd: repoDir, dryRun: true, httpsOnly, yes: true, runCommand, log: () => {} }),
        /members-only folders \(\/members\/\).*plain text.*httpsExcludesGated.*Nothing was uploaded/s,
      );
    }
    assert.deepEqual(ran, [], "the https command never ran");
    const cfg = await loadConfig(cfgPath);
    assert.equal(cfg.gate.httpsExcludesGated, false);
    await writeFile(
      cfgPath,
      JSON.stringify({ ...base, gate: { collection: COLLECTION_ID, paths: ["members/"], nftProgram: NFT_PROGRAM, httpsExcludesGated: true } }),
      "utf-8",
    );
    assert.equal((await loadConfig(cfgPath)).gate.httpsExcludesGated, true);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("epoch chain vectors match lez_nft_core (head_commit, prev_epoch_key)", () => {
  const k = Buffer.alloc(32, 0x42);
  assert.equal(computeHeadCommitHex(k), "00a2a6447c79de1fa487e0d191b76b89a73646852c6ff648a03ee990a2cdafd4");
  assert.equal(prevEpochKey(k).toString("hex"), "d14e5de090252a2f1417b8e8aba4e3e8e9ca82381672c761f5fb24142abbc14a");
});

test("a real snapshot of a gated site keeps its public pages and never writes members' files", async () => {
  const { fetchAndVerifySite } = await import("../snapshot.mjs");
  const dir = await mkdtemp(join(tmpdir(), "lns-gate-snap-"));
  try {
    await mkdir(join(dir, "members"), { recursive: true });
    await writeFile(join(dir, "index.html"), cleanPage("Alice", "<h1>Public Front Page</h1>"), "utf-8");
    await writeFile(join(dir, "members", "index.html"), cleanPage("Members", "<p>Private essay.</p>"), "utf-8");
    const keys = generateHolderKeyPair();
    const fake = createFakeStorageEnv();
    const storage = new StorageClient(FAKE_STORAGE_API, { fetchImpl: fake.fetchImpl });
    const pub = await publishSite(dir, "alice", {
      storage,
      noDiff: true,
      gate: {
        collection: COLLECTION_ID,
        paths: ["members/"],
        epoch: 1,
        epochKey: deriveEpochKey(COLLECTION_ID, Buffer.from(SEED_HEX, "hex"), 1, 64),
        holders: [{ tokenId: TOKEN_ALICE, serial: 1, holderKey: keys.publicKey, expires: null }],
      },
    });
    const { id, key } = await deriveName("alice");
    const texts = {
      cid: pub.rootCid,
      "cid.sha256": pub.rootSha256,
      "cid.type": "links",
      gate: "nft",
      "gate.collection": COLLECTION_ID,
      "gate.paths": "members/",
    };
    const accounts = new Map([
      [
        recordAddress(DEFAULT_CONFIG.registry, id),
        encodeNameRecord({ version: 6, sealed: seal(key, encodeProfile({ name: "alice", texts }), "record") }),
      ],
    ]);
    const fetchImpl = async (url, init = {}) => {
      if (String(url) === FAKE_RPC_URL) {
        const body = JSON.parse(init.body || "{}");
        const { account_id, program_account_id } = body.params[0];
        const stateBytes = accounts.get(account_id);
        const result = stateBytes ? { data: { actor_states: { [program_account_id]: Array.from(stateBytes) } } } : null;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return fake.fetchImpl(url, init);
    };
    const site = await fetchAndVerifySite("alice", {
      sequencer: FAKE_RPC_URL,
      registry: DEFAULT_CONFIG.registry,
      storage,
      fetchImpl,
    });
    const paths = [...site.files.keys()].sort();
    assert.ok(paths.includes("/index.html"));
    assert.ok(paths.includes("/members/index.html"));
    assert.equal(paths.some((p) => p.startsWith("/members/") && p !== "/members/index.html"), false, paths.join(","));
    assert.equal(paths.some((p) => p.startsWith("/lns-gate.ring")), false);
    for (const [p, bytes] of site.files) {
      assert.equal(bytes.subarray(0, 5).toString("latin1") === "LNSG1", false, p);
      assert.equal(bytes.includes(Buffer.from("Private essay")), false, p);
    }
    assert.match(site.files.get("/members/index.html").toString("utf-8"), /Members only/);
    assert.match(site.files.get("/index.html").toString("utf-8"), /Public Front Page/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("no HTTPS route ever yields members' plain text: gateway pages, folder lists, raw route, snapshots, and the https deploy (verified)", async () => {
  const MARK = "SECRET-MARKER-7f3a";
  const workDir = await mkdtemp(join(tmpdir(), "lns-gate-never-"));
  try {
    const repoDir = await realpath(workDir);
    const siteDir = join(repoDir, "site");
    await mkdir(join(siteDir, "members", "sub"), { recursive: true });
    await writeFile(join(siteDir, "index.html"), cleanPage("Alice", "<h1>Public Front Page</h1>"), "utf-8");
    await writeFile(join(siteDir, "members", "index.html"), cleanPage("Members", `<p>${MARK} index</p>`), "utf-8");
    await writeFile(join(siteDir, "members", "essay.html"), cleanPage("Essay", `<p>${MARK} essay</p>`), "utf-8");
    await writeFile(join(siteDir, "members", "sub", "deep.html"), cleanPage("Deep", `<p>${MARK} deep</p>`), "utf-8");
    const plainNames = ["essay.html", "deep.html", "sub/"];
    const leaksIn = (buf) => buf.includes(Buffer.from(MARK)) || plainNames.some((n) => buf.includes(Buffer.from(n)));

    // Chain: one live ticket; storage: fake.
    const aliceKeys = generateHolderKeyPair();
    const houseKeys = generateHolderKeyPair();
    const accounts = new Map();
    putGatedCollection(accounts, {
      collectionId: COLLECTION_ID,
      houseKey: houseKeys.publicKey,
      tickets: [{ tokenId: TOKEN_ALICE, holderKey: aliceKeys.publicKey, expires: null }],
    });
    const fake = createFakeStorageEnv();
    const httpsServed = new Map(); // path -> bytes on the user's own https host
    const fetchImpl = async (url, init = {}) => {
      const u = String(url);
      if (u === FAKE_RPC_URL) {
        const body = JSON.parse(init.body || "{}");
        const { account_id, program_account_id } = body.params[0];
        const stateBytes = accounts.get(account_id);
        const result = stateBytes ? { data: { actor_states: { [program_account_id]: Array.from(stateBytes) } } } : null;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (u.startsWith("https://alice.example")) {
        const path = decodeURIComponent(new URL(u).pathname);
        const bytes = httpsServed.get(path);
        return bytes ? new Response(bytes, { status: 200 }) : new Response("not found", { status: 404 });
      }
      return fake.fetchImpl(url, init);
    };
    const cfgPath = join(repoDir, "lns.json");
    await writeFile(
      cfgPath,
      JSON.stringify({
        name: "alice",
        folder: "site",
        storage: FAKE_STORAGE_HOST,
        rpc: FAKE_RPC_URL,
        https: { url: "https://alice.example", command: "./deploy.sh" },
        gate: {
          collection: COLLECTION_ID,
          paths: ["members/"],
          nftProgram: NFT_PROGRAM,
          seedFile: "../seed.hex",
          stateFile: ".gate-state.json",
          httpsExcludesGated: true,
        },
      }),
      "utf-8",
    );
    const runNames = async (_bin, args) => {
      const texts = {};
      for (let i = 2; i < args.length; i += 1) {
        if (args[i] === "--cid") texts.cid = args[++i];
        else if (args[i] === "--set") {
          const kv = args[++i];
          texts[kv.slice(0, kv.indexOf("="))] = kv.slice(kv.indexOf("=") + 1);
        }
      }
      const { id, key } = await deriveName("alice");
      accounts.set(
        recordAddress(DEFAULT_CONFIG.registry, id),
        encodeNameRecord({ version: 6, sealed: seal(key, encodeProfile({ name: "alice", texts }), "record") }),
      );
      return { code: 0, signal: null, stdout: "", stderr: "", error: null };
    };
    const runLezNft = async () => ({ code: 0, signal: null, stdout: "", stderr: "", error: null });

    // 1. The https deploy is VERIFIED: a host that serves a members' file in plain text fails the publish.
    let deployLeaks = true;
    const runCommand = async () => {
      httpsServed.clear();
      httpsServed.set("/index.html", await readFile(join(siteDir, "index.html")));
      if (deployLeaks) httpsServed.set("/members/essay.html", await readFile(join(siteDir, "members", "essay.html")));
      return { code: 0 };
    };
    const opts = { configPath: cfgPath, cwd: repoDir, yes: true, fetchImpl, runNames, runLezNft, runCommand, log: () => {}, now: () => 1_000_000 };
    const leaked = await singlePublish(opts);
    assert.equal(leaked.ok, false);
    assert.equal(leaked.failedStep, "https");
    assert.match(leaked.message, /plain text: https:\/\/alice\.example\/members\/essay\.html/);
    // 2. A deploy that leaves the gated folders out passes the probe of every members' URL.
    deployLeaks = false;
    const clean = await singlePublish(opts);
    assert.notEqual(clean.failedStep, "https", clean.message);
    assert.deepEqual(clean.steps.https.gateProbe.leaks, []);
    assert.equal(clean.steps.https.gateProbe.checked, 4, "index.html, /members/, essay.html, sub/deep.html");

    // 3. The HTTPS gateway: every plain path, folder URL, opaque file, the map and the ring.
    const { id, key } = await deriveName("alice");
    const derived = { id, key };
    const gateway = createGatewayHandler({
      configOverrides: { domain: "nameswallet.app", sequencer: FAKE_RPC_URL, storageApi: FAKE_STORAGE_API },
      fetchImpl,
      deriveFn: () => derived,
    });
    const host = "alice.nameswallet.app";
    const rootText = clean.steps.lnsUpload.rootText;
    const rootList = parseLinksList(rootText);
    const membersList = parseLinksList(new TextDecoder().decode(fake.blobs.get(rootList.byName["members"].cid).bytes));
    const paths = [
      "/members", "/members/", "/members/index.html", "/members/essay.html", "/members/sub/", "/members/sub/deep.html",
      "/lns-gate.ring", ...membersList.entries.map((e) => `/members/${e.name}`),
    ];
    for (const path of paths) {
      const res = await invokeGateway(gateway, { host, path });
      assert.equal(leaksIn(res.body), false, `gateway ${path}`);
      assert.notEqual(res.body.subarray(0, 5).toString("latin1"), "LNSG1", `gateway ${path} served ciphertext`);
    }
    // 4. The raw route serves every blob of the tree, folder lists included: ciphertext and opaque names only.
    const cids = [];
    const walk = (list) => {
      for (const e of list.entries) {
        cids.push(e.cid);
        const blob = fake.blobs.get(e.cid);
        const sub = blob && parseLinksList(new TextDecoder().decode(blob.bytes));
        if (sub && sub.ok) walk(sub);
      }
    };
    walk(rootList);
    assert.ok(cids.length >= 5);
    for (const cid of cids) {
      const res = await invokeGateway(gateway, { host, path: `/.lns/raw/${cid}` });
      assert.equal(res.status, 200, cid);
      assert.equal(leaksIn(res.body), false, `raw ${cid}`);
    }
    // 5. Static snapshots.
    const { fetchAndVerifySite } = await import("../snapshot.mjs");
    const storage = new StorageClient(FAKE_STORAGE_API, { fetchImpl: fake.fetchImpl });
    const site = await fetchAndVerifySite("alice", { sequencer: FAKE_RPC_URL, registry: DEFAULT_CONFIG.registry, storage, fetchImpl });
    for (const [p, bytes] of site.files) assert.equal(leaksIn(bytes), false, `snapshot ${p}`);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});
