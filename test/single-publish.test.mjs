import test from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, stat, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";

import {
  DEFAULT_CONFIG,
  deriveName,
  encodeNameRecord,
  encodeProfile,
  recordAddress,
  resolveName,
  seal,
  sha256Hex,
} from "../derive.mjs";
import { inspectIconBytes } from "../icon.mjs";
import { parseLinksList, walkLinksTree } from "../links.mjs";
import { runLnsCli } from "../lns.mjs";
import {
  checkSiteFolder,
  loadConfig,
  parseSinglePublishArgs,
  singlePublish,
  verifyPublishedSite,
} from "../single-publish.mjs";
import { normalizeStorageApiUrl, StorageClient } from "../storage.mjs";

const FAKE_STORAGE_HOST = "fake://storage:18183";
const FAKE_STORAGE_API = "fake://storage:18183/api/storage/v1";
const FAKE_RPC_URL = "fake://lez-rpc";
const FAKE_HTTPS_URL = "https://example-site.test";

function makePng(width, height, totalBytes = 64) {
  const buf = Buffer.alloc(Math.max(33, totalBytes), 0);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  buf[24] = 8;
  buf[25] = 6;
  return buf;
}

function makeJpeg(width, height) {
  const buf = Buffer.alloc(2 + 2 + 16 + 2 + 11 + 2, 0);
  let o = 0;
  buf[o++] = 0xff;
  buf[o++] = 0xd8; // SOI
  buf[o++] = 0xff;
  buf[o++] = 0xe0; // APP0
  buf.writeUInt16BE(16, o);
  o += 16;
  buf[o++] = 0xff;
  buf[o++] = 0xc0; // SOF0
  buf.writeUInt16BE(11, o);
  buf[o + 2] = 8;
  buf.writeUInt16BE(height, o + 3);
  buf.writeUInt16BE(width, o + 5);
  buf[o + 7] = 3;
  o += 11;
  buf[o++] = 0xff;
  buf[o++] = 0xd9; // EOI
  return buf;
}

function makeGif(width, height) {
  const buf = Buffer.alloc(14, 0);
  buf.write("GIF89a", 0, "ascii");
  buf.writeUInt16LE(width, 6);
  buf.writeUInt16LE(height, 8);
  return buf;
}

function makeWebpLossy(width, height) {
  const buf = Buffer.alloc(32, 0);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(24, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8 ", 12, "ascii");
  buf.writeUInt32LE(12, 16);
  buf[20] = 0x00;
  buf[23] = 0x9d;
  buf[24] = 0x01;
  buf[25] = 0x2a;
  buf.writeUInt16LE(width & 0x3fff, 26);
  buf.writeUInt16LE(height & 0x3fff, 28);
  return buf;
}

function makeWebpLossless(width, height) {
  const buf = Buffer.alloc(28, 0);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(20, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8L", 12, "ascii");
  buf.writeUInt32LE(8, 16);
  buf[20] = 0x2f;
  const bits = (((width - 1) & 0x3fff) | (((height - 1) & 0x3fff) << 14)) >>> 0;
  buf.writeUInt32LE(bits, 21);
  return buf;
}

function makeWebpExtended(width, height) {
  const buf = Buffer.alloc(30, 0);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(22, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8X", 12, "ascii");
  buf.writeUInt32LE(10, 16);
  const wm1 = width - 1;
  const hm1 = height - 1;
  buf[24] = wm1 & 0xff;
  buf[25] = (wm1 >>> 8) & 0xff;
  buf[26] = (wm1 >>> 16) & 0xff;
  buf[27] = hm1 & 0xff;
  buf[28] = (hm1 >>> 8) & 0xff;
  buf[29] = (hm1 >>> 16) & 0xff;
  return buf;
}

function makeIco() {
  return Buffer.from([0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00]);
}

async function pathExists(p) {
  try {
    await stat(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Creates an isolated offline environment with:
 * - fake Logos Storage (strictly requires `/api/storage/v1` prefix, returning 404 without it),
 * - fake LEZ 0.4 RPC (using real Argon2id + AES-256-GCM record sealing),
 * - real spawned fake `https.command` script deploying `<folder>` to an in-temp `remoteDir`,
 * - real spawned fake `names` CLI executable writing profile updates (including `--avatar`) to `chainStateFile`,
 * - fake HTTPS fetcher serving `FAKE_HTTPS_URL` directly from `remoteDir`.
 * Zero network calls.
 */
async function createTestHarness(
  workDir,
  {
    name = "nameswallet",
    folder = "site",
    exclude = ["_headers"],
    icon = undefined,
    lns = undefined,
    storageUrl = FAKE_STORAGE_HOST, // deliberately bare (no /api/storage/v1) by default
    programId = DEFAULT_CONFIG.registry,
    discover = undefined,
  } = {},
) {
  const realWorkDir = await realpath(workDir);
  const repoDir = join(realWorkDir, "repo");
  const siteDir = join(repoDir, folder);
  const remoteDir = join(realWorkDir, "remote-https");
  const binDir = join(realWorkDir, "bin");
  const httpsLogFile = join(realWorkDir, "https-invocations.json");
  const namesLogFile = join(realWorkDir, "names-invocations.json");
  const chainStateFile = join(realWorkDir, "chain-state.json");
  const httpsFailFlag = join(realWorkDir, "fail-https");
  const namesFailFlag = join(realWorkDir, "fail-names");

  await mkdir(siteDir, { recursive: true });
  await mkdir(remoteDir, { recursive: true });
  await mkdir(binDir, { recursive: true });

  // Fake https deploy script (invoked via `https.command` with shell: true)
  const httpsScriptPath = join(binDir, "fake-https-deploy.mjs");
  const httpsScript = `
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const logFile = ${JSON.stringify(httpsLogFile)};
const failFlag = ${JSON.stringify(httpsFailFlag)};
const srcDir = ${JSON.stringify(siteDir)};
const dstDir = ${JSON.stringify(remoteDir)};

let entries = [];
if (existsSync(logFile)) {
  entries = JSON.parse(readFileSync(logFile, "utf-8"));
}
entries.push({
  cwd: process.cwd(),
  LNS_ROOT_CID: process.env.LNS_ROOT_CID ?? null,
  LNS_ROOT_SHA256: process.env.LNS_ROOT_SHA256 ?? null,
});
writeFileSync(logFile, JSON.stringify(entries, null, 2));

if (existsSync(failFlag)) {
  process.stderr.write("fake https deploy failed\\n");
  process.exit(1);
}

rmSync(dstDir, { recursive: true, force: true });
mkdirSync(dstDir, { recursive: true });
cpSync(srcDir, dstDir, { recursive: true });
process.exit(0);
`;
  await writeFile(httpsScriptPath, httpsScript, "utf-8");

  // Fake `names` CLI implementation + #!/bin/sh wrapper executable (handles spaces in process.execPath)
  const namesImplPath = join(binDir, "fake-names-impl.mjs");
  const namesImpl = `
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const logFile = ${JSON.stringify(namesLogFile)};
const chainFile = ${JSON.stringify(chainStateFile)};
const failFlag = ${JSON.stringify(namesFailFlag)};

function sniffImageMime(buf) {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return "image/png";
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xd8) return "image/jpeg";
  if (buf.length >= 6 && buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46) return "image/gif";
  if (buf.length >= 12 && buf[0] === 0x52 && buf[1] === 0x49 && buf[8] === 0x57 && buf[9] === 0x45) return "image/webp";
  return "application/octet-stream";
}

const argv = process.argv.slice(2);
let log = [];
if (existsSync(logFile)) {
  log = JSON.parse(readFileSync(logFile, "utf-8"));
}
log.push({ cwd: process.cwd(), argv });
writeFileSync(logFile, JSON.stringify(log, null, 2));

if (existsSync(failFlag)) {
  process.stderr.write("fake names CLI failed\\n");
  process.exit(1);
}

if (argv[0] === "profile" && argv[1]) {
  const targetName = argv[1];
  let cid = null;
  let avatarFile = null;
  const texts = {};
  const cleared = [];
  for (let i = 2; i < argv.length; i += 1) {
    if (argv[i] === "--cid" && argv[i + 1]) {
      cid = argv[i + 1];
      i += 1;
    } else if (argv[i] === "--set" && argv[i + 1]) {
      const kv = argv[i + 1];
      const eq = kv.indexOf("=");
      if (eq > 0) texts[kv.slice(0, eq)] = kv.slice(eq + 1);
      i += 1;
    } else if (argv[i] === "--avatar" && argv[i + 1]) {
      avatarFile = argv[i + 1];
      i += 1;
    } else if (argv[i] === "--clear" && argv[i + 1]) {
      cleared.push(argv[i + 1]);
      i += 1;
    }
  }
  if (cid) texts.cid = cid;
  if (avatarFile) {
    const absAvatar = resolve(process.cwd(), avatarFile);
    const bytes = readFileSync(absAvatar);
    texts.avatar = "data:" + sniffImageMime(bytes) + ";base64," + bytes.toString("base64");
  }
  let state = {};
  if (existsSync(chainFile)) {
    state = JSON.parse(readFileSync(chainFile, "utf-8"));
  }
  // Merge into existing profile texts so omitting --avatar preserves any existing avatar
  state[targetName] = Object.assign({}, state[targetName] || {}, texts);
  for (const key of cleared) delete state[targetName][key];
  writeFileSync(chainFile, JSON.stringify(state, null, 2));
}
process.exit(0);
`;
  await writeFile(namesImplPath, namesImpl, "utf-8");

  const namesBinPath = join(binDir, "fake-names");
  const shEsc = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
  await writeFile(
    namesBinPath,
    `#!/bin/sh\nexec ${shEsc(process.execPath)} ${shEsc(namesImplPath)} "$@"\n`,
    "utf-8",
  );
  await chmod(namesBinPath, 0o755);

  const httpsCommand = `"${process.execPath}" "${httpsScriptPath}"`;
  const configPath = join(repoDir, "lns.json");
  const cfgObj = {
    name,
    folder,
    exclude,
    storage: storageUrl,
    rpc: FAKE_RPC_URL,
    registry: programId,
    names: namesBinPath,
    https: {
      url: FAKE_HTTPS_URL,
      command: httpsCommand,
    },
  };
  if (icon !== undefined) cfgObj.icon = icon;
  if (lns !== undefined) cfgObj.lns = lns;
  if (discover !== undefined) cfgObj.discover = discover;
  await writeFile(configPath, JSON.stringify(cfgObj, null, 2) + "\n", "utf-8");

  // In-memory fake Logos Storage + LEZ 0.4 accounts
  const blobs = new Map();
  const uploads = [];
  const storageRequests = [];
  const accounts = new Map();
  let cidSeq = 0;
  let lastSyncedChainJson = "";

  async function setOnChainName(targetName, texts, { syncDisk = true } = {}) {
    const { id, key } = await deriveName(targetName);
    const addr = recordAddress(programId, id);
    const sealed = seal(key, encodeProfile({ name: targetName, texts }), "record");
    accounts.set(addr, encodeNameRecord({ version: 6, sealed }));
    if (syncDisk) {
      let state = {};
      if (await pathExists(chainStateFile)) {
        state = JSON.parse(await readFile(chainStateFile, "utf-8"));
      }
      state[targetName] = { ...texts };
      const serialized = JSON.stringify(state, null, 2);
      lastSyncedChainJson = serialized;
      await writeFile(chainStateFile, serialized, "utf-8");
    }
    return addr;
  }

  async function syncChainFromDisk() {
    if (!(await pathExists(chainStateFile))) return;
    const raw = await readFile(chainStateFile, "utf-8");
    if (raw === lastSyncedChainJson) return;
    lastSyncedChainJson = raw;
    const parsed = JSON.parse(raw);
    for (const [n, texts] of Object.entries(parsed)) {
      await setOnChainName(n, texts, { syncDisk: false });
    }
  }

  async function fetchImpl(url, init = {}) {
    const target = String(url);
    const method = (init.method || "GET").toUpperCase();

    // 1. Fake LEZ 0.4 JSON-RPC
    if (target === FAKE_RPC_URL) {
      await syncChainFromDisk();
      const body = JSON.parse(init.body || "{}");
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

    // 2. Fake Logos Storage (strictly requires `/api/storage/v1` prefix!)
    if (target.startsWith(FAKE_STORAGE_HOST)) {
      storageRequests.push({ method, url: target });
      if (!target.startsWith(FAKE_STORAGE_API)) {
        return new Response("not found (missing /api/storage/v1)", { status: 404 });
      }
      const route = target.slice(FAKE_STORAGE_API.length);

      if (route === "/debug/info" && method === "GET") {
        return new Response(
          JSON.stringify({
            id: "16Uiu2HAmRealTestStorageNode111111111111111111",
            mock: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (route === "/data" && method === "POST") {
        const ct = String(init.headers?.["Content-Type"] || "");
        if (ct.includes(";")) {
          return new Response(`unsupported content-type: ${ct}`, { status: 422 });
        }
        const bytes = Buffer.from(init.body);
        const hash = sha256Hex(bytes);
        cidSeq += 1;
        const cid = `z4W2jPub${String(cidSeq).padStart(4, "0")}${hash.slice(0, 20)}`;
        blobs.set(cid, { bytes, contentType: ct });
        uploads.push({ cid, contentType: ct, size: bytes.length, sha256: hash });
        return new Response(cid, { status: 200, headers: { "Content-Type": "text/plain" } });
      }

      const dm = route.match(/^\/data\/([A-Za-z0-9]+)(?:\/network\/stream)?$/);
      if (dm && method === "GET") {
        const item = blobs.get(dm[1]);
        if (!item) return new Response("not found", { status: 404 });
        return new Response(item.bytes, {
          status: 200,
          headers: { "Content-Type": item.contentType },
        });
      }

      return new Response("not found", { status: 404 });
    }

    // 3. Fake HTTPS host served from `remoteDir`
    if (target.startsWith(FAKE_HTTPS_URL)) {
      const urlObj = new URL(target);
      let rel = decodeURIComponent(urlObj.pathname).replace(/^\/+/, "");
      if (!rel || rel.endsWith("/")) rel += "index.html";
      const filePath = join(remoteDir, rel);
      if (!(await pathExists(filePath))) {
        return new Response("not found", { status: 404 });
      }
      const st = await stat(filePath);
      const actualPath = st.isDirectory() ? join(filePath, "index.html") : filePath;
      if (!(await pathExists(actualPath))) {
        return new Response("not found", { status: 404 });
      }
      const bytes = await readFile(actualPath);
      const ext = extname(actualPath).toLowerCase();
      const ct =
        ext === ".json"
          ? "application/json; charset=utf-8"
          : ext === ".html"
            ? "text/html; charset=utf-8"
            : "application/octet-stream";
      return new Response(bytes, { status: 200, headers: { "Content-Type": ct } });
    }

    throw new Error(`unexpected fetch URL in offline test: ${target}`);
  }

  async function readHttpsLog() {
    if (!(await pathExists(httpsLogFile))) return [];
    return JSON.parse(await readFile(httpsLogFile, "utf-8"));
  }

  async function readNamesLog() {
    if (!(await pathExists(namesLogFile))) return [];
    return JSON.parse(await readFile(namesLogFile, "utf-8"));
  }

  async function setHttpsFail(shouldFail) {
    if (shouldFail) await writeFile(httpsFailFlag, "1");
    else await rm(httpsFailFlag, { force: true });
  }

  async function setNamesFail(shouldFail) {
    if (shouldFail) await writeFile(namesFailFlag, "1");
    else await rm(namesFailFlag, { force: true });
  }

  async function walkPublishedTree(rootCid) {
    const rootBlob = blobs.get(rootCid);
    assert.ok(rootBlob, `missing root CID ${rootCid} in fake storage`);
    const rootList = parseLinksList(rootBlob.bytes.toString("utf-8"));
    assert.equal(rootList.ok, true);
    const loader = async (cid) => {
      const b = blobs.get(cid);
      assert.ok(b, `missing subfolder CID ${cid} in fake storage`);
      return { list: parseLinksList(b.bytes.toString("utf-8")), sha256: sha256Hex(b.bytes) };
    };
    return walkLinksTree(rootList, loader, { rootCid, rootSha256: sha256Hex(rootBlob.bytes) });
  }

  return {
    repoDir,
    siteDir,
    remoteDir,
    configPath,
    namesBinPath,
    httpsCommand,
    blobs,
    uploads,
    storageRequests,
    accounts,
    fetchImpl,
    setOnChainName,
    readHttpsLog,
    readNamesLog,
    setHttpsFail,
    setNamesFail,
    walkPublishedTree,
  };
}

async function writeSampleSite(siteDir) {
  await mkdir(join(siteDir, "assets"), { recursive: true });
  await mkdir(join(siteDir, "browser", "files"), { recursive: true });
  await writeFile(
    join(siteDir, "index.html"),
    "<!doctype html><html><head><title>Names Wallet</title></head><body><h1>Home</h1></body></html>",
  );
  await writeFile(join(siteDir, "assets", "site.css"), "body { color: #111; }\n");
  await writeFile(
    join(siteDir, "browser", "index.html"),
    "<!doctype html><html><body><h1>Browser</h1></body></html>",
  );
  await writeFile(join(siteDir, "browser", "files", "app.lgx"), Buffer.from("LGX-BINARY-V1"));
  await writeFile(join(siteDir, "_headers"), "/*\n  X-Frame-Options: DENY\n");
}

test("storage URL accepts both bare host and /api/storage/v1 without 404", async () => {
  assert.equal(normalizeStorageApiUrl(""), "");
  assert.equal(normalizeStorageApiUrl("http://127.0.0.1:18183"), "http://127.0.0.1:18183/api/storage/v1");
  assert.equal(normalizeStorageApiUrl("http://127.0.0.1:18183/"), "http://127.0.0.1:18183/api/storage/v1");
  assert.equal(
    normalizeStorageApiUrl("http://127.0.0.1:18183/api/storage/v1"),
    "http://127.0.0.1:18183/api/storage/v1",
  );
  assert.equal(
    normalizeStorageApiUrl("http://127.0.0.1:18183/api/storage/v1/"),
    "http://127.0.0.1:18183/api/storage/v1",
  );

  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-url-"));
  try {
    const h = await createTestHarness(workDir);
    const bareClient = new StorageClient(FAKE_STORAGE_HOST, { fetchImpl: h.fetchImpl });
    const fullClient = new StorageClient(FAKE_STORAGE_API, { fetchImpl: h.fetchImpl });

    assert.equal(bareClient.baseUrl, FAKE_STORAGE_API);
    assert.equal(fullClient.baseUrl, FAKE_STORAGE_API);

    const up1 = await bareClient.upload(Buffer.from("hello bare"), { filename: "a.txt", contentType: "text/plain" });
    const dl1 = await bareClient.download(up1.cid, { expectedSha256: up1.sha256 });
    assert.equal(Buffer.from(dl1.bytes).toString("utf-8"), "hello bare");

    const up2 = await fullClient.upload(Buffer.from("hello full"), { filename: "b.txt", contentType: "text/plain" });
    const dl2 = await fullClient.download(up2.cid, { expectedSha256: up2.sha256 });
    assert.equal(Buffer.from(dl2.bytes).toString("utf-8"), "hello full");

    // Every single storage request used the `/api/storage/v1` prefix (zero 404s)
    assert.ok(h.storageRequests.length >= 6);
    assert.ok(h.storageRequests.every((r) => r.url.startsWith(FAKE_STORAGE_API)));
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("full run, no-op second run, and one-file incremental update re-uploading only that file and ancestors", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-full-"));
  try {
    const h = await createTestHarness(workDir, { storageUrl: FAKE_STORAGE_HOST });
    await writeSampleSite(h.siteDir);

    const logs1 = [];
    const t1 = Date.parse("2026-11-25T10:00:00.000Z");

    // 1. Full publish run (with confirmation callback verifying command & expected fee)
    const confirmCalls = [];
    const res1 = await singlePublish({
      cwd: h.repoDir,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: (line) => logs1.push(line),
      now: () => t1,
      confirm: async (info) => {
        confirmCalls.push(info);
        return true;
      },
    });

    assert.equal(res1.ok, true, res1.message);
    assert.equal(res1.failedStep, null);
    assert.equal(res1.ahead, null);
    assert.ok(res1.rootCid);
    assert.ok(res1.rootSha256);
    assert.equal(res1.message, `https and lns:// both serve root ${res1.rootCid}`);

    // 4 non-excluded files + 4 folder lists (/, /assets, /browser, /browser/files) = 8 uploads
    assert.equal(res1.steps.lnsUpload.uploadedFiles.length, 4);
    assert.equal(res1.steps.lnsUpload.uploadedFolders.length, 4);
    assert.equal(h.uploads.length, 8);

    // Proof file written and KEPT on disk with exact schema
    const proofPath = join(h.siteDir, ".well-known", "lns.json");
    assert.equal(await pathExists(proofPath), true);
    const localProof = JSON.parse(await readFile(proofPath, "utf-8"));
    assert.deepEqual(localProof, {
      version: 1,
      name: "nameswallet",
      rootCid: res1.rootCid,
      rootSha256: res1.rootSha256,
      publishedAt: "2026-11-25T10:00:00.000Z",
    });

    // https.command ran in repoDir with LNS_ROOT_CID & LNS_ROOT_SHA256
    const httpsLog1 = await h.readHttpsLog();
    assert.equal(httpsLog1.length, 1);
    assert.equal(httpsLog1[0].cwd, h.repoDir);
    assert.equal(httpsLog1[0].LNS_ROOT_CID, res1.rootCid);
    assert.equal(httpsLog1[0].LNS_ROOT_SHA256, res1.rootSha256);

    // Confirmation prompt received command + expected fee; names CLI invoked with exact args (no keys/passwords)
    assert.equal(confirmCalls.length, 1);
    assert.match(confirmCalls[0].expectedFee, /250,000/);
    assert.ok(confirmCalls[0].displayCommand.includes(res1.rootCid));

    const namesLog1 = await h.readNamesLog();
    assert.equal(namesLog1.length, 1);
    assert.deepEqual(namesLog1[0].argv, [
      "profile",
      "nameswallet",
      "--cid",
      res1.rootCid,
      "--set",
      `cid.sha256=${res1.rootSha256}`,
      "--set",
      "cid.type=links",
    ]);

    // 2. Second run with NO changes does NOTHING (0 uploads, proof untouched, no https deploy, no names tx)
    const past = new Date("2020-01-01T00:00:00.000Z");
    await utimes(proofPath, past, past);

    const res2 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
      now: () => Date.parse("2026-11-25T10:05:00.000Z"),
    });

    assert.equal(res2.ok, true, res2.message);
    assert.equal(res2.rootCid, res1.rootCid);
    assert.equal(res2.message, `https and lns:// both serve root ${res1.rootCid}`);
    assert.equal(res2.steps.lnsUpload.unchanged, true);
    assert.equal(res2.steps.lnsUpload.uploadedFiles.length, 0);
    assert.equal(res2.steps.lnsUpload.uploadedFolders.length, 0);
    assert.equal(h.uploads.length, 8); // 0 new uploads
    assert.equal(res2.steps.proof.written, false);
    assert.equal(res2.steps.proof.unchanged, true);
    assert.equal(Math.floor((await stat(proofPath)).mtimeMs), past.getTime()); // proof mtime untouched
    assert.equal(res2.steps.https.skipped, true);
    assert.equal((await h.readHttpsLog()).length, 1); // https command not re-run
    assert.equal(res2.steps.sign.skipped, true);
    assert.equal((await h.readNamesLog()).length, 1); // names CLI not re-run

    // 3. Change ONLY ONE file (`browser/files/app.lgx`) -> re-uploads that file + its 3 ancestor lists only
    await writeFile(join(h.siteDir, "browser", "files", "app.lgx"), Buffer.from("LGX-BINARY-V2"));

    const res3 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
      now: () => Date.parse("2026-11-25T10:10:00.000Z"),
    });

    assert.equal(res3.ok, true, res3.message);
    assert.notEqual(res3.rootCid, res1.rootCid);
    assert.equal(res3.message, `https and lns:// both serve root ${res3.rootCid}`);
    assert.deepEqual(
      res3.steps.lnsUpload.uploadedFiles.map((f) => f.path),
      ["/browser/files/app.lgx"],
    );
    assert.deepEqual(
      res3.steps.lnsUpload.uploadedFolders.map((d) => d.path),
      ["/browser/files", "/browser", "/"],
    );
    assert.deepEqual(
      res3.steps.lnsUpload.reusedFolders.map((d) => d.path),
      ["/assets"],
    );
    assert.equal(res3.steps.lnsUpload.reusedFiles.length, 3);
    assert.equal(h.uploads.length, 8 + 4); // 1 file + 3 ancestor lists
    assert.equal((await h.readHttpsLog()).length, 2);
    assert.equal((await h.readNamesLog()).length, 2);

    // Proof updated to new root
    const proof3 = JSON.parse(await readFile(proofPath, "utf-8"));
    assert.equal(proof3.rootCid, res3.rootCid);
    assert.equal(proof3.rootSha256, res3.rootSha256);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("https command failing stops before signing and reports LNS ahead; re-running recovers safely", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-https-fail-"));
  try {
    const h = await createTestHarness(workDir);
    await writeSampleSite(h.siteDir);
    await h.setHttpsFail(true);

    const res = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });

    assert.equal(res.ok, false);
    assert.equal(res.failedStep, "https");
    assert.equal(res.ahead, "lns");
    assert.equal(res.steps.sign, null);
    assert.equal((await h.readNamesLog()).length, 0); // NEVER invoked names CLI
    assert.match(res.message, /LNS is ahead/i);
    assert.match(res.message, /Stopped before on-chain signing/i);
    assert.equal(res.finishCommand, "lns publish");

    // Fix https.command and re-run -> succeeds cleanly
    await h.setHttpsFail(false);
    const recovered = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(recovered.ok, true, recovered.message);
    assert.equal(recovered.message, `https and lns:// both serve root ${recovered.rootCid}`);
    assert.equal((await h.readNamesLog()).length, 1);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("names CLI failing (and user declining confirmation) reports https ahead with exact finish command", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-names-fail-"));
  try {
    const h = await createTestHarness(workDir);
    await writeSampleSite(h.siteDir);
    await h.setNamesFail(true);

    const resFail = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });

    assert.equal(resFail.ok, false);
    assert.equal(resFail.failedStep, "sign");
    assert.equal(resFail.ahead, "https");
    assert.equal((await h.readHttpsLog()).length, 1); // https succeeded
    assert.equal((await h.readNamesLog()).length, 1); // names ran and exited 1
    assert.match(resFail.message, /https is ahead/i);
    assert.ok(resFail.finishCommand.includes(`profile nameswallet --cid ${resFail.rootCid}`));
    assert.ok(resFail.finishCommand.includes(`cid.sha256=${resFail.rootSha256}`));
    assert.ok(resFail.finishCommand.includes("cid.type=links"));

    // Declining confirmation stops before running names CLI and reports https ahead
    await h.setNamesFail(false);
    const resDeclined = await singlePublish({
      cwd: h.repoDir,
      yes: false,
      confirm: async () => false,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(resDeclined.ok, false);
    assert.equal(resDeclined.failedStep, "sign");
    assert.equal(resDeclined.ahead, "https");
    assert.equal(resDeclined.steps.sign.declined, true);
    assert.equal((await h.readNamesLog()).length, 1); // still 1 (not called again)
    assert.match(resDeclined.message, /https is ahead/i);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("--dry-run prints every step and command without uploading, writing, deploying, or signing", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-dry-"));
  try {
    const h = await createTestHarness(workDir);
    await writeSampleSite(h.siteDir);

    const logs = [];
    const res = await singlePublish({
      cwd: h.repoDir,
      dryRun: true,
      fetchImpl: h.fetchImpl,
      log: (line) => logs.push(line),
    });

    assert.equal(res.ok, true);
    assert.equal(res.dryRun, true);
    assert.equal(h.uploads.length, 0);
    assert.equal(await pathExists(join(h.siteDir, ".well-known", "lns.json")), false);
    assert.equal((await h.readHttpsLog()).length, 0);
    assert.equal((await h.readNamesLog()).length, 0);

    const output = logs.join("\n");
    assert.match(output, /\[1\/6\] Check:/);
    assert.match(output, /\[2\/6\] LNS upload:/);
    assert.match(output, /\[3\/6\] Proof:/);
    assert.match(output, /\[4\/6\] https:/);
    assert.match(output, /LNS_ROOT_CID=/);
    assert.match(output, /LNS_ROOT_SHA256=/);
    assert.match(output, /\[5\/6\] Sign:/);
    assert.match(output, /profile nameswallet/);
    assert.match(output, /250,000/);
    assert.match(output, /\[6\/6\] Verify:/);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("exclude list is honoured and .well-known never enters the LNS tree across multiple publishes", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-excl-"));
  try {
    const h = await createTestHarness(workDir, {
      exclude: ["_headers", "drafts/", "*.map"],
      storageUrl: FAKE_STORAGE_API, // with /api/storage/v1
    });
    await writeSampleSite(h.siteDir);
    await mkdir(join(h.siteDir, "drafts"), { recursive: true });
    await writeFile(join(h.siteDir, "drafts", "secret.html"), "<h1>Draft</h1>");
    await writeFile(join(h.siteDir, "assets", "site.css.map"), "{}");

    // Pre-existing .well-known files BEFORE publish must never enter the LNS tree
    await mkdir(join(h.siteDir, ".well-known"), { recursive: true });
    await writeFile(join(h.siteDir, ".well-known", "extra.txt"), "host-only");
    await writeFile(
      join(h.siteDir, ".well-known", "lns.json"),
      JSON.stringify({ version: 1, name: "nameswallet", rootCid: "zOld0000000", rootSha256: "0".repeat(64) }),
    );

    const res1 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res1.ok, true, res1.message);

    const tree1 = await h.walkPublishedTree(res1.rootCid);
    const lnsPaths1 = Array.from(tree1.files.keys()).sort();
    assert.deepEqual(lnsPaths1, [
      "/assets/site.css",
      "/browser/files/app.lgx",
      "/browser/index.html",
      "/index.html",
    ]);
    assert.ok(!lnsPaths1.some((p) => p.includes("_headers") || p.includes("drafts") || p.endsWith(".map")));
    assert.ok(!lnsPaths1.some((p) => p.includes(".well-known")));

    // Excluded `_headers` and `.well-known/lns.json` ARE present in the deployed https copy and kept locally
    assert.equal(await pathExists(join(h.remoteDir, "_headers")), true);
    assert.equal(await pathExists(join(h.remoteDir, ".well-known", "lns.json")), true);
    assert.equal(await pathExists(join(h.siteDir, ".well-known", "lns.json")), true);

    // Second publish after editing index.html: kept `.well-known/lns.json` STILL never enters LNS tree
    await writeFile(join(h.siteDir, "index.html"), "<!doctype html><html><body><h1>Home V2</h1></body></html>");
    const res2 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res2.ok, true, res2.message);
    const tree2 = await h.walkPublishedTree(res2.rootCid);
    assert.deepEqual(Array.from(tree2.files.keys()).sort(), lnsPaths1);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("check warnings, --strict, --lns-only, --https-only, verify drift detection, and CLI arg parsing", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-flags-"));
  try {
    const h = await createTestHarness(workDir);
    await writeSampleSite(h.siteDir);
    // Add a page with a browser-stripped meta refresh + external script -> warning (not error unless --strict)
    await writeFile(
      join(h.siteDir, "warn.html"),
      '<!doctype html><html><head><meta http-equiv="refresh" content="5"><script src="https://cdn.example/x.js"></script></head><body>Hi</body></html>',
    );

    const checkDefault = await checkSiteFolder(h.siteDir, { exclude: ["_headers"] });
    assert.equal(checkDefault.ok, true);
    assert.ok(checkDefault.warnings.some((w) => w.code === "stripped-meta-refresh"));
    assert.ok(checkDefault.warnings.some((w) => w.code === "blocked-external-subresource"));

    const checkStrict = await checkSiteFolder(h.siteDir, { exclude: ["_headers"], strict: true });
    assert.equal(checkStrict.ok, false);

    // --strict blocks publish at Step 1
    const blocked = await singlePublish({
      cwd: h.repoDir,
      strict: true,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.failedStep, "check");
    assert.equal(h.uploads.length, 0);

    // Without --strict, --lns-only succeeds (skips proof and https)
    const lnsOnly = await singlePublish({
      cwd: h.repoDir,
      lnsOnly: true,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(lnsOnly.ok, true, lnsOnly.message);
    assert.equal(lnsOnly.steps.proof.skipped, true);
    assert.equal(lnsOnly.steps.https.skipped, true);
    assert.equal((await h.readHttpsLog()).length, 0);
    assert.equal((await h.readNamesLog()).length, 1);

    // Verify now detects LNS is ahead of HTTPS
    const driftLnsAhead = await verifyPublishedSite({
      name: "nameswallet",
      httpsUrl: FAKE_HTTPS_URL,
      expectedCid: lnsOnly.rootCid,
      expectedSha256: lnsOnly.rootSha256,
      rpc: FAKE_RPC_URL,
      registry: DEFAULT_CONFIG.registry,
      fetchImpl: h.fetchImpl,
    });
    assert.equal(driftLnsAhead.ok, false);
    assert.equal(driftLnsAhead.status, "lns_ahead");
    assert.equal(driftLnsAhead.ahead, "lns");

    // --https-only brings HTTPS in sync without uploading or signing again
    const uploadsBeforeHttpsOnly = h.uploads.length;
    const httpsOnly = await singlePublish({
      cwd: h.repoDir,
      httpsOnly: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(httpsOnly.ok, true, httpsOnly.message);
    assert.equal(h.uploads.length, uploadsBeforeHttpsOnly);
    assert.equal((await h.readNamesLog()).length, 1);
    assert.equal((await h.readHttpsLog()).length, 1);

    // Verify now reports both synced
    const synced = await verifyPublishedSite({
      name: "nameswallet",
      httpsUrl: FAKE_HTTPS_URL,
      expectedCid: lnsOnly.rootCid,
      expectedSha256: lnsOnly.rootSha256,
      rpc: FAKE_RPC_URL,
      registry: DEFAULT_CONFIG.registry,
      fetchImpl: h.fetchImpl,
    });
    assert.equal(synced.ok, true);
    assert.equal(synced.message, `https and lns:// both serve root ${lnsOnly.rootCid}`);

    // Invalid filename blocks Step 1
    await writeFile(join(h.siteDir, "bad name.html"), "<h1>Bad</h1>");
    const badNameCheck = await checkSiteFolder(h.siteDir, { exclude: ["_headers"] });
    assert.equal(badNameCheck.ok, false);
    assert.ok(badNameCheck.errors.some((e) => /Invalid lns-links\/1 name/.test(e)));

    // loadConfig normalizes bare storage URL
    const cfg = await loadConfig(h.repoDir);
    assert.equal(cfg.storage, FAKE_STORAGE_API);

    // parseSinglePublishArgs checks flags, inline values, and rejects missing/unknown flags
    const parsed = parseSinglePublishArgs([
      "--dry-run",
      "--yes",
      "--strict",
      "--storage=http://127.0.0.1:18183",
      "--config",
      "lns.json",
    ]);
    assert.equal(parsed.flags.dryRun, true);
    assert.equal(parsed.flags.yes, true);
    assert.equal(parsed.flags.strict, true);
    assert.equal(parsed.flags.storage, "http://127.0.0.1:18183");
    assert.equal(parsed.flags.config, "lns.json");
    assert.throws(() => parseSinglePublishArgs(["--bogus"]), /Unknown flag/);
    assert.throws(() => parseSinglePublishArgs(["--config"]), /Missing value/);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("lns.mjs CLI routes `lns publish --dry-run`, legacy 2-arg mode, and --https-only before first LNS publish", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-cli-"));
  try {
    const h = await createTestHarness(workDir);
    await writeSampleSite(h.siteDir);

    // 1. `lns --help`
    const helpLogs = [];
    const helpCode = await runLnsCli(["--help"], { log: (l) => helpLogs.push(l), errLog: () => {} });
    assert.equal(helpCode, 0);
    assert.match(helpLogs.join("\n"), /Usage: lns <command>/);

    // 2. `lns publish --dry-run` via lns.mjs using lns.json in cwd
    const dryLogs = [];
    const dryCode = await runLnsCli(["publish", "--dry-run"], {
      cwd: h.repoDir,
      fetchImpl: h.fetchImpl,
      log: (l) => dryLogs.push(l),
      errLog: (l) => dryLogs.push(l),
    });
    assert.equal(dryCode, 0, dryLogs.join("\n"));
    assert.equal(h.uploads.length, 0);
    assert.match(dryLogs.join("\n"), /\[1\/6\] Check:/);
    assert.match(dryLogs.join("\n"), /\[6\/6\] Verify:/);

    // 3. Legacy 2-arg mode with inline `--storage=...` flag (bare host URL)
    const legacyLogs = [];
    const legacyCode = await runLnsCli(
      ["publish", `--storage=${FAKE_STORAGE_HOST}`, "--no-diff", "--dry-run", h.siteDir, "nameswallet"],
      {
        cwd: h.repoDir,
        fetchImpl: h.fetchImpl,
        log: (l) => legacyLogs.push(l),
        errLog: (l) => legacyLogs.push(l),
      },
    );
    assert.equal(legacyCode, 0, legacyLogs.join("\n"));
    assert.match(legacyLogs.join("\n"), /Dry run for lns:\/\/nameswallet/);

    // 4. `--https-only` before any LNS publish succeeds (verifies sample page without failing on missing proof)
    const httpsFirst = await singlePublish({
      cwd: h.repoDir,
      httpsOnly: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(httpsFirst.ok, true, httpsFirst.message);
    assert.equal(httpsFirst.steps.proof.skipped, true);
    assert.equal((await h.readHttpsLog()).length, 1);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("inspectIconBytes validates PNG/JPEG/GIF/WebP and refuses >12 KiB, >256x256, .ico, .svg, and corrupt inputs", () => {
  // Valid formats (including exact 12 KiB and 256x256 boundaries)
  const pngOk = inspectIconBytes(makePng(64, 64, 12 * 1024), "icon.png");
  assert.equal(pngOk.ok, true);
  assert.equal(pngOk.format, "png");
  assert.equal(pngOk.width, 64);
  assert.equal(pngOk.height, 64);
  assert.ok(pngOk.dataUrl.startsWith("data:image/png;base64,"));

  const jpgOk = inspectIconBytes(makeJpeg(128, 96), "icon.jpg");
  assert.equal(jpgOk.ok, true);
  assert.equal(jpgOk.format, "jpeg");
  assert.equal(jpgOk.width, 128);
  assert.equal(jpgOk.height, 96);

  const gifOk = inspectIconBytes(makeGif(48, 48), "icon.gif");
  assert.equal(gifOk.ok, true);
  assert.equal(gifOk.format, "gif");
  assert.equal(gifOk.width, 48);
  assert.equal(gifOk.height, 48);

  const webpLossyOk = inspectIconBytes(makeWebpLossy(64, 64), "a.webp");
  assert.equal(webpLossyOk.ok, true);
  assert.equal(webpLossyOk.format, "webp");
  assert.equal(webpLossyOk.width, 64);
  assert.equal(webpLossyOk.height, 64);

  const webpLosslessOk = inspectIconBytes(makeWebpLossless(64, 48), "b.webp");
  assert.equal(webpLosslessOk.ok, true);
  assert.equal(webpLosslessOk.width, 64);
  assert.equal(webpLosslessOk.height, 48);

  const webpExtOk = inspectIconBytes(makeWebpExtended(256, 256), "c.webp");
  assert.equal(webpExtOk.ok, true);
  assert.equal(webpExtOk.width, 256);
  assert.equal(webpExtOk.height, 256);

  // Over 12 KiB size limit (plain message matches spec)
  const tooBig31 = inspectIconBytes(makePng(64, 64, 31 * 1024), "icon.png");
  assert.equal(tooBig31.ok, false);
  assert.equal(tooBig31.code, "too-large");
  assert.equal(tooBig31.reason, "icon.png is 31 KB; the avatar limit is 12 KB: use a 64x64 PNG");

  const tooBig1Byte = inspectIconBytes(makePng(64, 64, 12 * 1024 + 1), "icon.png");
  assert.equal(tooBig1Byte.ok, false);
  assert.equal(tooBig1Byte.code, "too-large");

  // Over 256x256 dimensions across all 4 formats
  for (const [bytes, label] of [
    [makePng(512, 512), "big.png"],
    [makeJpeg(300, 100), "big.jpg"],
    [makeGif(64, 257), "big.gif"],
    [makeWebpLossy(300, 300), "big.webp"],
  ]) {
    const res = inspectIconBytes(bytes, label);
    assert.equal(res.ok, false, `expected ${label} to fail dimension check`);
    assert.equal(res.code, "too-wide");
    assert.match(res.reason, /256x256/);
  }

  // .ico refused by extension and by magic bytes disguised as .png
  const icoByExt = inspectIconBytes(makeIco(), "favicon.ico");
  assert.equal(icoByExt.ok, false);
  assert.equal(icoByExt.code, "refused-ico");

  const icoDisguised = inspectIconBytes(makeIco(), "icon.png");
  assert.equal(icoDisguised.ok, false);
  assert.equal(icoDisguised.code, "refused-ico");

  // .svg refused by extension and by markup disguised as .png (mentions script)
  const svgBytes = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
  const svgByExt = inspectIconBytes(svgBytes, "logo.svg");
  assert.equal(svgByExt.ok, false);
  assert.equal(svgByExt.code, "refused-svg");
  assert.match(svgByExt.reason, /script/i);

  const svgDisguised = inspectIconBytes(svgBytes, "icon.png");
  assert.equal(svgDisguised.ok, false);
  assert.equal(svgDisguised.code, "refused-svg");
  assert.match(svgDisguised.reason, /script/i);

  // Empty, non-image, and truncated PNG refused
  assert.equal(inspectIconBytes(Buffer.alloc(0), "empty.png").ok, false);
  assert.equal(inspectIconBytes(Buffer.from("not an image"), "junk.png").code, "unsupported-format");
  assert.equal(
    inspectIconBytes(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), "trunc.png").code,
    "invalid-header",
  );
});

test("icon setting injects https favicon only where missing, passes --avatar in one tx, and is idempotent", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-icon-ok-"));
  try {
    const h = await createTestHarness(workDir, { icon: "assets/icon.png" });
    await writeSampleSite(h.siteDir);
    const iconBytes = makePng(64, 64, 512);
    await writeFile(join(h.siteDir, "assets", "icon.png"), iconBytes);
    // Page with its own icon link must NOT be modified
    const customHtml =
      '<!doctype html><html><head><link rel="icon" href="/assets/custom.png"><title>Custom</title></head><body>Custom</body></html>';
    await writeFile(join(h.siteDir, "custom.html"), customHtml);

    // 1. Dry run prints --avatar and favicon plan without editing any file
    const dryLogs = [];
    const dryRes = await singlePublish({
      cwd: h.repoDir,
      dryRun: true,
      fetchImpl: h.fetchImpl,
      log: (l) => dryLogs.push(l),
    });
    assert.equal(dryRes.ok, true, dryRes.message);
    assert.equal(h.uploads.length, 0);
    assert.equal((await h.readNamesLog()).length, 0);
    assert.match(dryLogs.join("\n"), /--avatar site\/assets\/icon\.png/);
    assert.doesNotMatch(await readFile(join(h.siteDir, "index.html"), "utf-8"), /rel="icon"/);

    // 2. Real publish injects favicon where missing and updates cid + sha + type + avatar in ONE tx
    const res1 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res1.ok, true, res1.message);
    assert.equal(res1.steps.icon.source, "config");
    assert.equal(res1.steps.icon.avatarArg, "site/assets/icon.png");

    // https deployed pages without an icon got `<link rel="icon" href="/assets/icon.png">`
    const deployedIndex = await readFile(join(h.remoteDir, "index.html"), "utf-8");
    const deployedBrowser = await readFile(join(h.remoteDir, "browser", "index.html"), "utf-8");
    const deployedCustom = await readFile(join(h.remoteDir, "custom.html"), "utf-8");
    assert.ok(deployedIndex.includes('<link rel="icon" href="/assets/icon.png">'));
    assert.ok(deployedBrowser.includes('<link rel="icon" href="/assets/icon.png">'));
    assert.equal(deployedCustom, customHtml); // untouched!

    // Exactly ONE names profile transaction carrying --cid, cid.sha256, cid.type, AND --avatar
    const namesLog1 = await h.readNamesLog();
    assert.equal(namesLog1.length, 1);
    assert.deepEqual(namesLog1[0].argv, [
      "profile",
      "nameswallet",
      "--cid",
      res1.rootCid,
      "--set",
      `cid.sha256=${res1.rootSha256}`,
      "--set",
      "cid.type=links",
      "--avatar",
      "site/assets/icon.png",
    ]);

    const onChain = await resolveName(FAKE_RPC_URL, DEFAULT_CONFIG.registry, "nameswallet", {
      fetchImpl: h.fetchImpl,
    });
    assert.equal(onChain.texts.avatar, `data:image/png;base64,${iconBytes.toString("base64")}`);

    // 3. Second run with no changes does nothing (0 uploads, 0 favicon edits, 0 deploys, 0 txs)
    const uploadsAfterFirst = h.uploads.length;
    const res2 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res2.ok, true, res2.message);
    assert.equal(h.uploads.length, uploadsAfterFirst);
    assert.equal(res2.steps.favicon.updatedFiles.length, 0);
    assert.equal(res2.steps.https.skipped, true);
    assert.equal(res2.steps.sign.skipped, true);
    assert.equal((await h.readHttpsLog()).length, 1);
    assert.equal((await h.readNamesLog()).length, 1);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("icon setting refusals (too large, too wide, .ico, .svg, missing) stop publish before anything is sent", async () => {
  const cases = [
    {
      label: "31 KB PNG",
      icon: "assets/icon.png",
      file: ["assets", "icon.png"],
      bytes: makePng(64, 64, 31 * 1024),
      pattern: /assets\/icon\.png is 31 KB; the avatar limit is 12 KB: use a 64x64 PNG/,
    },
    {
      label: "512x512 PNG",
      icon: "assets/big.png",
      file: ["assets", "big.png"],
      bytes: makePng(512, 512, 200),
      pattern: /512x512.*256x256/,
    },
    {
      label: ".ico refused",
      icon: "assets/favicon.ico",
      file: ["assets", "favicon.ico"],
      bytes: makeIco(),
      pattern: /\.ico icons are refused/i,
    },
    {
      label: ".svg refused",
      icon: "assets/logo.svg",
      file: ["assets", "logo.svg"],
      bytes: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>'),
      pattern: /SVG can carry script/i,
    },
    {
      label: "missing icon",
      icon: "assets/does-not-exist.png",
      file: null,
      bytes: null,
      pattern: /not found/i,
    },
  ];

  for (const tc of cases) {
    const workDir = await mkdtemp(join(tmpdir(), "lns-sp-icon-refuse-"));
    try {
      const h = await createTestHarness(workDir, { icon: tc.icon });
      await writeSampleSite(h.siteDir);
      if (tc.file && tc.bytes) {
        await writeFile(join(h.siteDir, ...tc.file), tc.bytes);
      }
      const indexBefore = await readFile(join(h.siteDir, "index.html"), "utf-8");

      const res = await singlePublish({
        cwd: h.repoDir,
        yes: true,
        fetchImpl: h.fetchImpl,
        captureOutput: true,
        log: () => {},
      });

      assert.equal(res.ok, false, `expected refusal for ${tc.label}`);
      assert.equal(res.failedStep, "check");
      assert.match(res.message, tc.pattern);
      assert.equal(h.uploads.length, 0, `${tc.label}: nothing should be uploaded`);
      assert.equal((await h.readHttpsLog()).length, 0, `${tc.label}: https should not run`);
      assert.equal((await h.readNamesLog()).length, 0, `${tc.label}: names should not run`);
      assert.equal(await readFile(join(h.siteDir, "index.html"), "utf-8"), indexBefore);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  }
});

test('no icon setting falls back to <link rel="icon"> then favicon.png; unusable fallback & --no-avatar keep existing avatar', async () => {
  // 1. Fallback to `<link rel="icon">` in root index.html
  {
    const workDir = await mkdtemp(join(tmpdir(), "lns-sp-fb-link-"));
    try {
      const h = await createTestHarness(workDir);
      await writeSampleSite(h.siteDir);
      const logoBytes = makeWebpLossless(64, 64);
      await writeFile(join(h.siteDir, "assets", "logo.webp"), logoBytes);
      await writeFile(
        join(h.siteDir, "index.html"),
        '<!doctype html><html><head><link rel="shortcut icon" href="/assets/logo.webp"></head><body>Hi</body></html>',
      );

      const res = await singlePublish({
        cwd: h.repoDir,
        yes: true,
        fetchImpl: h.fetchImpl,
        captureOutput: true,
        log: () => {},
      });
      assert.equal(res.ok, true, res.message);
      assert.equal(res.steps.icon.source, "index-link");
      assert.equal(res.steps.icon.avatarArg, "site/assets/logo.webp");
      const namesLog = await h.readNamesLog();
      assert.equal(namesLog.length, 1);
      assert.ok(namesLog[0].argv.includes("--avatar"));
      assert.equal(namesLog[0].argv[namesLog[0].argv.indexOf("--avatar") + 1], "site/assets/logo.webp");
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  }

  // 2. Fallback to `favicon.png` at root when index.html has no `<link rel="icon">`
  {
    const workDir = await mkdtemp(join(tmpdir(), "lns-sp-fb-fav-"));
    try {
      const h = await createTestHarness(workDir);
      await writeSampleSite(h.siteDir);
      await writeFile(join(h.siteDir, "favicon.png"), makePng(64, 64, 256));

      const res = await singlePublish({
        cwd: h.repoDir,
        yes: true,
        fetchImpl: h.fetchImpl,
        captureOutput: true,
        log: () => {},
      });
      assert.equal(res.ok, true, res.message);
      assert.equal(res.steps.icon.source, "favicon-png");
      const namesLog = await h.readNamesLog();
      assert.equal(namesLog[0].argv[namesLog[0].argv.indexOf("--avatar") + 1], "site/favicon.png");
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  }

  // 3. Unusable fallback (`favicon.png` > 12 KB) publishes WITHOUT --avatar, says why, and keeps existing on-chain avatar
  {
    const workDir = await mkdtemp(join(tmpdir(), "lns-sp-fb-unusable-"));
    try {
      const h = await createTestHarness(workDir);
      await writeSampleSite(h.siteDir);
      const existingAvatar = `data:image/png;base64,${makePng(32, 32, 64).toString("base64")}`;
      await h.setOnChainName("nameswallet", { avatar: existingAvatar });
      await writeFile(join(h.siteDir, "favicon.png"), makePng(64, 64, 31 * 1024));

      const logs = [];
      const res = await singlePublish({
        cwd: h.repoDir,
        yes: true,
        fetchImpl: h.fetchImpl,
        captureOutput: true,
        log: (l) => logs.push(l),
      });
      assert.equal(res.ok, true, res.message);
      assert.equal(res.steps.icon.source, "fallback-unusable");
      assert.equal(res.steps.icon.avatarArg, null);
      assert.match(logs.join("\n"), /Publishing without an avatar: favicon\.png is 31 KB/i);

      const namesLog = await h.readNamesLog();
      assert.equal(namesLog.length, 1);
      assert.ok(!namesLog[0].argv.includes("--avatar"));

      // Existing avatar on chain was preserved!
      const onChain = await resolveName(FAKE_RPC_URL, DEFAULT_CONFIG.registry, "nameswallet", {
        fetchImpl: h.fetchImpl,
      });
      assert.equal(onChain.texts.avatar, existingAvatar);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  }

  // 4. `--no-avatar` disables --avatar even when `icon` is configured and keeps existing on-chain avatar
  {
    const workDir = await mkdtemp(join(tmpdir(), "lns-sp-no-avatar-"));
    try {
      const h = await createTestHarness(workDir, { icon: "assets/icon.png" });
      await writeSampleSite(h.siteDir);
      await writeFile(join(h.siteDir, "assets", "icon.png"), makePng(64, 64, 256));
      const existingAvatar = `data:image/png;base64,${makePng(32, 32, 80).toString("base64")}`;
      await h.setOnChainName("nameswallet", { avatar: existingAvatar });

      const parsed = parseSinglePublishArgs(["--no-avatar", "--yes"]);
      assert.equal(parsed.flags.noAvatar, true);

      const res = await singlePublish({
        cwd: h.repoDir,
        yes: true,
        noAvatar: true,
        fetchImpl: h.fetchImpl,
        captureOutput: true,
        log: () => {},
      });
      assert.equal(res.ok, true, res.message);
      assert.equal(res.steps.icon.avatarArg, null);
      const namesLog = await h.readNamesLog();
      assert.equal(namesLog.length, 1);
      assert.ok(!namesLog[0].argv.includes("--avatar"));

      const onChain = await resolveName(FAKE_RPC_URL, DEFAULT_CONFIG.registry, "nameswallet", {
        fetchImpl: h.fetchImpl,
      });
      assert.equal(onChain.texts.avatar, existingAvatar);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  }
});

test("lns.replace and lns.excludeScripts substitute static pages and strip scripts in LNS tree only, leaving https untouched", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-lns-replace-"));
  try {
    const realWorkDir = await realpath(workDir);
    const genLogFile = join(realWorkDir, "gen-log.json");
    const genFailFlag = join(realWorkDir, "fail-gen");
    const genScriptPath = join(realWorkDir, "fake-static-gen.mjs");

    await writeFile(
      genScriptPath,
      `
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const logFile = ${JSON.stringify(genLogFile)};
const failFlag = ${JSON.stringify(genFailFlag)};

let entries = [];
if (existsSync(logFile)) entries = JSON.parse(readFileSync(logFile, "utf-8"));
entries.push({
  cwd: process.cwd(),
  LNS_NAME: process.env.LNS_NAME ?? null,
  LNS_RPC: process.env.LNS_RPC ?? null,
});
writeFileSync(logFile, JSON.stringify(entries, null, 2));

if (existsSync(failFlag)) {
  process.stderr.write("fake generator failed\\n");
  process.exit(1);
}

const outPath = resolve(process.cwd(), "build/lns/apps/index.html");
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(
  outPath,
  "<!doctype html><html><head><title>Apps (Static LNS)</title></head><body><h1>Static Apps Directory</h1></body></html>",
  "utf-8",
);
process.exit(0);
`,
      "utf-8",
    );

    const genCommand = `"${process.execPath}" "${genScriptPath}"`;
    const h = await createTestHarness(workDir, {
      lns: {
        replace: {
          "apps/index.html": {
            command: genCommand,
            output: "build/lns/apps/index.html",
          },
        },
        excludeScripts: true,
      },
    });
    await writeSampleSite(h.siteDir);

    // JS-powered apps page (HAS replacement in lns.replace)
    await mkdir(join(h.siteDir, "apps"), { recursive: true });
    const httpsAppsHtml =
      '<!doctype html><html><head><title>Apps (JS)</title></head><body><div id="app"></div><script src="/js/apps.js"></script></body></html>';
    await writeFile(join(h.siteDir, "apps", "index.html"), httpsAppsHtml);

    // JS-powered explorer page (NO replacement -> Step 1 must warn "shows without its scripts on LNS")
    await mkdir(join(h.siteDir, "explorer"), { recursive: true });
    const httpsExplorerHtml =
      '<!doctype html><html><head><title>Explorer</title></head><body><main>Static shell</main><script>window.bootExplorer();</script></body></html>';
    await writeFile(join(h.siteDir, "explorer", "index.html"), httpsExplorerHtml);

    // JS-only folder (must be omitted from LNS tree when excludeScripts: true, kept on https)
    await mkdir(join(h.siteDir, "js"), { recursive: true });
    await writeFile(join(h.siteDir, "js", "apps.js"), 'document.getElementById("app").textContent = "Loaded";\n');

    // 1. Step 1 reports explorer/index.html as "shows without its scripts on LNS", NOT apps/index.html
    const chk = await checkSiteFolder(h.siteDir, {
      exclude: ["_headers"],
      replacePaths: ["apps/index.html"],
      excludeScripts: true,
    });
    assert.equal(chk.ok, true);
    const scriptWarnings = chk.warnings.filter((w) => w.code === "page-has-script");
    assert.equal(scriptWarnings.length, 1);
    assert.equal(scriptWarnings[0].path, "/explorer/index.html");
    assert.match(scriptWarnings[0].message, /shows without its scripts on LNS/);

    // 2. Dry run does NOT execute the generator command
    const dryLogs = [];
    const dryRes = await singlePublish({
      cwd: h.repoDir,
      dryRun: true,
      fetchImpl: h.fetchImpl,
      log: (l) => dryLogs.push(l),
    });
    assert.equal(dryRes.ok, true, dryRes.message);
    assert.equal(await pathExists(genLogFile), false);
    assert.match(dryLogs.join("\n"), /LNS_NAME=nameswallet/);
    assert.match(dryLogs.join("\n"), /shows without its scripts on LNS/);

    // 3. Failing generator command stops publish before upload/https/sign
    await writeFile(genFailFlag, "1");
    const failedGen = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(failedGen.ok, false);
    assert.equal(failedGen.failedStep, "lns_replace");
    assert.equal(failedGen.ahead, null);
    assert.equal(h.uploads.length, 0);
    assert.equal((await h.readHttpsLog()).length, 0);
    assert.equal((await h.readNamesLog()).length, 0);

    // 4. Real publish succeeds: LNS gets static apps page & no scripts; https keeps JS untouched
    await rm(genFailFlag, { force: true });
    const res = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res.ok, true, res.message);

    // Generator ran in repoDir with LNS_NAME & LNS_RPC
    const genLog = JSON.parse(await readFile(genLogFile, "utf-8"));
    const lastGen = genLog[genLog.length - 1];
    assert.equal(lastGen.cwd, h.repoDir);
    assert.equal(lastGen.LNS_NAME, "nameswallet");
    assert.equal(lastGen.LNS_RPC, FAKE_RPC_URL);

    // Inspect LNS tree blobs from fake storage
    const tree = await h.walkPublishedTree(res.rootCid);
    const lnsPaths = Array.from(tree.files.keys()).sort();
    assert.ok(lnsPaths.includes("/apps/index.html"));
    assert.ok(lnsPaths.includes("/explorer/index.html"));
    assert.ok(!lnsPaths.includes("/js/apps.js"), ".js file must be excluded from LNS tree");
    assert.ok(!tree.folders.has("/js"), "empty /js folder must not enter LNS tree");

    const lnsAppsBytes = h.blobs.get(tree.files.get("/apps/index.html").cid).bytes.toString("utf-8");
    assert.match(lnsAppsBytes, /Static Apps Directory/);
    assert.doesNotMatch(lnsAppsBytes, /<script/i);

    const lnsExplorerBytes = h.blobs.get(tree.files.get("/explorer/index.html").cid).bytes.toString("utf-8");
    assert.match(lnsExplorerBytes, /Static shell/);
    assert.doesNotMatch(lnsExplorerBytes, /<script/i);

    // Verify https copy (both local siteDir and deployed remoteDir) is UNTOUCHED
    assert.equal(await readFile(join(h.siteDir, "apps", "index.html"), "utf-8"), httpsAppsHtml);
    assert.equal(await readFile(join(h.remoteDir, "apps", "index.html"), "utf-8"), httpsAppsHtml);
    assert.equal(await readFile(join(h.siteDir, "explorer", "index.html"), "utf-8"), httpsExplorerHtml);
    assert.equal(await readFile(join(h.remoteDir, "explorer", "index.html"), "utf-8"), httpsExplorerHtml);
    assert.equal(await pathExists(join(h.remoteDir, "js", "apps.js")), true);

    // 5. Second run with unchanged static output uploads nothing and skips deploy/sign
    const uploadsAfterFirst = h.uploads.length;
    const res2 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res2.ok, true, res2.message);
    assert.equal(res2.steps.lnsUpload.unchanged, true);
    assert.equal(h.uploads.length, uploadsAfterFirst);
    assert.equal(res2.steps.https.skipped, true);
    assert.equal(res2.steps.sign.skipped, true);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("lns publish discover option: lns.json discover=false, --no-discover / --discover flags, and preserving existing discover=off", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "lns-sp-discover-"));
  try {
    // 1. CLI flag parsing for --no-discover and --discover
    assert.equal(parseSinglePublishArgs(["--no-discover"]).flags.discover, false);
    assert.equal(parseSinglePublishArgs(["--discover"]).flags.discover, true);
    assert.equal(parseSinglePublishArgs([]).flags.discover, undefined);

    // 2. Non-boolean "discover" in lns.json is rejected
    const h = await createTestHarness(workDir, { discover: false });
    await writeSampleSite(h.siteDir);
    const badCfgPath = join(workDir, "bad-lns.json");
    await writeFile(badCfgPath, JSON.stringify({ name: "nameswallet", folder: "site", discover: "off" }));
    await assert.rejects(() => loadConfig(badCfgPath), /"discover" must be a boolean/);

    // 3. First publish with `"discover": false` sets `--set discover=off` and verifies on chain
    const res1 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res1.ok, true, res1.message);
    const log1 = await h.readNamesLog();
    assert.equal(log1.length, 1);
    assert.ok(log1[0].argv.includes("discover=off"));
    const onChain1 = await resolveName(FAKE_RPC_URL, DEFAULT_CONFIG.registry, "nameswallet", { fetchImpl: h.fetchImpl });
    assert.equal(onChain1.texts.discover, "off");

    // 4. Re-running with `"discover": false` is idempotent (0 new txs)
    const res2 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res2.ok, true, res2.message);
    assert.equal(res2.steps.sign.skipped, true);
    assert.equal((await h.readNamesLog()).length, 1);

    // 5. Removing `"discover"` from lns.json preserves existing on-chain `discover=off` (0 new txs)
    const cfgRaw = JSON.parse(await readFile(join(h.repoDir, "lns.json"), "utf-8"));
    delete cfgRaw.discover;
    await writeFile(join(h.repoDir, "lns.json"), JSON.stringify(cfgRaw, null, 2));
    const res3 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res3.ok, true, res3.message);
    assert.equal(res3.steps.sign.skipped, true);
    assert.equal((await h.readNamesLog()).length, 1);

    // 6. Explicitly overriding with `discover: true` (`--discover`) clears discover=off
    const res4 = await singlePublish({
      cwd: h.repoDir,
      yes: true,
      overrides: { discover: true },
      fetchImpl: h.fetchImpl,
      captureOutput: true,
      log: () => {},
    });
    assert.equal(res4.ok, true, res4.message);
    const log4 = await h.readNamesLog();
    assert.equal(log4.length, 2);
    assert.ok(log4[1].argv.includes("--clear"));
    assert.ok(log4[1].argv.includes("discover"));
    assert.ok(!log4[1].argv.includes("--unlist-site"));
    const onChain4 = await resolveName(FAKE_RPC_URL, DEFAULT_CONFIG.registry, "nameswallet", { fetchImpl: h.fetchImpl });
    assert.equal(onChain4.texts.discover, undefined);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});
