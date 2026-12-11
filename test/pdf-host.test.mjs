import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  base58Decode,
  DEFAULT_CONFIG,
  deriveFromMaster,
  encodeNameRecord,
  encodeProfile,
  priceTierForLen,
  recordAddress,
  seal,
  sha256Bytes,
  tieredId,
} from "../derive.mjs";
import {
  LEZ_CHUNK_PROGRAM,
  lezChunkCidFromHash,
  merkleRoot,
} from "../lezchunk.mjs";
import {
  GATEWAY_CSP,
  GATEWAY_HTTP_CSP,
  GATEWAY_PDF_HOST_CSP,
  GATEWAY_PDF_HOST_HTTP_CSP,
  MAX_PDF_IFRAMES,
  sanitizeHtml,
  sanitizeHtmlWithMeta,
} from "../sanitize.mjs";
import {
  ASSET_HTTP_CSP,
  createGatewayHandler,
  PDF_INLINE_HTTP_CSP,
} from "../serve.mjs";

const SAMPLE_HASH = "a".repeat(64);
const FAKE_RPC_URL = "http://127.0.0.1:19999/rpc";
const SAMPLE_PDF_BYTES = Buffer.from("%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n", "utf-8");

const CHUNKTECH_HOST_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Farewell to Westphalia</title>
<style>body{margin:0;font-family:system-ui,sans-serif} header{padding:12px 16px} iframe.lns-pdf{display:block;width:100%;height:calc(100vh - 64px);border:0}</style>
</head><body>
<header><h1>Farewell to Westphalia</h1><a href="farewell.pdf" download>Download the PDF (2.2 MB)</a></header>
<iframe class="lns-pdf" src="farewell.pdf" title="Farewell to Westphalia (PDF)"></iframe>
</body></html>`;

function u32le(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n, 0);
  return b;
}

function u64le(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n), 0);
  return b;
}

function borshStr(s) {
  const bytes = Buffer.from(String(s), "utf-8");
  return Buffer.concat([u32le(bytes.length), bytes]);
}

function encodePublicTx(programBase58, message) {
  const progBytes = Buffer.from(base58Decode(programBase58));
  const raw = Buffer.concat([
    Buffer.from([0]), // LeeTransaction::Public
    u32le(0), // actors
    u32le(0), // authorized accounts
    u32le(0), // promotions
    u32le(0), // private signers
    Buffer.alloc(32), // root account
    progBytes, // root program
    u32le(message.length),
    message,
  ]);
  const txHash = createHash("sha256").update(raw.subarray(1)).digest("hex");
  return { raw, txHash };
}

function fastDerive(name) {
  const master = sha256Bytes(Buffer.from(`pdf-host-test:${name}`, "utf-8"));
  const base = deriveFromMaster(master);
  return { ...base, slotId: tieredId(base.id, priceTierForLen(name.length)) };
}

function createFakeLezEnv(programId = DEFAULT_CONFIG.registry) {
  const accounts = new Map();
  const txs = new Map();

  function putLezChunkFile(bytes, { filename, mime }) {
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes, "utf-8");
    const pieceSize = Math.max(1, buf.length);
    const pieces = [buf];
    const root = merkleRoot(pieces);
    const pieceMsg = Buffer.concat([
      Buffer.from([0]), // piece
      root,
      u32le(0), // index
      u32le(1), // total
      u32le(buf.length),
      buf,
    ]);
    const pieceTx = encodePublicTx(LEZ_CHUNK_PROGRAM, pieceMsg);
    txs.set(pieceTx.txHash, pieceTx.raw);

    const fileSha = createHash("sha256").update(buf).digest();
    const manifestMsg = Buffer.concat([
      Buffer.from([1]), // manifest
      Buffer.from([1]), // version 1
      root,
      u64le(buf.length),
      u32le(pieceSize),
      u32le(1), // total
      fileSha,
      borshStr(filename),
      borshStr(mime),
      u32le(1), // piece_txs count
      Buffer.from(pieceTx.txHash, "hex"),
    ]);
    const manifestTx = encodePublicTx(LEZ_CHUNK_PROGRAM, manifestMsg);
    txs.set(manifestTx.txHash, manifestTx.raw);

    return {
      cid: lezChunkCidFromHash(manifestTx.txHash),
      sha256: fileSha.toString("hex"),
      bytes: buf,
    };
  }

  function putName(name, texts = {}) {
    const derived = fastDerive(name);
    const addr = recordAddress(programId, derived.slotId);
    const sealed = seal(derived.key, encodeProfile({ name, texts }), "record");
    accounts.set(addr, encodeNameRecord({ version: 7, sealed }));
    return addr;
  }

  async function fetchImpl(url, init = {}) {
    if (String(url) !== FAKE_RPC_URL) {
      throw new Error(`unexpected fetch URL: ${url}`);
    }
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
    if (body.method === "getTransaction") {
      const hash = body.params[0];
      const raw = txs.get(hash);
      const result = raw ? [raw.toString("base64"), null] : null;
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("bad rpc", { status: 400 });
  }

  return { putLezChunkFile, putName, fetchImpl };
}

function invokeGateway(gateway, { host, url = "/", method = "GET", headers = {} }) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { host };
    for (const [k, v] of Object.entries(headers)) {
      reqHeaders[k.toLowerCase()] = v;
    }
    const req = {
      method,
      url,
      headers: reqHeaders,
      socket: { remoteAddress: "127.0.0.1" },
    };
    const resHeaders = {};
    const chunks = [];
    const res = {
      statusCode: 200,
      headersSent: false,
      writableFinished: false,
      setHeader(name, value) {
        resHeaders[String(name).toLowerCase()] = value;
      },
      getHeader(name) {
        return resHeaders[String(name).toLowerCase()];
      },
      writeHead(code, extra) {
        this.statusCode = code;
        if (extra) {
          for (const [k, v] of Object.entries(extra)) {
            resHeaders[String(k).toLowerCase()] = v;
          }
        }
        this.headersSent = true;
      },
      on() {},
      off() {},
      destroy() {},
      end(chunk) {
        if (chunk !== undefined && chunk !== null) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        this.headersSent = true;
        this.writableFinished = true;
        resolve({
          status: this.statusCode,
          headers: resHeaders,
          body: Buffer.concat(chunks),
        });
      },
    };
    gateway.handleRequest(req, res).catch(reject);
  });
}

test("sanitizer keeps a good same-site pdf iframe, strips disallowed attrs, and marks pdfHost", () => {
  const siteFiles = new Set(["/farewell.pdf", "/docs/Guide.PDF", "/x.html"]);
  const hasSiteFile = (p) => siteFiles.has(p);

  const res = sanitizeHtmlWithMeta(CHUNKTECH_HOST_HTML, {
    name: "westphalia",
    hash: SAMPLE_HASH,
    source: "lez-chunk",
    sitePath: "/index.html",
    urlMode: "subdomain",
    gatewayDomain: "nameswallet.app",
    hasSiteFile,
  });

  assert.equal(res.pdfHost, true);
  assert.equal(res.pdfIframeCount, 1);
  assert.match(
    res.html,
    /<iframe class="lns-pdf" src="\/farewell\.pdf\?lns-view=inline" title="Farewell to Westphalia \(PDF\)"><\/iframe>/,
  );
  assert.ok(res.html.includes(`content="${GATEWAY_PDF_HOST_CSP}"`));
  assert.match(GATEWAY_PDF_HOST_CSP, /(?:^|; )frame-src 'self'(?:;|$)/);
  assert.match(GATEWAY_PDF_HOST_CSP, /(?:^|; )script-src 'none'(?:;|$)/);

  // Keeps only src, title, class, width, height, loading; drops srcdoc, sandbox, allow, style, onload
  const attrHtml =
    '<!doctype html><html><body>' +
    '<iframe src="docs/Guide.PDF" title="Guide" class="pdf-box" width="800" height="600" loading="lazy" ' +
    'srcdoc="<script>alert(1)</script>" sandbox="allow-scripts" allow="camera" style="position:fixed" onload="alert(1)">' +
    "fallback<script>alert(2)</script></iframe></body></html>";
  const attrRes = sanitizeHtmlWithMeta(attrHtml, {
    name: "westphalia",
    hash: SAMPLE_HASH,
    source: "cid",
    sitePath: "/index.html",
    urlMode: "subdomain",
    gatewayDomain: "nameswallet.app",
    hasSiteFile,
  });

  assert.equal(attrRes.pdfHost, true);
  assert.equal(attrRes.pdfIframeCount, 1);
  assert.match(
    attrRes.html,
    /<iframe src="\/docs\/Guide\.PDF\?lns-view=inline" title="Guide" class="pdf-box" width="800" height="600" loading="lazy"><\/iframe>/,
  );
  assert.doesNotMatch(attrRes.html, /\bsrcdoc\b|\bsandbox\b|\ballow\b|\bonload\b/i);
  assert.doesNotMatch(attrRes.html, /alert\(/);
  assert.doesNotMatch(attrRes.html, /fallback/);
});

test("sanitizer drops disallowed iframes, 5th iframe, embed, object, and svg iframe", () => {
  const siteFiles = new Set(["/farewell.pdf", "/x.pdf", "/x.html"]);
  const hasSiteFile = (p) => siteFiles.has(p);

  const badHtml = [
    "<!doctype html><html><body>",
    '<iframe src="https://evil.example/x.pdf"></iframe>',
    '<iframe src="http://evil.example/x.pdf"></iframe>',
    '<iframe src="//host/x.pdf"></iframe>',
    '<iframe src="../x.pdf"></iframe>',
    '<iframe src="sub/../x.pdf"></iframe>',
    '<iframe src="%2e%2e/x.pdf"></iframe>',
    '<iframe src="x.pdf?y"></iframe>',
    '<iframe src="x.pdf#page=2"></iframe>',
    '<iframe src="x.html"></iframe>',
    '<iframe src="missing.pdf"></iframe>',
    '<iframe src="javascript:alert(1)//.pdf"></iframe>',
    '<iframe src="data:application/pdf;base64,JVBERi0xLjQK#.pdf"></iframe>',
    '<embed src="farewell.pdf" type="application/pdf">',
    '<object data="farewell.pdf" type="application/pdf">obj fallback</object>',
    '<svg xmlns="http://www.w3.org/2000/svg"><iframe src="farewell.pdf"></iframe></svg>',
    "<p>Plain content</p>",
    "</body></html>",
  ].join("\n");

  const badRes = sanitizeHtmlWithMeta(badHtml, {
    name: "westphalia",
    hash: SAMPLE_HASH,
    source: "cid",
    sitePath: "/index.html",
    urlMode: "subdomain",
    gatewayDomain: "nameswallet.app",
    hasSiteFile,
  });

  assert.equal(badRes.pdfHost, false);
  assert.equal(badRes.pdfIframeCount, 0);
  assert.doesNotMatch(badRes.html, /<iframe\b/i);
  assert.doesNotMatch(badRes.html, /<embed\b/i);
  assert.doesNotMatch(badRes.html, /<object\b/i);
  assert.doesNotMatch(badRes.html, /obj fallback/i);
  assert.ok(badRes.html.includes(`content="${GATEWAY_CSP}"`));

  // Without hasSiteFile (fail closed), even a relative .pdf iframe is dropped
  const noResolver = sanitizeHtmlWithMeta(CHUNKTECH_HOST_HTML, {
    name: "westphalia",
    hash: SAMPLE_HASH,
    source: "cid",
    sitePath: "/index.html",
    urlMode: "subdomain",
    gatewayDomain: "nameswallet.app",
  });
  assert.equal(noResolver.pdfHost, false);
  assert.doesNotMatch(noResolver.html, /<iframe\b/i);

  // At most 4 surviving pdf iframes per page; 5th is dropped
  const fiveHtml =
    "<!doctype html><html><body>" +
    Array.from({ length: 5 }, (_, k) => `<iframe src="farewell.pdf" title="Doc ${k + 1}"></iframe>`).join("") +
    "</body></html>";
  const fiveRes = sanitizeHtmlWithMeta(fiveHtml, {
    name: "westphalia",
    hash: SAMPLE_HASH,
    source: "cid",
    sitePath: "/index.html",
    urlMode: "subdomain",
    gatewayDomain: "nameswallet.app",
    hasSiteFile,
  });

  assert.equal(MAX_PDF_IFRAMES, 4);
  assert.equal(fiveRes.pdfHost, true);
  assert.equal(fiveRes.pdfIframeCount, 4);
  const matches = fiveRes.html.match(/<iframe\b/gi) || [];
  assert.equal(matches.length, 4);
  assert.match(fiveRes.html, /title="Doc 4"/);
  assert.doesNotMatch(fiveRes.html, /title="Doc 5"/);

  // sanitizeHtml still returns the HTML string directly
  const htmlStr = sanitizeHtml(CHUNKTECH_HOST_HTML, {
    name: "westphalia",
    hash: SAMPLE_HASH,
    source: "cid",
    sitePath: "/index.html",
    urlMode: "subdomain",
    gatewayDomain: "nameswallet.app",
    hasSiteFile,
  });
  assert.equal(typeof htmlStr, "string");
  assert.match(htmlStr, /<iframe class="lns-pdf" src="\/farewell\.pdf\?lns-view=inline"/);
});

test("live gateway: pdf host page gets pdf-host CSP, normal page keeps old CSP byte for byte, and subfolder pdf resolves", async () => {
  const env = createFakeLezEnv();

  const pdfBlob = env.putLezChunkFile(SAMPLE_PDF_BYTES, {
    filename: "farewell.pdf",
    mime: "application/pdf",
  });
  const nestedPdfBlob = env.putLezChunkFile(SAMPLE_PDF_BYTES, {
    filename: "nested.pdf",
    mime: "application/pdf",
  });
  const docsListBlob = env.putLezChunkFile(
    `# lns-links/1\nnested.pdf ${nestedPdfBlob.cid} ${nestedPdfBlob.sha256}\n`,
    { filename: "docs.links", mime: "text/vnd.logos.lns-links" },
  );
  const hostHtmlBlob = env.putLezChunkFile(CHUNKTECH_HOST_HTML, {
    filename: "index.html",
    mime: "text/html",
  });
  const normalHtmlBlob = env.putLezChunkFile(
    "<!doctype html><html><head><title>About</title></head><body><h1>About</h1></body></html>",
    { filename: "about.html", mime: "text/html" },
  );
  const nestedHostBlob = env.putLezChunkFile(
    '<!doctype html><html><body><iframe src="docs/nested.pdf" title="Nested"></iframe></body></html>',
    { filename: "nested.html", mime: "text/html" },
  );
  const rootListBlob = env.putLezChunkFile(
    [
      "# lns-links/1",
      "# index index.html",
      `about.html ${normalHtmlBlob.cid} ${normalHtmlBlob.sha256}`,
      `docs/ ${docsListBlob.cid} ${docsListBlob.sha256}`,
      `farewell.pdf ${pdfBlob.cid} ${pdfBlob.sha256}`,
      `index.html ${hostHtmlBlob.cid} ${hostHtmlBlob.sha256}`,
      `nested.html ${nestedHostBlob.cid} ${nestedHostBlob.sha256}`,
      "",
    ].join("\n"),
    { filename: "root.links", mime: "text/vnd.logos.lns-links" },
  );
  env.putName("westphalia", { cid: rootListBlob.cid });

  const gateway = createGatewayHandler({
    configOverrides: {
      domain: "nameswallet.app",
      sequencer: FAKE_RPC_URL,
      storageApi: "",
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  try {
    // 1. PDF host page gets new CSP (frame-src 'self', no sandbox, script-src 'none')
    const hostRes = await invokeGateway(gateway, {
      host: "westphalia.nameswallet.app",
      url: "/",
    });
    assert.equal(hostRes.status, 200);
    assert.equal(hostRes.headers["content-type"], "text/html; charset=utf-8");
    assert.equal(hostRes.headers["content-security-policy"], GATEWAY_PDF_HOST_HTTP_CSP);
    assert.doesNotMatch(hostRes.headers["content-security-policy"], /\bsandbox\b/);
    assert.match(hostRes.headers["content-security-policy"], /(?:^|; )frame-src 'self'(?:;|$)/);
    assert.match(hostRes.headers["content-security-policy"], /(?:^|; )script-src 'none'(?:;|$)/);
    assert.match(hostRes.headers["content-security-policy"], /(?:^|; )object-src 'none'(?:;|$)/);
    assert.match(hostRes.headers["content-security-policy"], /(?:^|; )default-src 'none'(?:;|$)/);
    assert.match(hostRes.headers["content-security-policy"], /(?:^|; )frame-ancestors 'none'(?:;|$)/);
    assert.match(hostRes.headers["content-security-policy"], /(?:^|; )form-action 'none'(?:;|$)/);
    assert.equal(hostRes.headers["x-frame-options"], "DENY");
    assert.equal(hostRes.headers["x-content-type-options"], "nosniff");
    assert.match(
      hostRes.body.toString("utf-8"),
      /<iframe class="lns-pdf" src="\/farewell\.pdf\?lns-view=inline" title="Farewell to Westphalia \(PDF\)"><\/iframe>/,
    );

    // Cached render hit still serves the PDF host CSP
    const hostRes2 = await invokeGateway(gateway, {
      host: "westphalia.nameswallet.app",
      url: "/",
    });
    assert.equal(hostRes2.status, 200);
    assert.equal(hostRes2.headers["content-security-policy"], GATEWAY_PDF_HOST_HTTP_CSP);

    // 2. Normal page keeps the exact old CSP byte for byte
    const normalRes = await invokeGateway(gateway, {
      host: "westphalia.nameswallet.app",
      url: "/about.html",
    });
    assert.equal(normalRes.status, 200);
    assert.equal(normalRes.headers["content-security-policy"], GATEWAY_HTTP_CSP);
    assert.match(normalRes.headers["content-security-policy"], /\bsandbox allow-downloads\b/);
    assert.match(normalRes.headers["content-security-policy"], /(?:^|; )frame-src 'none'(?:;|$)/);

    // 3. Host page referencing a PDF in an uncached subfolder resolves via links tree
    const nestedRes = await invokeGateway(gateway, {
      host: "westphalia.nameswallet.app",
      url: "/nested.html",
    });
    assert.equal(nestedRes.status, 200);
    assert.equal(nestedRes.headers["content-security-policy"], GATEWAY_PDF_HOST_HTTP_CSP);
    assert.match(nestedRes.body.toString("utf-8"), /<iframe src="\/docs\/nested\.pdf\?lns-view=inline" title="Nested"><\/iframe>/);

    // 4. The inline URL (what the sanitizer writes into the frame) -> inline pdf headers, no Vary
    const inlineRes = await invokeGateway(gateway, {
      host: "westphalia.nameswallet.app",
      url: "/farewell.pdf?lns-view=inline",
      headers: { "Sec-Fetch-Dest": "iframe" },
    });
    assert.equal(inlineRes.status, 200);
    assert.deepEqual(inlineRes.body, SAMPLE_PDF_BYTES);
    assert.equal(inlineRes.headers["content-type"], "application/pdf");
    assert.equal(inlineRes.headers["content-disposition"], 'inline; filename="farewell.pdf"');
    assert.equal(inlineRes.headers["x-frame-options"], "SAMEORIGIN");
    assert.equal(inlineRes.headers["content-security-policy"], PDF_INLINE_HTTP_CSP);
    assert.equal(inlineRes.headers["content-security-policy"], "default-src 'none'; frame-ancestors 'self'");
    assert.doesNotMatch(inlineRes.headers["content-security-policy"], /\bsandbox\b/);
    assert.equal(inlineRes.headers["x-content-type-options"], "nosniff");
    assert.equal(inlineRes.headers["vary"], undefined);

    // 5. Same inline URL with no Sec-Fetch-Dest still answers inline: one URL, one answer (CDN-safe)
    const inlineNoDest = await invokeGateway(gateway, { host: "westphalia.nameswallet.app", url: "/farewell.pdf?lns-view=inline" });
    assert.equal(inlineNoDest.headers["content-type"], "application/pdf");
    assert.equal(inlineNoDest.headers["etag"], inlineRes.headers["etag"]);

    // 6. The plain .pdf URL is always an attachment, even when fetched as a frame
    for (const headers of [{}, { "Sec-Fetch-Dest": "iframe" }, { "Sec-Fetch-Dest": "document" }]) {
      const attachRes = await invokeGateway(gateway, { host: "westphalia.nameswallet.app", url: "/farewell.pdf", headers });
      assert.equal(attachRes.status, 200);
      assert.deepEqual(attachRes.body, SAMPLE_PDF_BYTES);
      assert.equal(attachRes.headers["content-type"], "application/octet-stream");
      assert.equal(attachRes.headers["content-disposition"], 'attachment; filename="farewell.pdf"');
      assert.equal(attachRes.headers["x-frame-options"], "DENY");
      assert.equal(attachRes.headers["content-security-policy"], ASSET_HTTP_CSP);
      assert.equal(attachRes.headers["x-content-type-options"], "nosniff");
      assert.equal(attachRes.headers["vary"], undefined);
      assert.notEqual(inlineRes.headers["etag"], attachRes.headers["etag"]);
    }

    // 7. Any other query on a .pdf is not the inline URL
    const otherQuery = await invokeGateway(gateway, { host: "westphalia.nameswallet.app", url: "/farewell.pdf?lns-view=inline&x=1" });
    assert.equal(otherQuery.headers["content-type"], "application/octet-stream");
  } finally {
    await gateway.close();
  }
});

test("live gateway: a single-file lez-chunk PDF root is a page framing it; the file URL keeps the manifest filename", async () => {
  const env = createFakeLezEnv();

  const namedPdf = env.putLezChunkFile(SAMPLE_PDF_BYTES, {
    filename: "farewell-to-westphalia-foss-ed.pdf",
    mime: "application/pdf",
  });
  env.putName("farewell-to-westphalia-foss-ed", { cid: namedPdf.cid });

  const unnamedPdf = env.putLezChunkFile(SAMPLE_PDF_BYTES, {
    filename: "",
    mime: "application/pdf",
  });
  env.putName("unnamed-pdf-root", { cid: unnamedPdf.cid });

  const gateway = createGatewayHandler({
    configOverrides: {
      domain: "nameswallet.app",
      sequencer: FAKE_RPC_URL,
      storageApi: "",
    },
    fetchImpl: env.fetchImpl,
    deriveFn: fastDerive,
  });

  try {
    // The name's root is a page that frames the PDF inline (the browser's own viewer shows it).
    const rootRes = await invokeGateway(gateway, {
      host: "farewell-to-westphalia-foss-ed.nameswallet.app",
      url: "/",
    });
    assert.equal(rootRes.status, 200);
    assert.match(rootRes.headers["content-type"], /^text\/html/);
    assert.ok(rootRes.body.toString("utf-8").includes(`src="/.lez/${namedPdf.cid}?lns-view=inline"`));

    // The plain file URL stays an attachment, named from the manifest, under the asset CSP.
    const fileRes = await invokeGateway(gateway, {
      host: "farewell-to-westphalia-foss-ed.nameswallet.app",
      url: `/.lez/${namedPdf.cid}`,
    });
    assert.equal(fileRes.status, 200);
    assert.deepEqual(fileRes.body, SAMPLE_PDF_BYTES);
    assert.equal(fileRes.headers["content-type"], "application/octet-stream");
    assert.equal(fileRes.headers["content-disposition"], 'attachment; filename="farewell-to-westphalia-foss-ed.pdf"');
    assert.equal(fileRes.headers["x-frame-options"], "DENY");
    assert.equal(fileRes.headers["content-security-policy"], ASSET_HTTP_CSP);
    assert.equal(fileRes.headers["x-content-type-options"], "nosniff");
    assert.equal(fileRes.headers["vary"], undefined);

    // Sec-Fetch-Dest: iframe does not change the plain URL's answer.
    const iframeRes = await invokeGateway(gateway, {
      host: "farewell-to-westphalia-foss-ed.nameswallet.app",
      url: `/.lez/${namedPdf.cid}`,
      headers: { "Sec-Fetch-Dest": "iframe" },
    });
    assert.equal(iframeRes.headers["content-type"], "application/octet-stream");
    assert.equal(iframeRes.headers["x-frame-options"], "DENY");

    // Empty manifest filename falls back cleanly to file.pdf
    const fallbackRes = await invokeGateway(gateway, {
      host: "unnamed-pdf-root.nameswallet.app",
      url: `/.lez/${unnamedPdf.cid}`,
    });
    assert.equal(fallbackRes.status, 200);
    assert.equal(fallbackRes.headers["content-disposition"], 'attachment; filename="file.pdf"');
  } finally {
    await gateway.close();
  }
});
