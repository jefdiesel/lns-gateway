// lns:// links on the HTTPS gateway (Jef, 2026-11-28): a site writes `lns://vest`, which LNS browsers open
// directly; the gateway turns it into `https://vest.<gateway domain>/` so the same link works in an ordinary
// browser. The same site's own lns:// links stay on the site (root-relative); names that are not valid LNS
// names lose their href (the sanitizer never keeps an unparsed scheme). `src` is never pointed at another
// site: subresources stay on the page's own origin.

import assert from "node:assert/strict";
import test from "node:test";

import { rewriteHref, rewriteLocalAssetUrl, sanitizeHtml } from "../sanitize.mjs";

const DOMAIN = "lnsweb.online";
const sub = { urlMode: "subdomain", gatewayDomain: DOMAIN };

test("lns://other becomes https://other.<domain>/, with its path and fragment", () => {
  assert.equal(rewriteHref("lns://vest", "jef", sub), `https://vest.${DOMAIN}/`);
  assert.equal(rewriteHref("lns://vest/", "jef", sub), `https://vest.${DOMAIN}/`);
  assert.equal(rewriteHref("lns://Vest/docs/page.html#sec", "jef", sub), `https://vest.${DOMAIN}/docs/page.html#sec`);
  assert.equal(rewriteHref("lns://nameswallet/browser/", "jef", sub), `https://nameswallet.${DOMAIN}/browser/`);
  assert.equal(rewriteHref("lns:vest", "jef", sub), `https://vest.${DOMAIN}/`);
});

test("lns:// to the same name stays on the site", () => {
  assert.equal(rewriteHref("lns://jef", "jef", sub), "/");
  assert.equal(rewriteHref("lns://jef/about.html#me", "jef", sub), "/about.html#me");
});

test("invalid names and no gateway domain give no href", () => {
  assert.equal(rewriteHref("lns://", "jef", sub), null);
  assert.equal(rewriteHref("lns://bad name", "jef", sub), null);
  assert.equal(rewriteHref("lns://a_b", "jef", sub), null);
  assert.equal(rewriteHref("lns://vest", "jef", { urlMode: "subdomain", gatewayDomain: "" }), null);
});

test("subresources never point at another LNS site", () => {
  assert.equal(rewriteLocalAssetUrl("lns://vest/logo.png", "jef", sub), null);
});

test("a whole page: every lns:// link works in an ordinary browser, https links are untouched", () => {
  const html =
    `<!doctype html><html lang="en"><head><title>jef</title></head><body><ul>` +
    `<li><a href="lns://vest">Vest</a></li>` +
    `<li><a href="lns://tokens/">Tokens</a></li>` +
    `<li><a href="lns://jef/about.html">About</a></li>` +
    `<li><a href="https://github.com/jefdiesel">GitHub</a></li>` +
    `<li><a href="lns://not valid">Broken</a></li>` +
    `</ul><img src="lns://vest/x.png" alt="x"></body></html>`;
  const out = sanitizeHtml(html, { name: "jef", hash: "a".repeat(64), source: "cid", ...sub });
  assert.ok(out.includes(`<a href="https://vest.${DOMAIN}/" rel="noopener noreferrer">Vest</a>`), out);
  assert.ok(out.includes(`<a href="https://tokens.${DOMAIN}/" rel="noopener noreferrer">Tokens</a>`));
  assert.ok(out.includes(`<a href="/about.html">About</a>`));
  assert.ok(out.includes(`href="https://github.com/jefdiesel"`));
  assert.ok(out.includes(`<a>Broken</a>`));
  assert.ok(!out.includes(`src="lns:`) && !out.includes(`vest.${DOMAIN}/x.png`));
  // The banner keeps its own lns:// link for people who have an LNS browser.
  assert.ok(out.includes(`href="lns://jef"`));
});

// `lns publish` lint: an absolute https link to a gateway site is a warning (never an error), suggesting lns://.
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { checkHtmlAccessibility, checkSiteAccessibility, formatA11yReport, gatewayLinkToLns } from "../a11y-check.mjs";

test("gatewayLinkToLns: one LNS site on a gateway domain, nothing else", () => {
  assert.equal(gatewayLinkToLns("https://vest.lnsweb.online/"), "lns://vest");
  assert.equal(gatewayLinkToLns("https://vest.nameswallet.app"), "lns://vest");
  assert.equal(gatewayLinkToLns("https://Tokens.nameswallet.app/docs/a.html?x=1#y"), "lns://tokens/docs/a.html?x=1#y");
  for (const h of [
    "https://lez.nameswallet.app/",
    "https://www.nameswallet.app/",
    "https://nameswallet.app/apps/",
    "https://lnsweb.online/",
    "https://a.b.lnsweb.online/",
    "https://evil-lnsweb.online/",
    "https://vest.lnsweb.online.evil.com/",
    "https://vest.lnsweb.online:8443/",
    "https://u:p@vest.lnsweb.online/",
    "https://vest.lnsweb.online/.lns/raw/zDvZRwzk",
    "http://vest.lnsweb.online/",
    "https://xn--80ak6aa92e.lnsweb.online/",
    "https://github.com/jefdiesel",
    "lns://vest",
    "/about.html",
  ]) {
    assert.equal(gatewayLinkToLns(h), null, h);
  }
});

const PAGE = (links) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
  `<title>jef</title></head><body><main><h1>jef</h1><ul>${links}</ul></main></body></html>`;

test("a11y check warns on gateway links (lns-link-gateway) and says which lns:// to use", async () => {
  const res = await checkHtmlAccessibility(
    PAGE(
      `<li><a href="https://vest.nameswallet.app/">Vest</a></li>` +
        `<li><a href="https://tokens.lnsweb.online/docs/">Tokens docs</a></li>` +
        `<li><a href="lns://faucet">Faucet</a></li>` +
        `<li><a href="https://github.com/jefdiesel">GitHub</a></li>` +
        `<li><a href="https://nameswallet.app/abuse/">Report a site</a></li>`,
    ),
  );
  const gw = res.findings.filter((f) => f.code === "lns-link-gateway");
  assert.equal(gw.length, 2, JSON.stringify(res.findings));
  assert.ok(gw.every((f) => f.severity === "warning"));
  assert.match(gw[0].message, /https:\/\/vest\.nameswallet\.app\/ .*use lns:\/\/vest instead/);
  assert.match(gw[1].message, /use lns:\/\/tokens\/docs\/ instead/);
});

test("the warning shows in the publish report and never blocks --strict", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lns-links-"));
  try {
    await mkdir(join(dir, "site"));
    await writeFile(join(dir, "site", "index.html"), PAGE(`<li><a href="https://vest.lnsweb.online/">Vest</a></li>`));
    const res = await checkSiteAccessibility(join(dir, "site"));
    assert.equal(res.ok, true);
    assert.equal(res.errors, 0);
    assert.equal(res.warnings, 1);
    const text = formatA11yReport(res).join("\n");
    assert.match(text, /warning {2}Link to https:\/\/vest\.lnsweb\.online\/ goes through the https gateway; use lns:\/\/vest instead/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
