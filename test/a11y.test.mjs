// Accessibility rules for the gateway (lns://web section 3.5 item 5): the sanitiser keeps the page's
// accessibility markup, and the banner stays accessible (focus ring, text size, spacer, underlined links,
// a labelled region rather than a second banner landmark).
import { test } from "node:test";
import assert from "node:assert/strict";
import { sanitizeHtml, buildHeaderBar, buildProtectStyle, BAR_FONT_SIZE, BAR_RING_VAR } from "../sanitize.mjs";

const OPTS = {
  name: "helloworld",
  hash: "a".repeat(64),
  source: "cid",
  urlMode: "subdomain",
  gatewayDomain: "lnsweb.online",
  abuseUrl: "https://nameswallet.app/abuse",
};
const render = (html) => {
  const out = sanitizeHtml(html, OPTS);
  return typeof out === "string" ? out : out.html;
};

const PAGE = `<!doctype html><html lang="fr-CA" dir="ltr"><head><title>Page</title></head><body>
<a class="skip" href="#main">Skip to content</a>
<header><nav aria-label="Sections"><a href="./a.html" aria-current="page">A</a></nav></header>
<main id="main" tabindex="-1">
<h1 lang="en">Title</h1>
<p lang="de">Guten Tag</p>
<img src="./i.png" alt="A red door" title="Door">
<img src="./d.png" alt="">
<div role="note" aria-describedby="n1" aria-live="polite" aria-expanded="false" aria-hidden="false"><span id="n1">Note</span></div>
<label for="q">Search</label>
<table><caption>Opening hours</caption>
<tr><th scope="col" id="h-day">Day</th><th scope="col" id="h-time">Time</th></tr>
<tr><td headers="h-day">Mon</td><td headers="h-time">9-5</td></tr>
</table>
<svg role="img" aria-label="Logo" tabindex="0" lang="en" viewBox="0 0 10 10"><title>Logo</title><desc>Round</desc><circle cx="5" cy="5" r="4"/></svg>
</main></body></html>`;

test("a11y: the sanitiser keeps lang, dir, alt, title, role, tabindex, aria-*, label, caption, scope and headers", () => {
  const out = render(PAGE);
  for (const want of [
    /<html[^>]*\blang="fr-CA"/,
    /<html[^>]*\bdir="ltr"/,
    /<h1[^>]*\blang="en"/,
    /<p[^>]*\blang="de"/,
    /<img[^>]*\balt="A red door"/,
    /<img[^>]*\btitle="Door"/,
    /<img[^>]*\balt=""/,
    /<nav[^>]*\baria-label="Sections"/,
    /<a[^>]*\baria-current="page"/,
    /<main[^>]*\btabindex="-1"/,
    /<div[^>]*\brole="note"/,
    /\baria-describedby="n1"/,
    /\baria-live="polite"/,
    /\baria-expanded="false"/,
    /\baria-hidden="false"/,
    /<label[^>]*\bfor="q"/,
    /<caption>Opening hours<\/caption>/,
    /<th[^>]*\bscope="col"/,
    /<td[^>]*\bheaders="h-day"/,
    /<svg[^>]*\brole="img"/,
    /<svg[^>]*\baria-label="Logo"/,
    /<svg[^>]*\btabindex="0"/,
    /<title>Logo<\/title>/,
    /<desc>Round<\/desc>/,
    /href="#main"/,
  ]) {
    assert.match(out, want);
  }
});

test("a11y: the banner is a labelled region, not a second banner landmark", () => {
  const bar = buildHeaderBar({ ...OPTS, verified: true });
  assert.match(bar, /<div id="lns-gateway-bar" role="region" aria-label="LNS gateway"/);
  assert.doesNotMatch(bar, /role="banner"/);
  assert.equal((bar.match(/role="/g) || []).length, 1, "only the banner itself has a role");
});

test("a11y: banner links are underlined and carry a focus ring the page cannot remove", () => {
  const bar = buildHeaderBar({ ...OPTS, verified: true });
  const links = bar.match(/<a [^>]*>/g) || [];
  assert.equal(links.length, 2, "Open in LNS Browser + Report abuse");
  for (const a of links) {
    assert.match(a, /text-decoration:underline!important/);
    assert.doesNotMatch(a, /text-decoration:none/);
    // all:initial resets outline, so the outline is set inline from a custom property the protect layer controls
    assert.match(a, new RegExp(`outline:var\\(${BAR_RING_VAR},0px\\) solid #[0-9a-f]{6}!important`));
    assert.doesNotMatch(a, /tabindex/);
  }
  const protect = buildProtectStyle();
  assert.match(protect, new RegExp(`#lns-gateway-bar a\\{${BAR_RING_VAR}:0px!important\\}`));
  assert.match(protect, new RegExp(`#lns-gateway-bar a:focus-visible\\{${BAR_RING_VAR}:3px!important\\}`));
  // The protect layer is the first stylesheet, so its !important rules beat every page rule (any layer or none)
  const out = render(PAGE);
  assert.ok(out.indexOf(protect) >= 0 && out.indexOf(protect) < out.indexOf("<body"), "protect layer is in <head>");
});

test("a11y: banner text follows the reader's text size (rem, clamped against page root sizes)", () => {
  const bar = buildHeaderBar({ ...OPTS, verified: false });
  assert.equal(BAR_FONT_SIZE, "clamp(12px,0.75rem,32px)");
  assert.doesNotMatch(bar, /font:12px/);
  const fonts = bar.match(/font:[^;!]+/g) || [];
  assert.ok(fonts.length >= 4);
  for (const f of fonts) assert.ok(f.startsWith(`font:${BAR_FONT_SIZE}/1.4 `), f);
  // A page that sets a tiny root size cannot shrink the banner: page CSS never reaches the inline !important font
  const out = render(`<!doctype html><html><head><style>html{font-size:1px}</style></head><body><p>x</p></body></html>`);
  assert.match(out, /<div id="lns-gateway-bar"[^>]*style="[^"]*font:clamp\(12px,0\.75rem,32px\)\/1\.4 monospace!important/);
});

test("a11y: the spacer is an invisible copy of the banner text, so it is as tall as the banner when it wraps", () => {
  for (const verified of [true, false]) {
    const bar = buildHeaderBar({ ...OPTS, verified });
    const spacerStart = bar.indexOf('<div aria-hidden="true"');
    assert.ok(spacerStart > 0, "spacer follows the banner");
    const banner = bar.slice(0, spacerStart);
    const spacer = bar.slice(spacerStart);
    assert.doesNotMatch(spacer, /(^|[;"])height:/, "no fixed-height spacer (only the shared min-height)");
    assert.match(spacer, /^<div aria-hidden="true" style="[^"]*position:static!important/);
    assert.match(spacer, /visibility:hidden!important/);
    assert.doesNotMatch(spacer, /<a\b/, "no links in the spacer (nothing to Tab to)");
    assert.doesNotMatch(spacer, /\bid=|data-lns-/, "the spacer is not a second banner");
    // same words, same box (padding, wrap, gap, min-height, font) as the banner
    const label = banner.match(/<span title="[^"]*" style="[^"]*">([^<]*)<\/span>/)[1];
    assert.ok(spacer.includes(`>${label}</span>`), "spacer repeats the label");
    for (const word of ["Open in LNS Browser", "Report abuse"]) assert.ok(spacer.includes(`>${word}</span>`), word);
    for (const decl of ["flex-wrap:wrap!important", "padding:8px 14px!important", "gap:4px 12px!important", "min-height:34px!important"]) {
      assert.ok(banner.includes(decl) && spacer.includes(decl), decl);
    }
    // every hidden child stays hidden (a visible child of a hidden parent would show)
    for (const span of spacer.match(/<span style="[^"]*"/g) || []) assert.match(span, /visibility:hidden!important/);
  }
  // path mode (index link) too
  const pathBar = buildHeaderBar({ ...OPTS, urlMode: "path" });
  assert.ok(pathBar.slice(pathBar.indexOf('<div aria-hidden="true"')).includes(">index</span>"));
});
