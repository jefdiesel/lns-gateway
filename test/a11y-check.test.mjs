import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  ALT_GUIDANCE,
  checkHtmlAccessibility,
  checkSiteAccessibility,
  contrastRatio,
  formatA11yReport,
  formatRatio,
  insertAltIntoTag,
  offerAltFixes,
  parseColor,
} from "../a11y-check.mjs";
import { parseSinglePublishArgs, singlePublish } from "../single-publish.mjs";

// A page that passes every rule; tests change one thing at a time.
function page({ head = "", body = "<h1>Opening hours</h1><p>We open at nine.</p>", lang = "en", title = "Alice" } = {}) {
  const langAttr = lang === null ? "" : ` lang="${lang}"`;
  const titleTag = title === null ? "" : `<title>${title}</title>`;
  return `<!doctype html>\n<html${langAttr}>\n<head>\n<meta charset="utf-8">\n${titleTag}\n${head}\n</head>\n<body>\n${body}\n</body>\n</html>\n`;
}

async function run(html, opts = {}) {
  return checkHtmlAccessibility(html, opts);
}

const codes = (res, severity = null) =>
  res.findings.filter((f) => !severity || f.severity === severity).map((f) => f.code);

test("a clean page has no findings", async () => {
  const res = await run(page());
  assert.deepEqual(res.findings, []);
  assert.equal(res.notChecked.total, 0);
});

// ---------------------------------------------------------------------------
// 1. Contrast
// ---------------------------------------------------------------------------

test("contrast: ratio maths, colour parsing and truncated display", () => {
  assert.equal(formatRatio(contrastRatio(parseColor("#000"), parseColor("#fff"))), "21.00");
  assert.equal(formatRatio(4.4999), "4.49");
  assert.deepEqual(parseColor("rgb(255 0 0 / 50%)"), { r: 255, g: 0, b: 0, a: 0.5 });
  assert.equal(parseColor("hsl(0, 0%, 100%)").r, 255);
  assert.equal(parseColor("rebeccapurple").g, 0x33);
  assert.equal(parseColor("not-a-colour"), null);
});

test("contrast: normal text fails below 4.5:1 and passes at or above it", async () => {
  const fail = await run(page({ body: '<h1>Hours</h1><p style="color:#777777">grey text</p>' }));
  const f = fail.findings.find((x) => x.code === "a11y-contrast" && x.detail.scheme === "light");
  assert.ok(f, "expected a light-pass contrast error");
  assert.equal(f.severity, "error");
  assert.equal(f.detail.fg, "#777777");
  assert.equal(f.detail.bg, "#ffffff");
  assert.equal(f.detail.need, 4.5);
  assert.match(f.message, /4\.47:1; needs 4\.5:1/);
  assert.match(f.message, /<p> "grey text"/);

  const pass = await run(page({ body: '<h1>Hours</h1><p style="color:#767676;background:#fff">grey text</p>' }));
  assert.equal(pass.findings.filter((x) => x.detail?.scheme === "light").length, 0);
});

test("contrast: large text (24px, or 18.66px bold) needs only 3:1", async () => {
  const css = "<style>.big{font-size:24px;color:#888888;background:#fff} .bold{font-size:19px;font-weight:700;color:#888888;background:#fff} .small{font-size:19px;color:#888888;background:#fff}</style>";
  const res = await run(page({ head: css, body: '<h1>T</h1><p class="big">big</p><p class="bold">bold</p><p class="small">small</p>' }));
  const light = res.findings.filter((x) => x.code === "a11y-contrast" && x.detail.scheme === "light");
  assert.equal(light.length, 1);
  assert.match(light[0].message, /<p\.small>/);
});

test("contrast: inherited colour, ancestor background, var() and alpha compositing", async () => {
  const css = `<style>
    :root { --ink: #222; --panel: #1a1a1a; }
    .panel { background: var(--panel); }
    .panel p { color: var(--ink); }
    .glass { background: rgba(255,255,255,0.5); }
    .glass span { color: rgba(0,0,0,0.9); }
  </style>`;
  const res = await run(page({ head: css, body: '<h1>T</h1><div class="panel"><p>dark on dark</p></div><div class="panel"><div class="glass"><span>ok</span></div></div>' }));
  const light = res.findings.filter((x) => x.code === "a11y-contrast" && x.detail.scheme === "light");
  assert.equal(light.length, 1, JSON.stringify(light));
  assert.equal(light[0].detail.fg, "#222222");
  assert.equal(light[0].detail.bg, "#1a1a1a");
});

test("contrast: a page that passes light can fail in the dark pass", async () => {
  const css = `<style>
    :root { --fg: #1c2230; --bg: #ffffff; }
    @media (prefers-color-scheme: dark) { :root { --fg: #3a3f48; --bg: #13151a; } }
    body { color: var(--fg); background: var(--bg); }
  </style>`;
  const res = await run(page({ head: css }));
  const c = res.findings.filter((x) => x.code === "a11y-contrast");
  assert.ok(c.length >= 1);
  assert.ok(c.every((x) => x.detail.scheme === "dark"));
  assert.match(c[0].message, /Low contrast \(dark\)/);
});

test("contrast: text with no background set fails dark only as a warning; both colours set is an error", async () => {
  const res = await run(page({ head: "<style>body{color:#333}</style>" }));
  assert.equal(res.findings.filter((x) => x.code === "a11y-contrast").length, 0);
  const dark = res.findings.filter((x) => x.code === "a11y-contrast-dark-bg");
  assert.ok(dark.length >= 1);
  assert.equal(dark[0].severity, "warning");
  assert.equal(dark[0].detail.bg, "#0f172a");
  assert.match(dark[0].message, /set a background colour for dark mode/);
  const both = await run(page({ head: "<style>@media (prefers-color-scheme: dark){body{color:#333;background:#111}}</style>" }));
  const err = both.findings.filter((x) => x.code === "a11y-contrast" && x.detail.scheme === "dark");
  assert.ok(err.length >= 1);
  assert.equal(err[0].severity, "error");
});

test("contrast: state pseudo-classes and pseudo-elements never apply to the base element", async () => {
  const css = "<style>a{color:#1d5bbf} a:hover{color:#eeeeee} a::before{color:#fefefe} p:focus-within{color:#fff}</style>";
  const res = await run(page({ head: css, body: '<h1>T</h1><p><a href="/hours">Opening hours</a></p>' }));
  assert.equal(res.findings.filter((x) => x.code === "a11y-contrast" && x.detail.scheme === "light").length, 0);
});

test("contrast: gradients, images, opacity and unknown colours are 'not checked', never passed or failed", async () => {
  const css = `<style>
    .g { background: linear-gradient(#fff, #000); color: #777; }
    .u { background-image: url(bg.png); color: #777; }
    .o { opacity: 0.6; color: #000; }
    .c { color: oklch(60% 0.1 200); }
  </style>`;
  const res = await run(page({ head: css, body: '<h1>T</h1><p class="g">a</p><p class="u">b</p><p class="o">c</p><p class="c">d</p>' }));
  assert.equal(codes(res).filter((c) => c === "a11y-contrast").length, 0);
  assert.equal(res.notChecked.total, 4);
  assert.equal(res.notChecked.reasons["background image or gradient"], 2);
  assert.equal(res.notChecked.reasons["opacity below 1"], 1);
  const lines = formatA11yReport({ pages: 1, errors: 0, warnings: 0, pagesWithFindings: 0, notCheckedTotal: 4, viewportWidth: 1280, files: [{ path: "/index.html", ...res }] });
  assert.ok(lines.some((l) => /not checked: contrast of 4 text item\(s\)/.test(l)));
  assert.ok(lines.some((l) => /contrast not checked for 4 text item\(s\)/.test(l)));
});

test("contrast: hidden text is skipped; repeated failures are grouped with a count", async () => {
  const css = "<style>.x{color:#999} .gone{display:none;color:#fefefe}</style>";
  const res = await run(page({ head: css, body: '<h1>T</h1><p class="x">one</p><p class="x">two</p><p class="x">three</p><p class="gone">hidden</p><p hidden style="color:#fff">h2</p>' }));
  const light = res.findings.filter((x) => x.code === "a11y-contrast" && x.detail.scheme === "light");
  assert.equal(light.length, 1);
  assert.match(light[0].message, /and 2 more like it/);
});

test("contrast: linked site stylesheets are read from the folder, outside ones are noted", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lns-a11y-css-"));
  try {
    await mkdir(join(dir, "docs"));
    await writeFile(join(dir, "style.css"), "p { color: #aaaaaa; }");
    await writeFile(
      join(dir, "docs", "index.html"),
      page({ head: '<link rel="stylesheet" href="../style.css"><link rel="stylesheet" href="https://cdn.example/x.css">' }),
    );
    const res = await checkSiteAccessibility(dir);
    assert.equal(res.pages, 1);
    const f = res.files[0];
    assert.ok(f.findings.some((x) => x.code === "a11y-contrast" && x.detail.fg === "#aaaaaa"));
    assert.ok(f.notes.some((n) => /outside the site/.test(n)));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2. Headings
// ---------------------------------------------------------------------------

test("headings: one h1 and steps down one level at a time pass; going back up is fine", async () => {
  const res = await run(page({ body: "<h1>A</h1><h2>B</h2><h3>C</h3><h2>D</h2><h3>E</h3><h4>F</h4><h2>G</h2>" }));
  assert.deepEqual(codes(res), []);
});

test("headings: no h1 or several h1s are warnings", async () => {
  const none = await run(page({ body: "<h2>B</h2><p>x</p>" }));
  assert.deepEqual(codes(none), ["a11y-h1-count"]);
  assert.equal(none.findings[0].severity, "warning");
  const two = await run(page({ body: "<h1>A</h1><h1>B</h1>" }));
  assert.deepEqual(codes(two), ["a11y-h1-count"]);
  assert.match(two.findings[0].message, /2 <h1> headings/);
});

test("headings: a skipped level going down and an empty heading are errors", async () => {
  const res = await run(page({ body: "<h1>A</h1><h2>B</h2><h4>D</h4><h3>  </h3>" }));
  const skip = res.findings.find((f) => f.code === "a11y-heading-skip");
  assert.equal(skip.severity, "error");
  assert.match(skip.message, /<h4> follows <h2>.*skipping h3/);
  assert.ok(res.findings.some((f) => f.code === "a11y-heading-empty" && f.severity === "error"));
  const imgHeading = await run(page({ body: '<h1><img src="logo.png" alt="Alice Bakery shop sign"></h1>' }));
  assert.deepEqual(codes(imgHeading), []);
});

// ---------------------------------------------------------------------------
// 3. Names
// ---------------------------------------------------------------------------

test("names: links need text; img alt or aria-label count", async () => {
  const res = await run(page({
    body: '<h1>T</h1><a href="/a"></a><a href="/b"><img src="b.png" alt="Map of the shop and the car park"></a><a href="/c" aria-label="Contact us"><svg aria-hidden="true"></svg></a>',
  }));
  assert.deepEqual(codes(res), ["a11y-link-name"]);
  assert.equal(res.findings[0].severity, "error");
});

test("names: vague link text is flagged; descriptive text is not", async () => {
  for (const text of ["click here", "Here", "Read more", "link"]) {
    const res = await run(page({ body: `<h1>T</h1><p><a href="/x">${text}</a></p>` }));
    assert.deepEqual(codes(res), ["a11y-link-vague"], text);
    assert.equal(res.findings[0].severity, "warning");
  }
  const ok = await run(page({ body: '<h1>T</h1><p><a href="/x">Read more about opening hours</a></p>' }));
  assert.deepEqual(codes(ok), []);
});

test("names: same link text to different places is a warning; the same place is not", async () => {
  const dup = await run(page({ body: '<h1>T</h1><a href="/a">Details</a><a href="/b">Details</a>' }));
  assert.deepEqual(codes(dup), ["a11y-link-duplicate"]);
  assert.equal(dup.findings[0].severity, "warning");
  const same = await run(
    page({ body: '<h1>T</h1><a href="../">Overview</a><a href="../index.html">Overview</a><a href="/">Overview</a>' }),
    { pagePath: "/docs/index.html" },
  );
  assert.deepEqual(codes(same), []);
});

test("names: buttons, form fields, svg role=img and iframes", async () => {
  const bad = await run(page({
    body: '<h1>T</h1><button></button><input type="text"><select></select><textarea></textarea><svg role="img"></svg><iframe src="/x.html"></iframe>',
  }));
  assert.deepEqual(codes(bad).sort(), [
    "a11y-button-name",
    "a11y-iframe-title",
    "a11y-input-label",
    "a11y-input-label",
    "a11y-input-label",
    "a11y-svg-name",
  ]);
  const good = await run(page({
    body:
      '<h1>T</h1><button>Send the form now</button><label for="n">Name</label><input id="n"><label>Email <input type="email"></label>' +
      '<span id="l">Topic</span><select aria-labelledby="l"></select><textarea aria-label="Message"></textarea>' +
      '<input type="hidden" name="x"><input type="submit">' +
      '<svg role="img"><title>Logo of Alice Bakery in red</title></svg><iframe src="/x.html" title="Shop map"></iframe>',
  }));
  assert.deepEqual(codes(good), []);
});

// ---------------------------------------------------------------------------
// 3b. Alt text rules
// ---------------------------------------------------------------------------

test("alt: missing alt is an error on every img, even with aria-label; alt=\"\" decoration passes", async () => {
  const res = await run(page({ body: '<h1>T</h1><img src="a.png"><img src="b.png" aria-label="Shop front at night"><img src="c.png" alt="">' }));
  assert.deepEqual(codes(res), ["a11y-img-alt", "a11y-img-alt"]);
  assert.ok(res.findings.every((f) => f.severity === "error" && f.hint === ALT_GUIDANCE));
});

test("alt: alt=\"\" on a link's only content or a figure's only content is an error", async () => {
  const link = await run(page({ body: '<h1>T</h1><a href="/menu"><img src="m.png" alt=""></a>' }));
  assert.deepEqual(codes(link), ["a11y-img-alt-empty"]);
  assert.match(link.findings[0].message, /only content of a link/);
  const fig = await run(page({ body: '<h1>T</h1><figure><img src="f.png" alt=""></figure>' }));
  assert.deepEqual(codes(fig), ["a11y-img-alt-empty"]);
  assert.match(fig.findings[0].message, /only thing in a <figure>/);
  const ok = await run(page({
    body: '<h1>T</h1><a href="/menu"><img src="i.png" alt=""> Lunch menu</a><figure><img src="f.png" alt=""><figcaption>The bakery in 1952, before the fire</figcaption></figure>',
  }));
  assert.deepEqual(codes(ok), []);
});

test("alt: the same alt on two different images is a warning; the same image twice is not", async () => {
  const alt = "Two loaves of rye bread on a table";
  const dup = await run(page({ body: `<h1>T</h1><img src="a.png" alt="${alt}"><img src="b.png" alt="${alt}">` }));
  assert.deepEqual(codes(dup), ["a11y-img-alt-duplicate"]);
  assert.equal(dup.findings[0].severity, "warning");
  const same = await run(page({ body: `<h1>T</h1><img src="a.png" alt="${alt}"><img src="./a.png" alt="${alt}">` }));
  assert.deepEqual(codes(same), []);
});

test("alt: short, file-name and generic alt are warnings", async () => {
  const cases = [
    ["Bread", "a11y-img-alt-short"],
    ["Fresh rye bread", "a11y-img-alt-short"],
    ["IMG_1234.jpg", "a11y-img-alt-generic"],
    ["photo.webp", "a11y-img-alt-generic"],
    ["logo", "a11y-img-alt-generic"],
    ["Image", "a11y-img-alt-generic"],
    ["picture", "a11y-img-alt-generic"],
    ["Image of a baker shaping dough by hand", "a11y-img-alt-generic"],
    ["Photo of the shop front on Main Street", "a11y-img-alt-generic"],
  ];
  for (const [alt, code] of cases) {
    const res = await run(page({ body: `<h1>T</h1><img src="x.png" alt="${alt}">` }));
    assert.deepEqual(codes(res), [code], alt);
    assert.equal(res.findings[0].severity, "warning");
  }
  const ok = await run(page({ body: '<h1>T</h1><img src="x.png" alt="A baker shaping dough by hand">' }));
  assert.deepEqual(codes(ok), []);
});

test("alt: promotional words and '!' are warnings that quote the word", async () => {
  const res = await run(page({ body: '<h1>T</h1><img src="x.png" alt="Our stunning, world-class bakery on Main Street!">' }));
  const promo = res.findings.find((f) => f.code === "a11y-img-alt-promo");
  assert.equal(promo.severity, "warning");
  assert.match(promo.message, /"stunning"/);
  assert.match(promo.message, /"world-class"/);
  assert.match(promo.message, /"!"/);
  for (const w of ["Amazing", "BEST", "unlock", "Experience", "solution"]) {
    const r = await run(page({ body: `<h1>T</h1><img src="x.png" alt="A loaf of bread, the ${w} one here">` }));
    assert.ok(r.findings.some((f) => f.code === "a11y-img-alt-promo" && f.message.includes(`"${w.toLowerCase()}"`)), w);
  }
  // "bestow" and "leadingly" are not the promotional words
  const ok = await run(page({ body: '<h1>T</h1><img src="x.png" alt="A mayor about to bestow a medal">' }));
  assert.deepEqual(codes(ok), []);
});

test("alt: every alt finding prints the guidance line in the report", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lns-a11y-guide-"));
  try {
    await writeFile(join(dir, "index.html"), page({ body: '<h1>T</h1><img src="x.png" alt="logo"><img src="y.png">' }));
    const res = await checkSiteAccessibility(dir);
    const lines = formatA11yReport(res, { displayBase: dir });
    const guidance = lines.filter((l) => l.trim() === ALT_GUIDANCE);
    assert.equal(guidance.length, 2);
    assert.ok(lines.some((l) => /index\.html:\d+ +error +<img src="y\.png"> has no alt/.test(l)));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("alt fixer: writes only after confirmation, shows a one-line diff, re-checks", async () => {
  assert.equal(insertAltIntoTag('<img src="a.png">', 'A "red" door'), '<img src="a.png" alt="A &quot;red&quot; door">');
  assert.equal(insertAltIntoTag('<img src="a.png" />', "x"), '<img src="a.png" alt="x" />');

  const dir = await mkdtemp(join(tmpdir(), "lns-a11y-fix-"));
  try {
    const original = page({ body: '<h1>T</h1>\n<img src="a.png">\n<img src="b.png">' });
    await writeFile(join(dir, "index.html"), original);
    const res = await checkSiteAccessibility(dir);
    assert.equal(res.errors, 2);

    // Declined: nothing written.
    const logs = [];
    const declined = await offerAltFixes(res, {
      ask: async () => "A red front door with a brass handle",
      confirm: async () => false,
      log: (l) => logs.push(l),
    });
    assert.equal(declined.edited, 0);
    assert.equal(await readFile(join(dir, "index.html"), "utf-8"), original);
    assert.ok(logs.some((l) => l.includes(`- <img src="a.png">`)));
    assert.ok(logs.some((l) => l.includes(`+ <img src="a.png" alt="A red front door with a brass handle">`)));
    assert.ok(logs.some((l) => l.includes(ALT_GUIDANCE)));

    // First accepted, second skipped with an empty answer.
    let n = 0;
    const fixed = await offerAltFixes(res, {
      ask: async () => (n++ === 0 ? "A red front door with a brass handle" : ""),
      confirm: async () => true,
      log: () => {},
    });
    assert.equal(fixed.edited, 1);
    const after = await readFile(join(dir, "index.html"), "utf-8");
    assert.match(after, /<img src="a\.png" alt="A red front door with a brass handle">/);
    assert.match(after, /<img src="b\.png">/);
    assert.equal(res.errors, 1, "result is re-checked after writing");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. Basics
// ---------------------------------------------------------------------------

test("basics: html lang and a non-empty title are required", async () => {
  assert.deepEqual(codes(await run(page({ lang: null }))), ["a11y-lang"]);
  assert.deepEqual(codes(await run(page({ lang: "" }))), ["a11y-lang"]);
  assert.deepEqual(codes(await run(page({ title: null }))), ["a11y-title"]);
  assert.deepEqual(codes(await run(page({ title: "  " }))), ["a11y-title"]);
  assert.deepEqual(codes(await run("<h1>Draft</h1>")), ["a11y-lang", "a11y-title"]);
});

test("basics: meta viewport must not disable zoom", async () => {
  const vp = (c) => page({ head: `<meta name="viewport" content="${c}">` });
  assert.deepEqual(codes(await run(vp("width=device-width, user-scalable=no"))), ["a11y-viewport-zoom"]);
  assert.deepEqual(codes(await run(vp("width=device-width, initial-scale=1, maximum-scale=1"))), ["a11y-viewport-zoom"]);
  assert.deepEqual(codes(await run(vp("width=device-width, initial-scale=1"))), []);
  assert.deepEqual(codes(await run(vp("width=device-width, maximum-scale=5"))), []);
});

// ---------------------------------------------------------------------------
// Site walk and `lns publish` integration
// ---------------------------------------------------------------------------

test("site walk skips dotfiles and excluded paths, and groups findings per file", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lns-a11y-site-"));
  try {
    await mkdir(join(dir, "drafts"));
    await mkdir(join(dir, ".well-known"));
    await writeFile(join(dir, "index.html"), page());
    await writeFile(join(dir, "about.html"), page({ lang: null, body: "<h2>About</h2>" }));
    await writeFile(join(dir, "drafts", "x.html"), "<p>no lang</p>");
    await writeFile(join(dir, ".well-known", "y.html"), "<p>no lang</p>");
    const res = await checkSiteAccessibility(dir, { exclude: ["drafts/"] });
    assert.equal(res.pages, 2);
    assert.equal(res.errors, 1);
    assert.equal(res.warnings, 1);
    assert.equal(res.pagesWithFindings, 1);
    const lines = formatA11yReport(res, { displayBase: dir });
    assert.ok(lines.some((l) => /about\.html:2 +error +<html> has no lang/.test(l)));
    assert.match(lines.at(-1), /1 error\(s\), 1 warning\(s\) in 1 of 2 page\(s\)/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

async function makeRepo(pages) {
  const repo = await mkdtemp(join(tmpdir(), "lns-a11y-pub-"));
  await mkdir(join(repo, "site"));
  for (const [rel, html] of Object.entries(pages)) await writeFile(join(repo, "site", rel), html);
  await writeFile(
    join(repo, "lns.json"),
    JSON.stringify({ name: "alice", folder: "site", storage: "http://127.0.0.1:1", rpc: "http://127.0.0.1:1/" }),
  );
  return repo;
}

function countingFetch() {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    throw new Error("network disabled in test");
  };
  return { calls, fetchImpl };
}

test("lns publish: default prints accessibility errors and continues past the check", async () => {
  const repo = await makeRepo({ "index.html": page({ lang: null }) });
  try {
    const { fetchImpl } = countingFetch();
    const logs = [];
    const res = await singlePublish({ cwd: repo, lnsOnly: true, dryRun: true, fetchImpl, log: (l) => logs.push(l) });
    assert.notEqual(res.failedStep, "check");
    assert.equal(res.steps.a11y.errors, 1);
    assert.ok(logs.some((l) => /site\/index\.html:2 +error +<html> has no lang/.test(l)));
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("lns publish --strict: an accessibility error stops at step 1 before any network call", async () => {
  const repo = await makeRepo({ "index.html": page({ lang: null }) });
  try {
    const { calls, fetchImpl } = countingFetch();
    const res = await singlePublish({ cwd: repo, lnsOnly: true, strict: true, yes: true, fetchImpl, log: () => {} });
    assert.equal(res.ok, false);
    assert.equal(res.failedStep, "check");
    assert.match(res.message, /--strict \(1 accessibility error\(s\)\)/);
    assert.equal(calls.length, 0);
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("lns publish --strict: accessibility warnings alone do not block; --no-a11y skips the checks", async () => {
  const repo = await makeRepo({ "index.html": page({ body: "<h2>No main heading</h2>" }) });
  try {
    const { fetchImpl } = countingFetch();
    const res = await singlePublish({ cwd: repo, lnsOnly: true, dryRun: true, strict: true, fetchImpl, log: () => {} });
    assert.notEqual(res.failedStep, "check");
    assert.equal(res.steps.a11y.warnings, 1);

    await writeFile(join(repo, "site", "index.html"), page({ lang: null, title: null }));
    const skipped = await singlePublish({ cwd: repo, lnsOnly: true, dryRun: true, strict: true, a11y: false, fetchImpl, log: () => {} });
    assert.notEqual(skipped.failedStep, "check");
    assert.deepEqual(skipped.steps.a11y, { skipped: true });

    assert.equal(parseSinglePublishArgs(["--no-a11y"]).flags.noA11y, true);
    assert.equal(parseSinglePublishArgs([]).flags.noA11y, false);
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("lns publish: the alt prompt runs only when offered, never with --yes, and can unblock --strict", async () => {
  const repo = await makeRepo({ "index.html": page({ body: '<h1>T</h1><img src="door.png">' }) });
  try {
    const { fetchImpl } = countingFetch();
    let asked = 0;
    const altFix = {
      ask: async () => {
        asked += 1;
        return "A red front door with a brass handle";
      },
      confirm: async () => true,
    };
    const withYes = await singlePublish({ cwd: repo, lnsOnly: true, strict: true, yes: true, altFix, fetchImpl, log: () => {} });
    assert.equal(withYes.failedStep, "check");
    assert.equal(asked, 0);

    const interactive = await singlePublish({ cwd: repo, lnsOnly: true, strict: true, altFix, fetchImpl, log: () => {} });
    assert.equal(asked, 1);
    assert.notEqual(interactive.failedStep, "check");
    assert.match(await readFile(join(repo, "site", "index.html"), "utf-8"), /alt="A red front door with a brass handle"/);
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test("contrast: positioned boxes without their own background and unparsed colours are 'not checked'", async () => {
  const css = `<style>
    .hero { position: relative; }
    .over { position: absolute; color: #777; }
    .own { position: absolute; background: #fff; color: #000; }
    .sys { color: GrayText; }
  </style>`;
  const res = await run(page({ head: css, body: '<h1>T</h1><div class="hero"><img src="h.jpg" alt="A harbour at dawn with fishing boats"><p class="over">over the photo</p><p class="own">own background</p></div><p class="sys">system colour</p>' }));
  assert.equal(codes(res).filter((c) => c === "a11y-contrast").length, 0);
  assert.equal(res.notChecked.reasons["positioned box with no opaque background"], 1);
  assert.equal(res.notChecked.reasons["colour value not understood by the checker"], 1);
});

test("contrast: findings say when a colour came from the defaults, not the page", async () => {
  const res = await run(page({ head: "<style>body{color:#333}</style>" }));
  const dark = res.findings.find((x) => x.code === "a11y-contrast-dark-bg");
  assert.match(dark.message, /the page sets no background, so the Names Browser dark theme is used/i);
  // Light pass with an unset background still says the colour came from the defaults.
  const light = await run(page({ head: "<style>p{color:#999}</style>" }));
  assert.match(light.findings.find((x) => x.code === "a11y-contrast").message, /\[background not set by the page: browser defaults\]/);
  const own = await run(page({ head: "<style>p{color:#999;background:#fff}</style>" }));
  assert.ok(own.findings.filter((x) => x.code === "a11y-contrast").every((x) => !/not set by the page/.test(x.message)));
});

test("alt fixer: refuses to edit a page that is not valid UTF-8", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lns-a11y-latin1-"));
  try {
    const bytes = Buffer.concat([Buffer.from(page({ body: '<h1>Caf' }), "utf-8"), Buffer.from([0xe9]), Buffer.from('</h1><img src="a.png">')]);
    await writeFile(join(dir, "index.html"), bytes);
    const res = await checkSiteAccessibility(dir);
    const logs = [];
    let asked = 0;
    const out = await offerAltFixes(res, { ask: async () => (asked++, "A red front door with a brass handle"), confirm: async () => true, log: (l) => logs.push(l) });
    assert.equal(out.edited, 0);
    assert.equal(asked, 0);
    assert.ok(logs.some((l) => /not valid UTF-8/.test(l)));
    assert.ok((await readFile(join(dir, "index.html"))).equals(bytes));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
