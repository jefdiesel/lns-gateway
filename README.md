# LNS Static Gateway (`lns-gateway`)

Builds verified, sanitized static snapshots of LNS name websites for ordinary browsers at `nameswallet.app/lns/<name>/...`.

No server code or Worker runs when a visitor loads a page. All chain reads, storage fetches, hash checks, and HTML rewrites happen offline on your own machine on a schedule.

## Requirements

- **Node 24 or newer** (uses built-in `node:crypto` `argon2`, SHA-256, and AES-256-GCM; `snapshot.mjs` checks `process.versions.node` and refuses with a plain message below Node 24 without falling back to npm).
- **Zero npm dependencies**: `package.json` lists no dependencies and no `node_modules` directory is installed or used.
- **Browser code rule**: any code that runs in a browser uses WebCrypto (`crypto.subtle`), and Argon2id comes from **one** vendored, audited, dependency-free file alongside its license file and a SHA-256 pin checked by tests (`vendor/pins.json`). No npm. (`lns-gateway` v1 ships no browser JS; all gateway snapshots enforce `script-src 'none'`.)

## Site Authoring Rule (Modern Web, No Build Step)

Sites hosted on LNS names are modern web with no build step:
- Plain HTML, modern CSS, native ES modules and import maps, and web components.
- No bundler, no framework, no `node_modules`.
- **The folder written is the folder published.** Upload that folder straight to Logos Storage (or publish a single HTML page under 78 KB on chain) and pin its CID and SHA-256 in the LNS name record.
- Gateway compatibility: because `nameswallet.app/lns/<name>/` serves multiple names on one origin with `script-src 'none'`, keep core content and links in plain HTML and CSS so pages work both in LNS Browser and on the static gateway.

## How It Works

1. Checks that Node is **Node 24 or newer** with built-in `crypto.argon2`.
2. Reads the bare LNS names listed in `names.json` (for example `["demo"]`).
3. Resolves each name on LEZ 0.4 using `derive.mjs` (`node:crypto` Argon2id + AES-256-GCM + SHA-256) and package-free helpers from `lns-browser/basecamp/qml/logic.mjs`.
4. Loads either:
   - the name's Logos Storage CID bundle (`cid` + `cid.sha256` + optional v1 manifest) from `LOGOS_STORAGE_API`, or
   - the name's on-chain page (`SetPage`, up to about 78 KB of HTML).
5. Checks SHA-256 of the root blob and every file in a manifest. Refuses the entire site if any hash is missing or wrong.
6. Sanitizes HTML, CSS, and SVG:
   - strips scripts, event handlers, frames, objects, meta redirects, and external subresources;
   - rewrites `lns://other` links to `/lns/other/` and scopes root-relative paths under `/lns/<name>/`;
     (the subdomain gateway rewrites `lns://other/path` to `https://other.<GATEWAY_DOMAIN>/path` instead, and a
     site's own `lns://<name>/path` to `/path`; an `lns://` link whose name is not a valid LNS name loses its href);
   - adds a strict `<meta http-equiv="Content-Security-Policy">` (`default-src 'none'; script-src 'none'; connect-src 'none'; ...`) and `no-referrer`;
   - adds a small header bar: `lns://<name> · verified <hash> · from chain/CID`.
7. Writes `out/lns/<name>/...` and `out/lns/index.json` (`name`, `source`, `hash`, `time`) **only when content changes**.

## Running Once

Requires **Node 24 or newer** (no `npm install`). Set `LOGOS_STORAGE_API` to your Logos Storage node API URL (needed for CID sites; on-chain pages work without it):

```sh
LOGOS_STORAGE_API="<your-storage-api-url>" node snapshot.mjs
```

Run tests (no network, no `node_modules`):

```sh
node --test test/*.test.mjs
```

Optional environment variables or CLI flags:
- `LNS_NAMES_FILE` / `--names` (default: `names.json`)
- `LNS_OUT_DIR` / `--out` (default: `out`)
- `LNS_SEQUENCER_URL` / `--sequencer`
- `LNS_REGISTRY` / `--registry`
- `LOGOS_STORAGE_API` / `--storage`

## Running on a Schedule and Deploying `out/`

Run the snapshot job on your own machine (with **Node 24 or newer**) every 10 minutes and publish `out/` only when files changed.

Example cron entry:

```cron
*/10 * * * * cd <repo-dir>/lns-gateway && LOGOS_STORAGE_API="<your-storage-api-url>" node snapshot.mjs && <static-deploy-command> out/
```

For Cloudflare Pages (static files only, no Functions or Workers):
- Publish the `out/` directory with your static deploy tool (for example Wrangler Pages deploy or a Git push of `out/`).
- Do not add a `_worker.js` or `functions/` handler under `/lns/`.
- Because `snapshot.mjs` writes only changed files, you can skip the deploy step whenever `out/` has no diff.

## Cost Model (Zero Marginal Cost)

Every route under `/lns/` is a pre-built static file served from Cloudflare's edge cache. No Worker, function, or origin server runs per visitor.

| Path | Serving mode | Expected requests | Bot worst case (500 req/s) | Marginal cost |
| --- | --- | --- | --- | --- |
| `/lns/index.json` | Static JSON file | Low (directory / refresh checks) | 500 req/s served from CDN cache | $0 |
| `/lns/<name>/` | Static HTML file | Low to medium (page views) | 500 req/s served from CDN cache | $0 |
| `/lns/<name>/<asset>` | Static CSS / image / subpage | Medium (page subresources) | 500 req/s served from CDN cache | $0 |

Notes:
- Chain RPC and Logos Storage queries happen only during the scheduled build on our own machine, never on visitor traffic.
- A 500 req/s bot storm (~43 million requests/day) hits static CDN assets only and triggers zero origin compute and zero Worker invocations.

## Trust Note for Visitors

What a visitor **can** trust:
- Strict CSP (`script-src 'none'`, `connect-src 'none'`) blocks scripts and external tracking requests inside snapshotted pages.
- Every CID file was SHA-256 verified against the on-chain LNS record and site manifest at snapshot time.
- The verified hash is shown in the top bar and recorded in `/lns/index.json`, so you can compare it directly against LNS Browser or the chain.

What a visitor **cannot** trust without verifying locally:
- The snapshot may be older than the latest on-chain update (up to one refresh interval).
- Ordinary browsers cannot check LEZ state or Logos Storage hashes themselves here, so visitors trust our snapshot machine, our LEZ RPC, and Cloudflare not to alter the served HTML.
- For full end-to-end verification, open `lns://<name>` directly in LNS Browser or Basecamp connected to your own node.

## Single publish for https:// and lns://

`lns publish` publishes the **same** site folder to both your `https://` host and your `lns://` name in one safe, re-runnable command — for any site and any HTTPS provider (Cloudflare Pages, GitHub Pages, `rsync`, S3, etc.), not only `nameswallet.app`.

Run it from your site repository root (where `lns.json` lives):

```sh
node /path/to/lns-gateway/lns.mjs publish [--dry-run] [--lns-only] [--https-only] [--yes] [--strict] [--no-avatar] [--no-a11y]
```

(You can also link `lns-gateway/lns.mjs` onto your `PATH` as `lns`, or run `node /path/to/lns-gateway/publish.mjs` in a directory containing `lns.json`.)

### `lns.json` fields

Place `lns.json` at the root of your site repository:

| Field | Required | Description |
| --- | --- | --- |
| `name` | Yes | Bare LNS name to publish to (for example `"nameswallet"`). |
| `folder` | Yes | Path (relative to `lns.json`) to the site folder to publish (for example `"site"`). |
| `exclude` | No | Array of file/folder patterns excluded from the LNS tree but kept for `https://` (for example `["_headers"]`). Dotfiles (including `.well-known/`) never enter the LNS tree. |
| `icon` | No | Path to a site icon (for example `"assets/icon.png"` inside `folder`), used as both the `https://` favicon (`<link rel="icon">`) and the LNS `--avatar`. Must be PNG, JPEG, GIF, or WebP, at most 12 KiB, and at most 256×256. `.ico` and `.svg` are refused. |
| `lns.replace` | No | Object mapping site-relative paths (for example `"apps/index.html"`) to `{ "command": "...", "output": "..." }`. Each command runs before LNS upload with `LNS_NAME` and `LNS_RPC` set, and `output` replaces that path in the LNS tree only (the `https://` copy is untouched). |
| `lns.excludeScripts` | No | Boolean (default `false`). When `true`, leaves `.js`/`.mjs` files and `<script>` tags out of the LNS tree only while keeping them intact for `https://`. |
| `storage` | For LNS | Logos Storage REST API URL. Accepts both bare host URLs (`http://127.0.0.1:18183`) and full API URLs (`http://127.0.0.1:18183/api/storage/v1`); `/api/storage/v1` is appended automatically when missing. Falls back to `LOGOS_STORAGE_API`. |
| `rpc` | No | LEZ 0.4 sequencer JSON-RPC URL (default: `https://lez.nameswallet.app/`, or `LNS_SEQUENCER_URL`). |
| `registry` | No | LNS registry program account ID (default: `6Yxj5k8AiuBSuMAYVQFGrYKjJGUSSaWWgoB9D9XXN3gA`, or `LNS_REGISTRY`). |
| `names` | No | Command name or path to your local `names` CLI binary (default: `"names"`). `lns publish` never reads, prints, or passes private keys or passwords; the CLI uses your own wallet. |
| `https.url` | Unless `--lns-only` | Public `https://` base URL where the site is served (for example `"https://nameswallet.app"`). Verified via `/.well-known/lns.json` and one page fetch. |
| `https.command` | Unless `--lns-only` | Your own deploy command run in the repo root with `LNS_ROOT_CID` and `LNS_ROOT_SHA256` set in its environment. Its exit code decides success. |
| `title` | No | Optional `# title` header written on the root `lns-links/1` list. |
| `maxFiles` / `maxBytes` / `maxFileBytes` | No | Optional safety limits checked before upload (defaults: 2,000 files, 200 MiB total, 100 MiB per file). |

### What `lns publish` does (in order)

1. **Check:** Verifies `folder` exists, every non-excluded file/folder name is a valid `lns-links/1` segment name (no symlinks), and sizes are within limits. Validates `icon` (or resolves fallback avatar) before anything is sent. Reports patterns that the LNS Browser strips or blocks under CSP — plus every non-replaced HTML page with a `<script>` tag as `"shows without its scripts on LNS"` — as warnings (non-blocking unless `--strict`). Then runs the accessibility checks on every HTML page (see [Accessibility checks](#accessibility-checks-a11y-checkmjs)); with `--strict`, any accessibility error stops here too.
2. **LNS upload:** If `icon` is configured (and not `--lns-only` or `--dry-run`), adds `<link rel="icon" href="...">` to HTML pages that lack one. If `lns.replace` is configured, runs each generator command in the repo root with `LNS_NAME` and `LNS_RPC` set and substitutes its `output` file into the LNS tree only. Then runs `lns-gateway/publish.mjs` (`publishSite`) bottom-up, diffing against the name's current on-chain root and uploading only changed files and their ancestor folder lists (leaving `.js` files and `<script>` tags out of the LNS tree when `lns.excludeScripts: true`). Files in `exclude` and dotfiles (including `.well-known/`) never enter the LNS tree.
3. **Proof:** Writes `<folder>/.well-known/lns.json` (`{"version":1,"name","rootCid","rootSha256","publishedAt"}`) for the `https://` copy only and keeps it on disk (dotfiles never enter the LNS tree, so both copies are otherwise byte-identical except where `lns.replace` or `lns.excludeScripts` differs intentionally).
4. **https:** Runs `https.command` in the repo root with `LNS_ROOT_CID` and `LNS_ROOT_SHA256` exported. Skipped automatically when the LNS tree is unchanged, no favicons were added, and `<https.url>/.well-known/lns.json` already serves the same root.
5. **Sign:** Shows the exact `names profile <name> --cid <rootCid> --set cid.sha256=<rootSha256> --set cid.type=links [--avatar <icon>]` command and expected fee (`~250,000 LEZ`), asks for confirmation unless `--yes` is passed, and invokes your `names` CLI (updating CID, SHA-256, type, and avatar in ONE transaction). Skipped when on-chain `lns://<name>` already matches.
6. **Verify:** Fetches `<https.url>/.well-known/lns.json` plus one page and resolves `lns://<name>` on chain, reporting `https and lns:// both serve root <cid>` or exactly which side is behind.

Re-running `lns publish` is always safe: unchanged content uploads nothing, an unchanged proof file is left untouched, an up-to-date HTTPS host is skipped, and an unchanged root + avatar sends no new transaction.

Flags:
- `--dry-run`: prints every step and command without uploading, injecting favicons, running replacement generators, writing `.well-known/lns.json`, deploying, or signing.
- `--lns-only`: runs Check, LNS replacements & upload, Sign, and LNS verification (skips favicon injection, proof write, and `https.command`).
- `--https-only`: runs Check, favicon injection (if `icon` set), Proof (using the on-chain or existing local proof root if available), `https.command`, and HTTPS verification.
- `--yes` / `-y`: skips the confirmation prompt before invoking `names`.
- `--strict`: fails Step 1 if any LNS Browser compatibility warning or any accessibility **error** is found (accessibility warnings never block).
- `--no-a11y`: skips the accessibility checks.
- `--no-avatar`: omits `--avatar` from the `names profile` update (any avatar already on chain is kept).
- `--icon <path>`, `--config <path>`, `--storage <url>`, `--rpc <url>`, `--registry <id>`, `--names <cmd>`, `--json`: override config values or emit JSON output.

### Accessibility checks (`a11y-check.mjs`)

Step 1 checks every `.html`/`.htm` page in `folder` (same skips as the upload: dotfiles, `exclude`, symlinks; pages over 5 MiB are listed as not checked). It reads only local files: inline `style=""`, `<style>`, and the site's own `<link rel="stylesheet">` files (and their site-local `@import`s). No network, no npm dependencies, no browser. For `lns.replace` paths the original page (the `https://` copy) is checked, not the generated LNS file. The legacy `lns publish <folder> <name>` mode runs no accessibility checks.

| Check | Error (blocks with `--strict`) | Warning (never blocks) |
| --- | --- | --- |
| Contrast (WCAG 2.2 AA thresholds) | Text below 4.5:1, or below 3:1 for large text (24px, or 18.66px and bold). Checked twice: light, then dark (`@media (prefers-color-scheme: dark)` applied). | A dark-pass failure where the page sets no background, so the Names Browser's dark background is used ("set a background colour for dark mode"). |
| Headings | A level skipped going down (`h2` then `h4`); an empty heading. | No `h1`, or more than one. |
| Names | A link, button, `svg role="img"`, form field or `iframe` with no name; an `img` with no `alt` (even with `aria-label`); `alt=""` on an image that is a link's or a `figure`'s only content. | Link text that is only "click here", "here", "read more", "link" (and a few like them); the same link text going to different places; the same `alt` on different images; `alt` under 4 words, a file name, just "image"/"photo"/"picture"/"logo", or starting "image of"/"photo of"/"picture of"; promotional words in `alt` ("stunning", "best", "unlock", "experience", "!" and others; the word is quoted); an absolute link to an LNS site on a gateway (`https://vest.lnsweb.online/`, `https://vest.nameswallet.app/`; not reserved hosts like `lez` or `www`): "use lns://vest instead" (`lns-link-gateway`; LNS browsers open `lns://` directly and the https gateway rewrites it to the https address). |
| Basics | No `<html lang>`; no or empty `<title>`; `meta viewport` with `user-scalable=no` or `maximum-scale` below 2. | |

Every alt finding prints one line of guidance: *Describe the image as if to someone who has never seen it: what is in it, what is happening, any text it shows. Plain words, no selling.*

**Fixing alt text as you go.** In an interactive terminal (not `--yes`, `--json` or `--dry-run`), for each `img` with no `alt`, `lns publish` shows the file, line and `src` and asks for alt text (Enter skips, `-` means decoration, `alt=""`). It then shows the exact one-line change (`- <img …>` / `+ <img … alt="…">`) and writes the HTML file only if you answer `y`. The pages are re-checked afterwards, so a fixed page no longer blocks `--strict`. Without a terminal, or with `--yes`, it never prompts and never edits files.

**How contrast is worked out.** The checker builds the page tree, applies the cascade (specificity, source order, `!important`, inheritance, custom properties and `var()`, `background` and `font` shorthands, `calc()`/`clamp()` font sizes), and composites semi-transparent colours over the ancestors' backgrounds. Rules with a state pseudo-class (`:hover`, `:focus`, …) or a pseudo-element (`::before`, …) are never applied. Width media queries are read at a 1280px viewport. Text that is `display: none`, `visibility: hidden` or under `hidden` is skipped. Defaults when a page sets no colours: light pass black on white with `#0000ee` links (ordinary browsers); dark pass `#e6edf7` on `#0f172a` with `#60a5fa` links (the Names Browser's dark theme, which it applies to every page in dark mode). Text it cannot work out is reported per page as **not checked**, with the reason, and is never counted as a pass: a background image or gradient, opacity below 1, an unset `var()`, a colour function it does not parse (`oklch()`, `color-mix()`, …), an unknown text size where the ratio is between 3:1 and 4.5:1, form controls with browser-default colours, and text inside `svg`.

Output is grouped per file with `path:line`, then a summary:

```text
  Accessibility: checking 3 page(s) (contrast in light and dark, headings, names, lang/title/zoom)
    site/about.html
      site/about.html:2  error    <html> has no lang: add lang="en" (or the page's language)
      site/about.html:14  error    Low contrast (dark): <p.note> "Closed on Sundays" is #5a6373 on #13151a, 3.01:1; needs 4.5:1
      site/about.html:20  warning  alt "Shop" is under 4 words
        Describe the image as if to someone who has never seen it: what is in it, what is happening, any text it shows. Plain words, no selling.
  Accessibility: 2 error(s), 1 warning(s) in 1 of 3 page(s). Automated subset only (no keyboard or screen reader test); width queries read at 1280px.
```

This is an automated subset. It does not test keyboard use, focus, screen readers, reading order, zoom reflow or text in images, and passing it is not a claim of conformance to WCAG or any other standard.

### Site icon (`icon` -> https favicon & LNS avatar)

Add one `"icon"` field to `lns.json` to drive both the `https://` favicon and the LNS avatar:

```json
{
  "name": "nameswallet",
  "folder": "site",
  "icon": "assets/icon.png",
  "storage": "http://127.0.0.1:18183",
  "https": { "url": "https://nameswallet.app", "command": "npx cf deploy" }
}
```

- **https build:** Every non-excluded HTML page in `folder` that does not already have a `<link rel="icon">` (or `<link rel="shortcut icon">`) gets `<link rel="icon" href="/assets/icon.png">` inserted automatically. Pages that already define their own icon link are left untouched.
- **LNS publish:** The `names profile` command automatically includes `--avatar site/assets/icon.png`, updating `cid`, `cid.sha256`, `cid.type`, and `avatar` in **one** transaction so the LNS Browser displays the icon on tiles, history, and tabs.
- **Checks before anything is sent:**
  - Format must be **PNG, JPEG, GIF, or WebP** (checked from magic bytes and headers; `.ico` and `.svg` are refused because SVG can carry script).
  - Size must be **at most 12 KiB** (12,288 bytes, the on-chain record limit).
  - Dimensions must be **at most 256×256** (read directly from the binary image header).
  - If an explicitly configured `icon` fails any check, `lns publish` stops before uploading or deploying and prints a plain reason (for example: `assets/icon.png is 31 KB; the avatar limit is 12 KB: use a 64x64 PNG`).
- **Fallback when `icon` is omitted:** `lns publish` checks `<link rel="icon">` in root `index.html`, then `favicon.png` at the site root. If the fallback file is unusable (for example `.ico`, `.svg`, or over 12 KiB), `lns publish` warns with the exact reason and continues without `--avatar`.
- **Keeping an existing avatar / `--no-avatar`:** Pass `--no-avatar` to disable setting `--avatar`. Whenever `--avatar` is omitted (because of `--no-avatar` or no usable icon), any avatar the name already has on chain is kept untouched.

### Members-only folders (`gate`)

`"gate": { "collection": "<64 hex>", "paths": ["members/"], "nftProgram": "<lez_nft program id>" }` encrypts those folders for holders of the collection's ticket NFT (LNS gate v1). `lns publish` runs the accessibility checks on the plaintext first, then reads the collection's tickets **from chain** over `rpc` (`gate-chain.mjs`: the collection's `minted`, each serial's ticket index, each ticket's holder key and end date, and the box office's house ticket), encrypts each gated file (AES-256-GCM, opaque `g-<hex>.bin` names, an encrypted `lns-gate.map` per folder), writes `lns-gate.ring` (the epoch key wrapped to every live ticket's holder key; expired tickets get none) and sets `gate=nft`, `gate.collection`, `gate.paths` on the record. It starts a new epoch whenever the live tickets change (a sale, an expiry, a renewal) and prints the `lez-nft set-head-commit` call for the collection's creator. Public paths are unchanged.

- `seedFile` defaults to `~/.config/lns/gate/<collection>.seed`, outside the repo, and must never be inside the site folder; it opens every members' page ever published. `stateFile` (`.lns-gate-state.json`) is not secret.
- There is no holder file: `gate.holdersFile` is refused. (Tests inject tickets with `singlePublish({ gateHolders })` as an offline fixture only.)
- **https:** `https.command` deploys the local folder as it is. On a gated site `lns publish` runs it only with `"httpsExcludesGated": true` in `gate` (leave the gated folders out of that deploy), and then **checks**: it fetches every members' file and folder URL from `https.url` and fails the publish, before signing, if any of them answers with the plain text. Otherwise publish with `--lns-only`. The HTTPS gateway never shows members' pages (see GATEWAY.md).

### LNS static versions of JS pages (`lns.replace` & `lns.excludeScripts`)

Because the LNS Browser runs no page code, pages that render via JavaScript on `https://` (such as an apps directory or explorer) can declare static LNS-only replacements in `lns.json`:

```json
{
  "name": "nameswallet",
  "folder": "site",
  "lns": {
    "replace": {
      "apps/index.html": {
        "command": "node apps-src/static.mjs",
        "output": "build/lns/apps/index.html"
      }
    },
    "excludeScripts": true
  }
}
```

- Before Step 2 (LNS upload), `lns publish` runs each `command` in the repo root with `LNS_NAME` and `LNS_RPC` exported in its environment. A non-zero exit code (or missing `output` file) stops the publish before anything is uploaded or deployed.
- The `output` file takes the place of that path in the **LNS tree only**; the `https://` copy in `folder` is untouched.
- Setting `"excludeScripts": true` leaves `.js`/`.mjs` files and `<script>` tags out of the LNS tree only (keeping the LNS tree small while keeping scripts intact on `https://`).
- Step 1 (`Check`) reports every HTML page in the LNS tree that still has a `<script>` tag and no `lns.replace` entry as `"shows without its scripts on LNS"`.

### Worked example: `nameswallet.app`

Create `lns.json` at the root of the `nameswallet.app` site repository (use port `18183` or `8183` to match your Logos Storage node):

```json
{
  "name": "nameswallet",
  "folder": "site",
  "icon": "assets/icon.png",
  "exclude": ["_headers"],
  "lns": {
    "replace": {
      "apps/index.html": {
        "command": "node apps-src/static.mjs",
        "output": "build/lns/apps/index.html"
      }
    },
    "excludeScripts": true
  },
  "storage": "http://127.0.0.1:18183",
  "rpc": "https://lez.nameswallet.app/",
  "registry": "6Yxj5k8AiuBSuMAYVQFGrYKjJGUSSaWWgoB9D9XXN3gA",
  "names": "names",
  "https": {
    "url": "https://nameswallet.app",
    "command": "npx cf deploy"
  }
}
```

1. Preview every step first (touches nothing):

```sh
node /path/to/lns-gateway/lns.mjs publish --dry-run
```

2. Run the real publish (interactive confirmation before signing):

```sh
node /path/to/lns-gateway/lns.mjs publish
```

If nothing in `site/` changed since the last on-chain root (for example, `zDvZRwzmCkz8NmzYQh1UTqZuNpirnvGAooPwaENT2oAWozxgPB2s`), Step 2 uploads 0 blobs, Step 3 writes `site/.well-known/lns.json`, Step 4 runs `npx cf deploy` (only if `https://nameswallet.app/.well-known/lns.json` does not yet match), Step 5 skips signing (0 fee because on-chain already matches), and Step 6 prints `https and lns:// both serve root zDvZRwzmCkz8NmzYQh1UTqZuNpirnvGAooPwaENT2oAWozxgPB2s`. Re-running `lns publish` immediately afterward uploads nothing, deploys nothing, and sends no transaction.

### What each failure message means

| Failure message | What happened | Which side is ahead & how to finish |
| --- | --- | --- |
| `Check failed with N error(s): ...` | Folder missing, empty, invalid `lns-links/1` filename, symlink, or file/site over size limit. | Neither copy was touched. Fix the reported path (or add host-only files to `exclude`) and re-run `lns publish`. |
| `<icon> is 31 KB; the avatar limit is 12 KB: use a 64x64 PNG` (or `.svg`/`.ico`/dimension refusal) | The `icon` configured in `lns.json` failed format (PNG/JPEG/GIF/WebP only; `.ico`/`.svg` refused), 12 KiB size, or 256×256 dimension checks. | Neither copy was touched. Replace the icon with a 64×64 PNG (<= 12 KiB, <= 256×256) or pass `--no-avatar` if you only want to skip updating the on-chain avatar, then re-run `lns publish`. |
| `Check aborted due to --strict (N browser warning(s)).` | One or more files contain content the LNS Browser strips or blocks under CSP (or a page has `<script>` with no `lns.replace` entry) while `--strict` was set. | Neither copy was touched. Fix the warned items, add static replacements in `lns.replace`, or re-run without `--strict`. |
| `Check aborted due to --strict (N accessibility error(s)).` | An accessibility check found an error (low contrast, missing `alt`, `lang` or `<title>`, a skipped heading level, an unnamed link, …) while `--strict` was set. Both counts are shown when browser warnings were found too. | Neither copy was touched. Fix the listed `path:line` items (or type the missing alt text when prompted), or re-run without `--strict`, or with `--no-a11y`. |
| `LNS replacement command for "<path>" failed (...). Neither LNS nor https was updated.` | A generator in `lns.replace` exited non-zero (or its `output` file was not produced). | Neither copy was updated. Fix the generator command or `output` path and re-run `lns publish`. |
| `LNS upload failed: ... Neither https nor on-chain lns:// was updated.` | Logos Storage node unreachable, returned an HTTP error, or was refused as a stand-in mock. | Neither `https://` nor on-chain `lns://` was updated. Start/check your Logos Storage node (`storage`) and re-run `lns publish`. |
| `Failed to write .well-known/lns.json: ...` | Step 3 could not write the proof file into `<folder>/.well-known/lns.json`. | **LNS Storage** (if new blobs were uploaded); `https://` and chain were not updated. Fix directory permissions and re-run `lns publish`. |
| `https command failed (...). Stopped before on-chain signing. LNS is ahead ...` | `https.command` exited non-zero; `lns publish` stopped before calling `names` so the chain was not moved ahead of HTTPS. | **LNS is ahead** (blobs uploaded to Storage, or on-chain already serves the root). Fix `https.command` and re-run `lns publish` (or `lns publish --https-only` if on-chain already matches). |
| `Signing cancelled by user. https is ahead ...` or `Non-interactive shell: refusing to sign without --yes.` | You declined the confirmation prompt (or ran non-interactively without `--yes`) after HTTPS already deployed. | **`https://` is ahead**; on-chain `lns://` still points to the old root. Run the exact `names profile ...` command printed in the output (or `lns publish --lns-only --yes`). |
| `names CLI failed (...). https is ahead ...` | `https.command` succeeded, but the `names` CLI exited non-zero (for example wrong wallet passphrase, insufficient LEZ, or RPC error). | **`https://` is ahead**; on-chain `lns://` is behind. Fix the wallet/RPC issue and run the printed `names profile ...` command (or re-run `lns publish`). |
| `lns:// is ahead (serves root <cid>); https is behind (...)` | Step 6 resolved the new root on chain, while `<https.url>/.well-known/lns.json` or the sample page is stale or unreachable (for example CDN cache lag). | **`lns://` is ahead**. Wait for CDN propagation or re-run `lns publish --https-only`. |
| `https is ahead (serves root <cid>); lns:// is behind (...)` | Step 6 confirmed `<https.url>` serves the new root, while LEZ RPC still returned an older or missing CID (for example block finality lag). | **`https://` is ahead**. Wait for finality or run the exact `names profile ...` command printed in the output. |
| `Neither https nor lns:// serves root <cid> (...)` | Step 6 found neither side serving the expected root. | Neither side verified. Check your HTTPS deploy logs and LEZ RPC status, then re-run `lns publish`. |
