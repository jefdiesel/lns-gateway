# LNS Subdomain Gateway Operations (`lns-gateway/serve.mjs`)

Serves every LNS site as plain, verified, zero-JS HTML at `https://<name>.<GATEWAY_DOMAIN>` (currently `nameswallet.app`) using **Node 24+ built-ins only** (zero npm dependencies, zero Cloudflare Workers, $0 marginal cost).

## 1. Prerequisites on the M2

- **Node 24.7 or newer** (for built-in `node:crypto` `argon2`, SHA-256, and AES-256-GCM).
- **Logos Storage node** running locally on the M2 (for example `http://127.0.0.1:18183`; `/api/storage/v1` is appended automatically).
- **`cloudflared`** authenticated to the Cloudflare account managing `<GATEWAY_DOMAIN>`.

Verify Node version:

```sh
node -v
```

## 2. Configuration (Environment Variables)

All settings are validated by `lns-gateway/gateway-config.mjs`:

| Variable | Default | Description |
| --- | --- | --- |
| `GATEWAY_DOMAIN` | `nameswallet.app` | Single source of truth for the apex domain (`*.<GATEWAY_DOMAIN>`). Never hard-coded elsewhere. |
| `GATEWAY_HOST` | `127.0.0.1` | Local bind address for `serve.mjs`. Keep on loopback behind `cloudflared`. |
| `GATEWAY_PORT` | `8787` | Local HTTP listen port. |
| `LOGOS_STORAGE_API` | *(none)* | Logos Storage REST API URL (`http://127.0.0.1:18183` or `.../api/storage/v1`). |
| `LNS_SEQUENCER_URL` | `https://testnet.lez.logos.co/` | LEZ 0.4 sequencer JSON-RPC endpoint. |
| `LNS_REGISTRY` | `7UDc3BkLYFtZnzrztiui4zZidXAcGYg1LVGbk3xqTB3U` | LNS registry program account ID. |
| `GATEWAY_ABUSE_URL` | `https://<GATEWAY_DOMAIN>/abuse` | Abuse report URL shown in the top banner and error pages. |
| `GATEWAY_MAX_INLINE` | `10485760` (10 MiB) | Max size for inline HTML/CSS/SVG/image/font assets. |
| `GATEWAY_MAX_DOWNLOAD` | `26214400` (25 MiB) | Max size for downloadable binaries (`.lgx`, `.zip`, `.pdf`, `.wasm`, etc.) and for audio/video (`.mp4`, `.webm`, `.mp3`, `.ogg`, `.wav`). |

**Media and byte ranges.** Unsanitized files (media, images, fonts, `.vtt` captions, downloads, the raw route) are sent with `Accept-Ranges: bytes`. A single `Range: bytes=…` gets `206` with `Content-Range`, cut from the copy whose whole-file SHA-256 was already checked (a range is never served from unchecked bytes); an unsatisfiable or malformed `bytes=` range gets `416` (`Content-Range: bytes */<size>`, `no-store`); several ranges, other units or a stale `If-Range` get the whole file (`200`). Sanitized HTML/CSS/SVG are never ranged. `.vtt` is served as `text/vtt; charset=utf-8` with `Access-Control-Allow-Origin: *`, for `<track>`.
| `GATEWAY_BLOCKLIST` | *(none)* | Path to blocklist file (JSON `{ names, roots, blobs }` or line-based text). Hot-reloaded on change or `SIGHUP`. |
| `GATEWAY_KNOWN_NAMES_FILE` | *(none)* | Path to persistent known-names JSON index on disk so real sites bypass Argon2id across restarts. |
| `GATEWAY_ARGON2_CONCURRENCY` | `2` | Max concurrent unknown-name Argon2id derivations (caps Argon2id RAM at `N * 64 MiB`). |
| `GATEWAY_ARGON2_QUEUE` | `16` | Max waiting unknown-name requests before fast `503` busy replies. |
| `GATEWAY_UNKNOWN_RPC_RATE` | `20` | Unknown-name LEZ RPC token bucket rate (req/sec). |
| `GATEWAY_NEGATIVE_CACHE_MAX` | `50000` | Max entries in bounded negative-name LRU (5-minute TTL). |
| `GATEWAY_DERIVE_CACHE_MAX` | `4096` | Max entries in `derive.mjs` bounded LRU cache. |
| `GATEWAY_CF_ZONE` | *(none)* | Optional Cloudflare Zone ID for post-publish exact-URL cache purge (`purge.mjs`). |
| `GATEWAY_CF_TOKEN_FILE` | *(none)* | Path to file containing a scoped Cloudflare `Zone:Cache Purge:Purge` API token (`chmod 600`; never logged). |

### Owner Profile Flags (On-Chain)

- **Default-on:** Every valid, unreserved LNS name with a site is served automatically.
- **Opt-out:** Set `gateway=off` in the LNS profile text entries (`names profile <name> --set gateway=off`) to disable serving on the HTTPS gateway (`404`).
- **Search engine indexing:** `X-Robots-Tag: noindex, nofollow` is sent on all responses by default unless the owner sets `gateway.index=on`.

## 3. Running on the M2

### Direct run

```sh
GATEWAY_DOMAIN=nameswallet.app \
GATEWAY_HOST=127.0.0.1 \
GATEWAY_PORT=8787 \
LOGOS_STORAGE_API=http://127.0.0.1:18183 \
GATEWAY_BLOCKLIST=/var/lib/lns-gateway/blocklist.json \
GATEWAY_KNOWN_NAMES_FILE=/var/lib/lns-gateway/known-names.json \
node lns-gateway/serve.mjs
```

### macOS `launchd` service (`~/Library/LaunchAgents/app.nameswallet.lns-gateway.plist`)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>app.nameswallet.lns-gateway</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/homebrew/bin/node</string>
    <string>/path/to/lns-sites/lns-gateway/serve.mjs</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>GATEWAY_DOMAIN</key>
    <string>nameswallet.app</string>
    <key>GATEWAY_HOST</key>
    <string>127.0.0.1</string>
    <key>GATEWAY_PORT</key>
    <string>8787</string>
    <key>LOGOS_STORAGE_API</key>
    <string>http://127.0.0.1:18183</string>
    <key>GATEWAY_BLOCKLIST</key>
    <string>/Users/operator/.lns-gateway/blocklist.json</string>
    <key>GATEWAY_KNOWN_NAMES_FILE</key>
    <string>/Users/operator/.lns-gateway/known-names.json</string>
  </dict>
  <key>KeepAlive</key>
  <true/>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/Users/operator/.lns-gateway/stdout.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/operator/.lns-gateway/stderr.log</string>
</dict>
</plist>
```

Load and start:

```sh
launchctl load -w ~/Library/LaunchAgents/app.nameswallet.lns-gateway.plist
```

### Reloading the blocklist

`serve.mjs` automatically detects `mtime`/`size` changes to `GATEWAY_BLOCKLIST` (within 1 second) or immediately on `SIGHUP`:

```sh
pkill -HUP -f 'lns-gateway/serve.mjs'
```

Example `blocklist.json`:

```json
{
  "names": {
    "phishingsite": { "reason": "phishing" }
  },
  "roots": {
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": { "reason": "takedown" }
  },
  "blobs": {}
}
```

## 4. `cloudflared` Tunnel Configuration

1. Create a tunnel and route wildcard DNS for `*.<GATEWAY_DOMAIN>` (leaving apex `<GATEWAY_DOMAIN>`, `www.<GATEWAY_DOMAIN>`, `lez.<GATEWAY_DOMAIN>`, etc. pointing to their existing services):

```sh
cloudflared tunnel create lns-gateway
cloudflared tunnel route dns lns-gateway "*.nameswallet.app"
```

2. `~/.cloudflared/config.yml`:

```yaml
tunnel: <TUNNEL-UUID>
credentials-file: /Users/operator/.cloudflared/<TUNNEL-UUID>.json

ingress:
  - hostname: "*.nameswallet.app"
    service: http://127.0.0.1:8787
    originRequest:
      noTLSVerify: false
      connectTimeout: 10s
      keepAliveConnections: 64
  - service: http_status:404
```

> Note: `serve.mjs` refuses the apex `<GATEWAY_DOMAIN>` and all reserved hostnames (`www`, `lez`, `wallet`, `apps`, `explorer`, `lns`, `browser`, `basecamp`, `api`, `mail`, `login`, `support`, `security`, `abuse`, `terms`, etc.) with `404`, and existing DNS records for `nameswallet.app`, `www.nameswallet.app`, and `lez.nameswallet.app` take precedence over the wildcard `*` CNAME in Cloudflare DNS.

## 5. Cloudflare Dashboard Rules (Free Plan, $0 Marginal Cost)

Do **not** attach any Cloudflare Worker or Pages Function to `*.<GATEWAY_DOMAIN>`.

### SSL/TLS

- Verify **Universal SSL** covers `<GATEWAY_DOMAIN>` and `*.<GATEWAY_DOMAIN>`.
- Set SSL/TLS encryption mode to **Full (strict)** and enable **Always Use HTTPS**.

### WAF Custom Rules (Free Tier)

1. **Rule 1 — Reject invalid / multi-level / Punycode subdomain labels:**
   - Expression (replace `nameswallet.app` with your `GATEWAY_DOMAIN`):
     ```text
     (http.host ends with ".nameswallet.app") and (
       not http.host matches "^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?\\.nameswallet\\.app$"
       or http.host starts_with "xn--"
     )
     ```
   - Action: **Block** (returns 403/404 at edge; 0 tunnel hits).

2. **Rule 2 — Block reserved subdomain labels not served by dedicated records:**
   - Expression:
     ```text
     (http.host in {
       "wallet.nameswallet.app" "apps.nameswallet.app" "explorer.nameswallet.app"
       "lns.nameswallet.app" "bridge.nameswallet.app" "proposals.nameswallet.app"
       "registry.nameswallet.app" "vest.nameswallet.app" "browser.nameswallet.app"
       "networks.nameswallet.app" "android.nameswallet.app" "accessibility.nameswallet.app"
       "basecamp.nameswallet.app" "mail.nameswallet.app" "api.nameswallet.app"
       "login.nameswallet.app" "verify.nameswallet.app" "support.nameswallet.app"
       "security.nameswallet.app" "abuse.nameswallet.app" "terms.nameswallet.app"
       "status.nameswallet.app" "admin.nameswallet.app" "static.nameswallet.app"
       "assets.nameswallet.app" "cdn.nameswallet.app" "auth.nameswallet.app"
       "oauth.nameswallet.app" "account.nameswallet.app" "report.nameswallet.app"
     })
     ```
   - Action: **Block** (omit any host that has its own dedicated DNS record such as `lez.nameswallet.app` or `www.nameswallet.app`).

3. **Rule 3 — Drop common web scanners before hitting origin:**
   - Expression:
     ```text
     (http.host ends with ".nameswallet.app") and (
       ends_with(lower(http.request.uri.path), ".php")
       or starts_with(lower(http.request.uri.path), "/.env")
       or starts_with(lower(http.request.uri.path), "/wp-")
     )
     ```
   - Action: **Block**.

### Cache Rule (Free Tier — Required for HTML + Query-String Defense)

By default Cloudflare does not cache `text/html`. Add one Cache Rule:
- **Match:** `http.host ends with ".nameswallet.app"`
- **Cache eligibility:** Eligible for cache
- **Edge TTL:** Use cache-control header if present (origin sets `s-maxage=120` on HTML/clean paths, `max-age=31536000, immutable` on `/_imm/<sha256>/*`, `s-maxage=300` on `404`, `s-maxage=3600` on `451`, `no-store` on `5xx`)
- **Cache Key → Query string:** **Ignore query string** (prevents `?rand=123` cache-busting floods)

### Rate Limiting Rule (1 Free Rule)

- **Match:** `http.host ends with ".nameswallet.app"`
- **Characteristics:** IP
- **Threshold:** `30` requests per `10` seconds
- **Action:** Block (mitigation timeout `10` seconds)

## 6. Post-Publish Cache Purge Hook

To purge changed exact URLs immediately after `lns publish` (using Cloudflare's free `files` endpoint):

1. Create a Cloudflare API token with **only** `Zone → Cache Purge → Purge` permission on the gateway zone.
2. Save the token to a root/owner-only file:
   ```sh
   install -m 600 /dev/null ~/.lns-gateway/cf-purge.token
   # paste token into ~/.lns-gateway/cf-purge.token
   ```
3. Export when running `lns publish`:
   ```sh
   export GATEWAY_CF_ZONE="<cloudflare-zone-id>"
   export GATEWAY_CF_TOKEN_FILE="$HOME/.lns-gateway/cf-purge.token"
   ```
When either variable is unset, `purgeGatewayHost` is a no-op and sites still converge via the 2-minute CDN TTL. The token is never logged or printed.

### Accessibility checks run on the publisher, not here

`lns publish` checks every page for contrast, heading order, names (links, buttons, `alt`, form labels, iframes) and `lang`/`<title>`/zoom before anything is uploaded (`a11y-check.mjs`; see README, "Accessibility checks"). They run on the publisher's own machine with no network. The gateway server (`serve.mjs`) does not run them and needs no change or redeploy for them.

## 7. Moving to Another Dedicated Domain (Zero Code Changes)

Because the domain is controlled by one setting (`GATEWAY_DOMAIN`), migrating later (for example to `lnsweb.app`) requires **zero code changes**:

1. Register the new apex domain (e.g. `lnsweb.app`) and add it to Cloudflare Free.
2. Deploy the static apex landing, `/terms`, `/abuse`, and `/robots.txt` pages on `lnsweb.app` + `www.lnsweb.app`.
3. Add a proxied wildcard DNS record `*.lnsweb.app` → `<TUNNEL-UUID>.cfargotunnel.com` pointing to the same tunnel.
4. Add `- hostname: "*.lnsweb.app"` pointing to `http://127.0.0.1:8787` in `~/.cloudflared/config.yml` and restart `cloudflared`.
5. Re-create the WAF, Cache (ignore query strings), and Rate-Limit rules on the new Cloudflare zone.
6. Update environment variables in your `launchd` plist (and publisher shell):
   - `GATEWAY_DOMAIN=lnsweb.app`
   - `GATEWAY_ABUSE_URL=https://lnsweb.app/abuse` (optional — defaults to `https://<GATEWAY_DOMAIN>/abuse`)
   - `GATEWAY_CF_ZONE=<new-zone-id>` (if purge hook is used)
7. Restart `lns-gateway/serve.mjs`.
8. Submit `lnsweb.app` to the Public Suffix List (PSL) Private Domains section so every `<name>.lnsweb.app` is treated as its own registrable site by browsers.

## 8. Raw stored bytes (`/.lns/raw/<cid>`)

`GET` (or `HEAD`) `https://<name>.<GATEWAY_DOMAIN>/.lns/raw/<cid>` returns the **unmodified** stored bytes of one blob of that name's **current** published tree: the root (`cid`), a folder list, or a file. It is for clients that check every byte themselves against the hashes in the name record, such as the Names Browser on a phone without a Logos Storage node. Pages on the gateway are sanitized (scripts stripped, banner added), so their bytes never match the pinned hash; these bytes do.

- **Only CIDs of the current tree.** The gateway resolves the name exactly as for pages, then walks the current tree (root, every folder list, every file; manifest sites and on-chain `lns-links/1` roots included) and serves a CID only if it is in it. Any other CID, any other `/.lns/` path, a name with no site, and `gateway=off` all get the identical no-site `404` page. On-chain HTML pages have no CIDs, so they have no raw URLs.
- **Verified before sending.** The bytes are checked against the SHA-256 pinned for that CID in the tree before a byte is sent; a mismatch is a `502` (`no-store`), never the bytes.
- **Same rules as pages.** Name, root, blob and folder takedowns give the same `451` from the origin; the same size caps (`GATEWAY_MAX_INLINE`, `GATEWAY_MAX_DOWNLOAD` by file extension, 2 MiB for lists) and the same Storage and Argon2id flood limits apply.
- **Takedowns and the edge cache.** Raw `200`s are cached at the Cloudflare edge for a year (pages for 2 minutes), so after a takedown or `gateway=off` the edge can still serve raw bytes until purged. When the purge hook (§6) is configured, a takedown purges the raw URLs served since the gateway last started (the list is in memory only). Otherwise, or after a restart, **purge the whole zone after every takedown.**
- **Headers.** `Content-Type: application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox; default-src 'none'`, `Cache-Control: public, max-age=31536000, immutable` (content-addressed), `ETag` and `X-LNS-SHA256` (the pinned hash), `Access-Control-Allow-Origin: *`, `X-Robots-Tag: noindex, nofollow`. Nothing is ever rendered from this route.
- **When part of the tree can't be fetched.** If Storage can't give a subfolder list right now, a CID that may be below it is a `502` (`no-store`, retry shortly), not a `404`.
- **Cost.** Same as pages: `200`s are cached at the Cloudflare edge for a year, `404`s for 5 minutes, and the query string is ignored. No Worker runs.

## 9. Subname sites and the sites directory (LNS 0.4 registry)

- **Subnames.** `blog.alice` is served at `blog--alice.<GATEWAY_DOMAIN>` (one DNS label, so the existing
  `*.<GATEWAY_DOMAIN>` wildcard record and certificate cover it; no DNS change). `--` is banned in names on
  the 0.4 registry, so the form is unambiguous. Reserved labels are checked against the parent (`blog--alice`
  works, `x--admin` does not); a blocklisted parent blocks all its subnames (451). A revocable subname is served
  only while its parent is live (not past grace) and the parent's `generation` matches; a detached, lapsed,
  `gateway=off`, missing or page-less subname gets the same byte-identical "There's no site here" page as a
  missing top-level name. Links `lns://blog.alice/x` in pages are rewritten to `https://blog--alice.<domain>/x`
  and cache purges use the same host.
- **Sites directory.** `node sites-directory.mjs --out <dir> [--rpc <url>] [--registry <id>] [--domain <domain>]
  [--blocklist <path>] [--abuse-url <url>]` reads the registry's `SiteDirHeader` and `SiteBucket` accounts,
  checks every entry's Argon2id slot id (spoofs dropped), drops blocklisted, past-grace, `discover=off`,
  `gateway=off` and site-less names, and writes one static zero-JavaScript `index.html` (atomic, and untouched
  when nothing changed). Run it from cron on the gateway host against the loopback RPC (each run reads every
  listed name, which would trip the public RPC's 50 requests / 10 s limit), and serve the file as a static page.
  It costs nothing per visitor: no Worker, no RPC per request.
- `discover=off` only affects the directory; the gateway still serves the site.
