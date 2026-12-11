# Spec text for §9 Publishing: accessibility checks (draft for Jef to merge)

Written 28 November 2026 against `a11y-check.mjs` and the hook in `single-publish.mjs` (step 1). Not merged into `~/logos/lns-web-site/site/`. Below: (A) a new subsection 9.11, (B) small edits to 9.1, 9.3, 9.4 and 9.7, and (C) sentences in section 3 that will be out of date once this ships.

---

## A. New subsection

### 9.11 Accessibility checks

In step 1, `lns publish` checks every HTML page in the folder for a set of accessibility problems that can be found from the files alone. It reads only local files: `style=""` attributes, `<style>` blocks, and the site's own stylesheets. It makes no network request and runs no browser. Pages left out by `exclude`, dotfiles and symbolic links are skipped, as in the upload. For a path in `lns.replace`, the original page (the https:// copy) is checked, not the generated LNS file.

> A publisher SHOULD check each page before upload for low text contrast, heading order, missing names on links, buttons, images and form fields, and a missing `lang` or `<title>`, and SHOULD show the results before it changes anything.
>
> `checkSiteAccessibility` in `a11y-check.mjs`, called from `singlePublish` step 1 in `single-publish.mjs`, before favicons, `lns.replace` commands or any upload.

The thresholds are WCAG 2.2 Level AA's. This is an automated subset, not a conformance test: it does not test keyboard use, focus, screen readers, reading order, reflow at 200% zoom or text in images (section 3.5, item 8).

| Check | Error | Warning |
| --- | --- | --- |
| Contrast | Text below 4.5:1, or below 3:1 for large text (24 px, or 18.66 px and bold), in the light colours, or in the dark colours when the page sets the background | In the dark colours only, when the page sets no background and the Names Browser's dark one is used: "set a background colour for dark mode" |
| Headings | A level skipped going down, such as `h2` then `h4`; an empty heading | No `h1`, or more than one |
| Links and controls | A link, button, form field, `svg role="img"` or `iframe` with no name | Link text that is only "click here", "here", "read more" or "link"; the same link text going to different places; an absolute `https://<name>.lnsweb.online/...` or `https://<name>.nameswallet.app/...` link to an LNS site (not reserved hosts such as `lez` or `www`): "use lns://<name> instead", since LNS browsers open `lns://` directly and the https gateway rewrites it to the https address |
| Images | An `img` with no `alt`, even if it has `aria-label`; `alt=""` on an image that is the only content of a link or of a `figure` | The same `alt` on different images; `alt` under 4 words; `alt` that is a file name, only "image", "photo", "picture" or "logo", or starts "image of", "photo of" or "picture of"; promotional words in `alt` such as "stunning", "best", "unlock" or "experience", or a "!" |
| Page | No `lang` on `html`; no `<title>`, or an empty one; a `meta viewport` with `user-scalable=no` or a `maximum-scale` below 2 | |

Each image finding comes with one line of advice: "Describe the image as if to someone who has never seen it: what is in it, what is happening, any text it shows. Plain words, no selling."

#### 9.11.1 Contrast

Colours come from the page's own cascade: specificity, source order, `!important`, inheritance, custom properties with `var()`, and the `background` and `font` shorthands. A semi-transparent colour is mixed over the backgrounds behind it. Rules for a state, such as `:hover` or `:focus`, and pseudo-elements such as `::before`, are not applied, since they do not describe the page as first drawn. Width media queries are read at a 1280 px window.

Each page is checked twice:

- **Light.** Without `prefers-color-scheme: dark` rules. A page that sets no colours is black on white, with `#0000ee` links, as in ordinary browsers.
- **Dark.** With `@media (prefers-color-scheme: dark)` rules applied. A page that sets no colours gets the Names Browser's dark theme: `#e6edf7` text on `#0f172a`, with `#60a5fa` links (section 3.2.1). The Names Browser uses these in dark mode whether or not the page has dark rules. So a page that sets a text colour but no background can fail this pass. That failure is a warning ("set a background colour for dark mode"), not an error. A failure where the page sets both colours is an error, as in the light pass.

Hidden text (`display: none`, `visibility: hidden`, the `hidden` attribute) is skipped. When the colours cannot be worked out, the text is listed as **not checked**, with the reason, and is never counted as a pass. The reasons are: a background image or gradient, opacity below 1, a `var()` that is not set, a colour function the checker does not read (such as `oklch()` or `color-mix()`), a text size it cannot work out when the ratio is between 3:1 and 4.5:1, form controls in the browser's own colours, and text inside `svg`.

> `checkContrast` and `computeStyles` in `a11y-check.mjs`. Defaults: `SCHEMES` in `a11y-check.mjs`. The dark values match `ua_defaults_for_tag` in the Names Browser's `static_render.rs`.

#### 9.11.2 Output and `--strict`

Findings are listed per file as `path:line`, followed by one summary line with the counts of errors, warnings and text not checked. Without `--strict`, nothing stops the run. With `--strict`, any accessibility **error** stops the run at step 1, before anything is written, uploaded or signed. Warnings never stop it. `--no-a11y` skips the checks.

#### 9.11.3 Typing missing alt text

In an interactive terminal, when `--yes`, `--json` and `--dry-run` are all unset, `lns publish` stops at each `img` that has no `alt`. It shows the file, the line and the `src`, and asks for the alt text. Enter skips the image, and `-` marks it as decoration (`alt=""`). It then shows the exact change on one line each, before and after:

```
- <img src="door.png">
+ <img src="door.png" alt="A red front door with a brass handle">
```

It writes the HTML file only if the answer is `y`. It does not write the file if it changed on disk while you were answering. The pages are then checked again, so a fixed page no longer stops `--strict`. With `--yes` or without a terminal, it never asks and never edits a file.

> `offerAltFixes` in `a11y-check.mjs`; prompts from `defaultAltFixPrompts` in `single-publish.mjs`, passed only when stdin and stdout are terminals and `--yes`, `--json` and `--dry-run` are unset.

---

## B. Edits to existing subsections

- **9.1 command line:** add `[--no-a11y]`:
  `node /path/to/lns-gateway/lns.mjs publish [--dry-run] [--lns-only] [--https-only] [--yes] [--strict] [--no-avatar] [--no-a11y]`
- **9.3 step 1 (Check):** after "…("shows without its scripts on LNS")." add: "Then every page is checked for accessibility (9.11). In an interactive run, you can type missing alt text there."
  Change "Warnings do not stop the run unless `--strict` is set." to "Warnings and accessibility errors do not stop the run unless `--strict` is set. Accessibility warnings never stop it."
- **9.4 Flags:** `--strict` row: "Any content-profile warning or accessibility error stops the run at step 1." Add a row: `--no-a11y` | "Skips the accessibility checks (9.11)."
- **9.7 failures table:** first row "Check, icon, `--strict` or a replacement command" stays as it is. Under it, add: "With `--strict`, the message names both counts, for example `Check aborted due to --strict (2 browser warning(s), 3 accessibility error(s)).` Nothing is changed, except the alt text you confirmed (9.11.3)."
- **Legacy mode:** the two-argument `lns publish <folder> <name>` form runs no accessibility checks. Add a sentence where 9.1 or 9.9 mentions it, if it is documented there.

---

## C. Sentences in section 3 that go out of date (the other worker owns `accessibility/index.html`; not edited)

- **3.4.1, last box:** "Advice only. No client checks these today." Once this ships, `lns publish` checks most of 3.4.1: `alt`, `lang`, heading order, contrast in both colour schemes, and link text. It does not check text in images, colour as the only signal, 200% zoom or data tables. Suggested: "`lns publish` checks most of this list before upload (section 9.11). No client checks it when drawing a page."
- **3.5, item 6 (Publisher warnings):** done, and more than planned: errors, not only warnings, under `--strict`; both colour schemes; alt-text wording; and an alt-text prompt. Mark it done and point to 9.11.
- **3.5, item 8 (Testing):** "an automated accessibility check … of this specification's own pages" can say it now runs through `lns publish`. On 28 November 2026 the spec's 12 pages had 0 errors, 0 warnings and 0 text items not checked, at both 1280 px and 375 px.
- **3.6, "Not tested" paragraph:** "No accessibility check runs in any test suite, and lns publish does not check accessibility." Both halves are now out of date: `test/a11y-check.test.mjs` tests the checker, and `lns publish` runs it. Keep the point that no screen reader, keyboard-only or reading-mode test has been done.
- **3.6, "Accessibility depends on the page":** "The advice in 3.4.1 is not checked by any tool yet." Change to "is checked by `lns publish` (9.11), but only by an automated subset."
