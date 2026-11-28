# Vendored from the Names Browser

Copied verbatim so `lns publish` and the gateway run from a plain clone of this repo.

- `logic.mjs`: the browser's dependency-free logic (name rules, link parsing, manifest parsing, deep links); source `lns-browser/basecamp/qml/logic.mjs`.
- `lns.js.txt`: a text copy of the browser's derivation constants; only the tests read it, to check `derive.mjs` matches it.

Update both together when the browser changes.
