# lez-chunk format v2 in the LNS gateway (branch chunk-v2-read)

The gateway now reads lez-chunk format v2 files (zstd, pieces up to 448 KiB) as well as v1. Spec:
`~/logos/zone-study/chunk-v2/SPEC.md`.

## Files changed

- `derive.mjs`: `DEFAULT_CONFIG.lezChunkPrograms` is a frozen list holding today's program
  `G6P3usoP91WiTi8ZnvtMLfPgayK5z8wCtoXqC4uJmCHE`. It has a marked `TODO(chunk-v2)` line for the v2 program id.
- `lezchunk.mjs`:
  - **Manifest:** decodes v2 (`encoding`, `original_size`) and refuses other versions and encodings. With encoding 0, `original_size` must equal `total_size`.
  - **Pieces:** each piece must have its exact length. Pieces can be up to 64 KiB in v1 and 448 KiB in v2.
  - **Order of checks:**
    1. The leaves, Merkle root and stored size are checked over the STORED bytes.
    2. The zstd stream is decompressed with a cap of `original_size`. Nothing is preallocated, and the zstd window is limited to 2^23.
    3. The decoded size and SHA-256 are checked.
  - **Programs:** the manifest must be on a listed program, and its pieces on that same program.
  - **New exports:** `verifyLezChunkPieces` (pure, no network) and `LEZ_CHUNK_PROGRAMS`. `LEZ_CHUNK_PROGRAM` stays as an alias for the first id in the list.
- `serve.mjs` is unchanged. `bytes` and `fileSha256` are still the original file's, so the CID cache, `/.lez/`, folder sites and share cards work as before.
- `test/fixtures/lez-chunk-vectors.json` is copied from `vectors.json`.
- New tests: `test/lezchunk-v2.test.mjs` and `test/lezchunk-v2-gateway.test.mjs`.

## zstd

The gateway uses Node's built-in `zlib.zstdDecompress`, so there is no new dependency (`engines` is already `>=24`; zstd has been built in since 23.8). The Node 24 docs mark zstd **Stability 1, Experimental**. It prints no warning.

## Test

`npm test`: 169 of 169 pass (155 existing and 14 new).

The new gateway test fails on the old reader. It runs v2 files through `/.lez/<cid>`, a single-file name and a folder site.

Live read-only check on the testnet RPC, before and after the change: all 9 v1 files read and give the same SHA-256s. That is chunktest's root, its 7 linked files, and roykeane (4.5 MB).

## Known limits

- The gateway keeps its 8 MiB cap for both the stored and the original size. The spec allows up to 4 GiB.
- Node accepts some zstd streams that the Rust reader may refuse: trailing bytes after the frame, and several frames. The size and SHA-256 checks still hold.

## Still to do

Add the v2 program id at the `TODO(chunk-v2)` line after it is deployed, then release and deploy.
