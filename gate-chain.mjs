// LNS gate v1: reads a gated collection's live tickets from chain (lez_nft v3 accounts over
// the sequencer RPC), so `lns publish` never trusts a hand-written holder list.
//
// For a collection it reads the CollectionRecord (`minted`), each serial's TicketIndex
// (serial -> token id; first-sale ids are `offer_token_id(offer_id)`, so they cannot be
// computed), each ticket's NftRecord (`holder_key`, `expires`), and the house ticket.
// Encodings and PDA seeds follow lez_nft_core (`gate-v1`); the vectors in
// test/gate-chain.test.mjs are pinned against it.

import { base58Decode, base58Encode, PDA_PREFIX, readActorState, sha256Bytes } from "./derive.mjs";

const utf8 = new TextEncoder();

const TOKEN_SEED_DOMAIN = "lez-nft/v3/token/";
const COLLECTION_SEED_DOMAIN = "lez-nft/v3/collection/";
const TICKET_INDEX_DOMAIN = "lez-nft/v3/ticket-index/";
const HOUSE_TOKEN_DOMAIN = "lez-nft/v3/house/";

/** Sequencer reads at most this many accounts at once (publish time only; not per visitor). */
const READ_CONCURRENCY = 8;

function concat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u32le(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function hex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function bytes32(value, label) {
  const buf = typeof value === "string" ? Buffer.from(value, "hex") : Buffer.from(value);
  if (buf.length !== 32) throw new Error(`${label} must be 32 bytes`);
  return new Uint8Array(buf);
}

/** `AccountId::for_public_pda(program, seed)` for a lez_nft seed. */
export function nftPdaAddress(programId, seedBytes) {
  const program = base58Decode(programId);
  if (program.length !== 32) throw new Error(`NFT program id must be 32 bytes: ${programId}`);
  return base58Encode(sha256Bytes(concat(PDA_PREFIX, program, seedBytes)));
}

export function tokenAddress(programId, tokenId) {
  return nftPdaAddress(programId, sha256Bytes(concat(utf8.encode(TOKEN_SEED_DOMAIN), bytes32(tokenId, "tokenId"))));
}

export function collectionAddress(programId, collectionId) {
  return nftPdaAddress(
    programId,
    sha256Bytes(concat(utf8.encode(COLLECTION_SEED_DOMAIN), bytes32(collectionId, "collectionId"))),
  );
}

export function ticketIndexAddress(programId, collectionId, serial) {
  return nftPdaAddress(
    programId,
    sha256Bytes(concat(utf8.encode(TICKET_INDEX_DOMAIN), bytes32(collectionId, "collectionId"), u32le(serial))),
  );
}

export function houseTicketTokenId(collectionId) {
  return hex(sha256Bytes(concat(utf8.encode(HOUSE_TOKEN_DOMAIN), bytes32(collectionId, "collectionId"))));
}

// ---------------------------------------------------------------------------
// Strict borsh readers (trailing bytes are an error, as in the Rust decoders)
// ---------------------------------------------------------------------------

class Reader {
  constructor(bytes, what) {
    this.b = Buffer.from(bytes);
    this.o = 0;
    this.what = what;
  }
  need(n) {
    if (this.o + n > this.b.length) throw new Error(`${this.what}: truncated`);
  }
  u8() {
    this.need(1);
    return this.b[this.o++];
  }
  bool() {
    const v = this.u8();
    if (v > 1) throw new Error(`${this.what}: bad bool`);
    return v === 1;
  }
  u32() {
    this.need(4);
    const v = this.b.readUInt32LE(this.o);
    this.o += 4;
    return v;
  }
  u64() {
    this.need(8);
    const v = this.b.readBigUInt64LE(this.o);
    this.o += 8;
    return v;
  }
  u128() {
    const lo = this.u64();
    const hi = this.u64();
    return (hi << 64n) | lo;
  }
  fixed(n) {
    this.need(n);
    const v = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return Buffer.from(v);
  }
  vec() {
    return this.fixed(this.u32());
  }
  option(read) {
    const tag = this.u8();
    if (tag === 0) return null;
    if (tag !== 1) throw new Error(`${this.what}: bad option tag`);
    return read();
  }
  done() {
    if (this.o !== this.b.length) throw new Error(`${this.what}: ${this.b.length - this.o} trailing bytes`);
  }
}

export function decodeCollectionRecord(bytes) {
  const r = new Reader(bytes, "CollectionRecord");
  const rec = {
    version: r.u8(),
    collectionId: hex(r.fixed(32)),
    creator: hex(r.fixed(32)),
    payee: r.option(() => {
      const tag = r.u8();
      if (tag === 0) return { public: base58Encode(r.fixed(32)) };
      if (tag === 1) return { private: { npk: hex(r.fixed(32)), vpk: hex(r.vec()) } };
      throw new Error("CollectionRecord: bad payee tag");
    }),
    price: r.u128(),
    supply: r.u32(),
    minted: r.u32(),
    content: r.vec(),
    gated: r.bool(),
    terms: Array.from({ length: r.u32() }, () => ({ durationMs: r.u64(), price: r.u128() })),
    headCommit: hex(r.fixed(32)),
    headEpoch: r.u32(),
  };
  r.done();
  return rec;
}

export function decodeTicketIndex(bytes) {
  const r = new Reader(bytes, "TicketIndex");
  const rec = { version: r.u8(), collectionId: hex(r.fixed(32)), serial: r.u32(), tokenId: hex(r.fixed(32)) };
  r.done();
  return rec;
}

export function decodeNftRecord(bytes) {
  const r = new Reader(bytes, "NftRecord");
  const rec = {
    version: r.u8(),
    tokenId: hex(r.fixed(32)),
    owner: hex(r.fixed(32)),
    collection: r.option(() => ({ collectionId: hex(r.fixed(32)), serial: r.u32() })),
    content: r.vec(),
    sealed: r.vec(),
    linked: r.option(() => r.fixed(128)),
    shielded: r.bool(),
    expires: r.u64(),
    frozen: r.bool(),
    deedAccount: r.option(() => base58Encode(r.fixed(32))),
    holderKey: r.vec(),
    ask: r.option(() => r.u128()),
  };
  r.done();
  return rec;
}

const U64_MAX = (1n << 64n) - 1n;

async function mapLimited(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/**
 * Reads every ticket of `collectionId` from chain. Returns the collection's head and the
 * holders list `lns publish` wraps the ring to: `[{ tokenId, serial, holderKey, expires }]`
 * (`expires: null` for never-expiring house tickets). Tickets with no holder key (never
 * expected for a gated collection) and burned tokens are skipped; a missing ticket index
 * means the chain changed mid-read or the program is not gate-v1, and fails the publish.
 */
export async function readGateHolders({ rpcUrl, nftProgram, collectionId, fetchImpl = fetch, readState = readActorState }) {
  if (!rpcUrl) throw new Error("gate: reading tickets needs an RPC url (lns.json \"rpc\")");
  if (!nftProgram) throw new Error("gate: reading tickets needs the NFT program id (lns.json \"gate.nftProgram\")");
  const cid = hex(bytes32(collectionId, "gate.collection"));
  const read = (address) => readState(rpcUrl, nftProgram, address, fetchImpl);

  const collBytes = await read(collectionAddress(nftProgram, cid));
  if (collBytes.length === 0) throw new Error(`gate: collection ${cid} does not exist on chain`);
  const collection = decodeCollectionRecord(collBytes);
  if (!collection.gated) throw new Error(`gate: collection ${cid} is not a gated collection`);

  const serials = Array.from({ length: collection.minted }, (_, i) => i + 1);
  const indexed = await mapLimited(serials, READ_CONCURRENCY, async (serial) => {
    const bytes = await read(ticketIndexAddress(nftProgram, cid, serial));
    if (bytes.length === 0) throw new Error(`gate: ticket index ${serial} of ${cid} is missing on chain`);
    const index = decodeTicketIndex(bytes);
    if (index.collectionId !== cid || index.serial !== serial) throw new Error(`gate: ticket index ${serial} is inconsistent`);
    return { serial, tokenId: index.tokenId };
  });
  const house = { serial: 0, tokenId: houseTicketTokenId(cid) };

  const tickets = await mapLimited([house, ...indexed], READ_CONCURRENCY, async ({ serial, tokenId }) => {
    const bytes = await read(tokenAddress(nftProgram, tokenId));
    if (bytes.length === 0) return null; // no house ticket yet, or a burned token
    const rec = decodeNftRecord(bytes);
    if (rec.tokenId !== tokenId || rec.collection?.collectionId !== cid) {
      throw new Error(`gate: token ${tokenId} does not belong to ${cid}`);
    }
    if (rec.holderKey.length === 0) return null;
    return {
      tokenId,
      serial,
      holderKey: rec.holderKey,
      expires: rec.expires === U64_MAX ? null : Number(rec.expires),
      shielded: rec.shielded,
    };
  });

  return {
    collection: { minted: collection.minted, headEpoch: collection.headEpoch, headCommit: collection.headCommit },
    holders: tickets.filter(Boolean),
  };
}
