// Test-only borsh encoders for lez_nft v3 gate-v1 accounts, and a fake sequencer that serves
// them, so `lns publish` tests read tickets "from chain" with no network.

import { base58Decode, base58Encode } from "../derive.mjs";
import { collectionAddress, houseTicketTokenId, ticketIndexAddress, tokenAddress } from "../gate-chain.mjs";

export const NFT_PROGRAM = base58Encode(new Uint8Array(32).fill(0x4e));
const U64_MAX = (1n << 64n) - 1n;

const u8 = (n) => Buffer.from([n]);
const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};
const u128 = (n) => Buffer.concat([u64(BigInt(n) & U64_MAX), u64(BigInt(n) >> 64n)]);
const h32 = (hex) => Buffer.from(hex, "hex");
const vec = (bytes) => Buffer.concat([u32(bytes.length), Buffer.from(bytes)]);

export function encodeCollectionRecord({ collectionId, payee = null, minted, supply = 100, terms = [[2_592_000_000, 10_000]], headEpoch = 0 }) {
  return Buffer.concat([
    u8(3),
    h32(collectionId),
    Buffer.alloc(32, 0x0c), // creator tag
    payee ? Buffer.concat([u8(1), u8(0), Buffer.from(base58Decode(payee))]) : u8(0),
    u128(0),
    u32(supply),
    u32(minted),
    vec(Buffer.from("{}")),
    u8(1), // gated
    u32(terms.length),
    ...terms.map(([d, p]) => Buffer.concat([u64(d), u128(p)])),
    Buffer.alloc(32, 0),
    u32(headEpoch),
  ]);
}

export function encodeTicketIndex({ collectionId, serial, tokenId }) {
  return Buffer.concat([u8(3), h32(collectionId), u32(serial), h32(tokenId)]);
}

export function encodeTicket({ tokenId, collectionId, serial, holderKey, expires = null, sealed = Buffer.alloc(0) }) {
  return Buffer.concat([
    u8(3),
    h32(tokenId),
    Buffer.alloc(32, 0x0b), // owner tag
    u8(1),
    h32(collectionId),
    u32(serial),
    vec(Buffer.alloc(0)),
    vec(sealed),
    u8(0), // linked = None
    u8(0), // shielded
    u64(expires === null ? U64_MAX : expires),
    u8(0), // frozen
    u8(0), // deed_account
    vec(holderKey),
    u8(0), // ask
  ]);
}

/**
 * Writes a gated collection with a house ticket and `tickets` (`[{ tokenId, holderKey, expires }]`,
 * serials in order) into `accounts` (address -> state bytes).
 */
export function putGatedCollection(accounts, { collectionId, houseKey, tickets }) {
  accounts.set(collectionAddress(NFT_PROGRAM, collectionId), encodeCollectionRecord({ collectionId, minted: tickets.length }));
  const house = houseTicketTokenId(collectionId);
  accounts.set(tokenAddress(NFT_PROGRAM, house), encodeTicket({ tokenId: house, collectionId, serial: 0, holderKey: houseKey }));
  tickets.forEach((t, i) => {
    const serial = i + 1;
    accounts.set(ticketIndexAddress(NFT_PROGRAM, collectionId, serial), encodeTicketIndex({ collectionId, serial, tokenId: t.tokenId }));
    accounts.set(tokenAddress(NFT_PROGRAM, t.tokenId), encodeTicket({ ...t, collectionId, serial }));
  });
}
