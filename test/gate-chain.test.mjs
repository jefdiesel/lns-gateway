import test from "node:test";
import assert from "node:assert/strict";

import { base58Decode, base58Encode } from "../derive.mjs";
import {
  collectionAddress,
  decodeNftRecord,
  houseTicketTokenId,
  readGateHolders,
  ticketIndexAddress,
  tokenAddress,
} from "../gate-chain.mjs";
import { NFT_PROGRAM, putGatedCollection } from "./gate-chain-fixture.mjs";

const hexOf = (b58) => Buffer.from(base58Decode(b58)).toString("hex");

test("PDA addresses and the house ticket id match lez_nft_core (vectors pinned in both repos)", () => {
  assert.equal(NFT_PROGRAM, base58Encode(new Uint8Array(32).fill(0x4e)));
  assert.equal(hexOf(tokenAddress(NFT_PROGRAM, "aa".repeat(32))), "892a2091971f83b6d9f32334a15676771e7e4800ed781bdc2a4a5461b3a899e7");
  assert.equal(hexOf(collectionAddress(NFT_PROGRAM, "c0".repeat(32))), "e231fcc885e1babac5ae40aaf4522e673abf2581c3fd1803d6ed4d06d7b3af5c");
  assert.equal(hexOf(ticketIndexAddress(NFT_PROGRAM, "c0".repeat(32), 1)), "3a882deb6e3c5ba332e07d0b503b5b8c5b45a07255d83cc37753f5428091d51d");
  assert.equal(houseTicketTokenId("c0".repeat(32)), "23fdf4609b54d92fcf264cbfe4322b4a0daf94a2b0528ab3810aa783bb82e20c");
});

test("decodeNftRecord reads lez_nft_core's pinned NftRecord bytes and refuses trailing bytes", () => {
  // `borsh_vector_nft_record_and_private_deed` in lez_nft_core, with a 128-byte stand-in link.
  const bytes = Buffer.concat([
    Buffer.from([3]),
    Buffer.alloc(32, 0xaa),
    Buffer.alloc(32, 0xbb),
    Buffer.from([1]),
    Buffer.alloc(32, 0xcc),
    Buffer.from([0, 0, 0, 0]),
    Buffer.from([2, 0, 0, 0]),
    Buffer.from("{}"),
    Buffer.from([0, 0, 0, 0]),
    Buffer.from([1]),
    Buffer.alloc(128, 0x11),
    Buffer.from([0]),
    Buffer.from([8, 7, 6, 5, 4, 3, 2, 1]),
    Buffer.from([0]),
    Buffer.from([0]),
    Buffer.from([0, 0, 0, 0]),
    Buffer.from([0]),
  ]);
  const rec = decodeNftRecord(bytes);
  assert.equal(rec.tokenId, "aa".repeat(32));
  assert.deepEqual(rec.collection, { collectionId: "cc".repeat(32), serial: 0 });
  assert.equal(rec.expires, 0x0102030405060708n);
  assert.equal(rec.holderKey.length, 0);
  assert.equal(rec.ask, null);
  assert.throws(() => decodeNftRecord(Buffer.concat([bytes, Buffer.from([0])])), /trailing bytes/);
});

test("readGateHolders lists every ticket from chain: house ticket, serials via the ticket index, holder keys and end dates", async () => {
  const cid = "c0".repeat(32);
  const accounts = new Map();
  const hk = (b) => Buffer.alloc(1184, b);
  putGatedCollection(accounts, {
    collectionId: cid,
    houseKey: hk(1),
    tickets: [
      { tokenId: "a1".repeat(32), holderKey: hk(2), expires: 5_000 },
      { tokenId: "b2".repeat(32), holderKey: hk(3), expires: 9_000 },
    ],
  });
  const reads = [];
  const readState = async (rpc, program, address) => {
    reads.push(address);
    assert.equal(rpc, "fake://rpc");
    assert.equal(program, NFT_PROGRAM);
    return Uint8Array.from(accounts.get(address) ?? []);
  };
  const { collection, holders } = await readGateHolders({ rpcUrl: "fake://rpc", nftProgram: NFT_PROGRAM, collectionId: cid, readState });
  assert.equal(collection.minted, 2);
  assert.deepEqual(
    holders.map((h) => [h.tokenId, h.serial, h.holderKey[0], h.expires]),
    [
      [houseTicketTokenId(cid), 0, 1, null],
      ["a1".repeat(32), 1, 2, 5_000],
      ["b2".repeat(32), 2, 3, 9_000],
    ],
  );
  assert.equal(reads.length, 1 + 2 + 3, "collection, two indexes, three tickets");

  // A missing index (chain changed mid-read, or not a gate-v1 program) fails loudly, never silently drops a holder.
  accounts.delete(ticketIndexAddress(NFT_PROGRAM, cid, 2));
  await assert.rejects(() => readGateHolders({ rpcUrl: "fake://rpc", nftProgram: NFT_PROGRAM, collectionId: cid, readState }), /ticket index 2 .* missing/);
  await assert.rejects(
    () => readGateHolders({ rpcUrl: "fake://rpc", nftProgram: NFT_PROGRAM, collectionId: "dd".repeat(32), readState }),
    /does not exist on chain/,
  );
});
