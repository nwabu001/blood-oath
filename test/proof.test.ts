import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { fillOf, sameOutcome, type Tx } from "../src/lib/ledger.ts";
import { checkProof } from "../src/lib/proof.ts";
import { isAddress, isOnCurve, isSignature, decodeBase58, tokenAccountOf, TOKEN_PROGRAMS } from "../src/lib/solana.ts";
import type { BloodProofBundle } from "../src/vendor/blood-verify.ts";

// A real trade from mainnet, recorded with its proof. Nothing here asks the network.
const real = JSON.parse(await readFile(new URL("fixtures/trade.json", import.meta.url), "utf8")) as { wallet: string; mint: string; side: string; leader: string; tx: Tx; second: Tx; proof: BloodProofBundle };
const asked = { signature: real.tx.signature, wallet: real.wallet, slot: real.tx.slot, leader: real.leader };
const OTHER = "PLaT9j1G4fh8iKeeevYCtmSy6yt1ZTdRCmDgjd9QAeE";

test("a real trade is proven, and its wallet signed it", async () => {
  const verdict = await checkProof(real.proof, asked);
  assert.equal(verdict.isProven, true, verdict.why ?? "");
  assert.ok(verdict.checks.find(({ name }) => name === "wallet_signed")?.isOk);
  assert.equal(fillOf(real.tx, real.wallet, real.mint).kind, real.side);
  assert.ok(sameOutcome(real.tx, real.second));
});
test("another leader, slot or transaction is refused", async () => {
  assert.equal((await checkProof(real.proof, { ...asked, leader: OTHER })).isProven, false);
  assert.equal((await checkProof(real.proof, { ...asked, slot: asked.slot + 1 })).isProven, false);
  assert.equal((await checkProof(real.proof, { ...asked, signature: "1".repeat(64) })).isProven, false);
});
test("a wallet that did not sign is not passed off as the trader", async () => {
  const verdict = await checkProof(real.proof, { ...asked, wallet: OTHER });
  assert.equal(verdict.checks.find(({ name }) => name === "wallet_signed")?.isOk, false);
});
test("one changed digit breaks it, wherever it is", async () => {
  const spots: (string | number)[][] = [];
  const walk = (value: unknown, path: (string | number)[]) => {
    if (path[0] === "unverified") return;
    if (typeof value === "string" && value.length >= 20) spots.push(path);
    else if (value && typeof value === "object") for (const [key, inner] of Object.entries(value)) walk(inner, [...path, Array.isArray(value) ? Number(key) : key]);
  };
  walk(real.proof, []);
  assert.ok(spots.length > 5);
  const step = Math.max(1, Math.floor(spots.length / 40));
  for (const path of spots.filter((_, i) => i % step === 0)) {
    const copy = structuredClone(real.proof) as unknown as Record<string | number, unknown>;
    let at = copy;
    for (const key of path.slice(0, -1)) at = at[key] as typeof copy;
    const text = at[path.at(-1)!] as string;
    const middle = text.length >> 1;
    at[path.at(-1)!] = text.slice(0, middle) + (text[middle] === "2" ? "3" : "2") + text.slice(middle + 1);
    assert.equal((await checkProof(copy as unknown as BloodProofBundle, asked)).isProven, false, `not noticed at ${path.join(".")}`);
  }
});
test("token accounts are found where Solana puts them", async () => {
  assert.equal(await tokenAccountOf("BtLdozsYyx7RiivNTw3QQvneoBxkZ2d1kuoFUAnWGA6X", "SNKYX2Lf3g146FMDXri48Cqi9cWi3SStbno74Ndpump", TOKEN_PROGRAMS[1]), "8zkxpggD5DjcBfW3KLgVMUcXMhXkwpQQY1UQmeuRXPv2");
  assert.ok(isOnCurve(decodeBase58("5WyFkG44zGTj5GjZbAoiKuTcDvAjuLZ78Jgmay9sKvcm")));
  assert.equal(isOnCurve(decodeBase58("8zkxpggD5DjcBfW3KLgVMUcXMhXkwpQQY1UQmeuRXPv2")), false);
});
test("addresses and signatures are told apart", () => {
  assert.ok(isAddress(OTHER) && !isSignature(OTHER));
  assert.ok(isSignature(real.tx.signature) && !isAddress(real.tx.signature));
  assert.ok(!isAddress("0x0000000000000000000000000000000000000000") && !isAddress(""));
});
