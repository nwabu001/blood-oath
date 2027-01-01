import assert from "node:assert/strict";
import { test } from "node:test";
import { flagsOf, standingOf, type Case, type Proving } from "../src/lib/case.ts";
import { fillOf, reckon, sameOutcome, slim, type Tx } from "../src/lib/ledger.ts";
import { WSOL } from "../src/lib/solana.ts";

const [ME, POOL, MINT, MINE, THEIRS, DEX] = ["me", "pool", "mint", "mine", "theirs", "dex"];
const PRICE = { sol: 0.001, solUsd: 100 };
let slot = 0;
const coin = (accountIndex: number, owner: string, amount: number, mint = MINT) => ({ accountIndex, mint, owner, uiTokenAmount: { amount: String(amount * 1e6), decimals: 6 } });

/** A transaction in which my SOL goes from `sol[0]` to `sol[1]` and my coins from `coins[0]` to `coins[1]`. */
function tx(sol: [number, number], coins: [number, number], more: Partial<Tx> & { err?: unknown; isPlain?: boolean; poolSol?: [number, number] } = {}): Tx {
  const pool = more.poolSol ?? [100, 100 - (sol[1] - sol[0])];
  slot++;
  return {
    signature: `sig${slot}`, slot, time: slot, signers: 1, keys: [ME, POOL, MINE, THEIRS, DEX], programs: [more.isPlain ? "11111111111111111111111111111111" : DEX],
    meta: {
      err: more.err ?? null, fee: 5000,
      preBalances: [sol[0], pool[0], 0.00203928, 0.00203928, 1].map((n) => Math.round(n * 1e9)),
      postBalances: [sol[1], pool[1], 0.00203928, 0.00203928, 1].map((n) => Math.round(n * 1e9)),
      preTokenBalances: [coin(2, ME, coins[0]), coin(3, POOL, 1e6 - coins[0])],
      postTokenBalances: [coin(2, ME, coins[1]), coin(3, POOL, 1e6 - coins[1])],
    },
    ...(more.meta === null ? { meta: null } : {}),
  };
}
const ledger = (...txs: Tx[]) => reckon([...txs].reverse(), ME, MINT, PRICE);
const near = (a: number | null, b: number) => assert.ok(a !== null && Math.abs(a - b) < 1e-6, `${a} is not ${b}`);

test("a round trip makes what the wallet's SOL really gained", () => {
  const l = ledger(tx([10, 9], [0, 1000]), tx([9, 11.5], [1000, 0]));
  assert.deepEqual(l.fills.map(({ kind }) => kind), ["buy", "sell"]);
  near(l.profit, 1.5);
  near(l.percent, 150);
  assert.equal(l.isOpen, false);
});
test("coins that are still held count at their price", () => {
  const l = ledger(tx([10, 9], [0, 1000]), tx([9, 9.5], [1000, 400]));
  near(l.profit, 0.5 + 0.4 - 1);
  assert.equal(reckon([tx([10, 9], [0, 1000])], ME, MINT, { sol: null, solUsd: 100 }).profit, null);
});
test("coins that somebody sent are no profit", () => {
  const l = ledger(tx([10, 9], [0, 100]), tx([9, 9], [100, 1000], { isPlain: true }), tx([9, 19], [1000, 0]));
  assert.equal(l.fills[1].kind, "received");
  near(l.backed, 0.1);
  near(l.profit, 10 * 0.1 - 1);
});
test("coins from before the record are no profit either", () => {
  const l = ledger(tx([10, 9], [900, 1000]), tx([9, 19], [1000, 0]));
  near(l.opening, 900);
  near(l.profit, 0);
});
test("coins that were sent away are worth nothing, and never make a profit", () => {
  const l = ledger(tx([10, 9], [0, 1000]), tx([9, 8.999995], [1000, 0], { isPlain: true }));
  assert.equal(l.fills[1].kind, "sent");
  near(l.profit, -1.000005);
});
test("failed tries cost their fees", () => {
  const l = ledger(tx([10, 9], [0, 1000]), tx([9, 8.9], [1000, 1000], { err: { InstructionError: [0, "x"] } }), tx([8.9, 9.9], [1000, 0]));
  assert.equal(l.failed, 1);
  near(l.profit, -0.1);
});
test("a sale whose tip ate the proceeds is still a sale", () => {
  const sale = tx([1, 0.99], [1000, 0], { poolSol: [100, 99.999] });
  assert.equal(fillOf(sale, ME, MINT).kind, "sell");
});
test("opening a token account is rent, not a price", () => {
  const gift = tx([1, 1 - 0.00203928 - 0.000005], [0, 50]);
  gift.meta!.preBalances[2] = 0;
  assert.equal(fillOf(gift, ME, MINT).kind, "received");
});
test("wrapped SOL is SOL", () => {
  const buy = tx([1, 1], [0, 50]);
  buy.keys.push("wrapped");
  buy.meta!.preBalances.push(5e9);
  buy.meta!.postBalances.push(3e9);
  const wrapped = (amount: number) => ({ accountIndex: 5, mint: WSOL, owner: ME, uiTokenAmount: { amount: String(amount * 1e9), decimals: 9 } });
  buy.meta!.preTokenBalances.push(wrapped(5));
  buy.meta!.postTokenBalances.push(wrapped(3));
  const fill = fillOf(buy, ME, MINT);
  assert.equal(fill.kind, "buy");
  near(fill.sol, -2);
});
test("a trade that is missing in the middle leaves a gap", () => {
  const [one, lost, three] = [tx([10, 9], [0, 1000]), tx([9, 8], [1000, 2000]), tx([8, 12], [2000, 0])];
  assert.equal(ledger(one, lost, three).gaps, 0);
  assert.equal(ledger(one, three).gaps, 1);
});
test("emptied balances mean unknown, never nothing", () => {
  const raw = { slot: 1, blockTime: 1, transaction: { signatures: ["s"], message: { header: { numRequiredSignatures: 1 }, accountKeys: [ME], instructions: [] } }, meta: { err: null, fee: 5000, preBalances: [], postBalances: [] } };
  const told = slim(raw as unknown as Parameters<typeof slim>[0]);
  assert.equal(told.meta, null);
  assert.equal(fillOf(told, ME, MINT).kind, "unknown");
});
test("two sources agree only on the same amounts", () => {
  const one = tx([10, 9], [0, 1000]);
  const other = structuredClone(one);
  assert.ok(sameOutcome(one, other));
  other.meta!.postTokenBalances[0].uiTokenAmount.amount = "1";
  assert.equal(sameOutcome(one, other), false);
  assert.equal(sameOutcome({ ...one, meta: null }, { ...one, meta: null }), false);
});

const caseOf = (...txs: Tx[]): Case => ({ wallet: ME, coin: { mint: MINT, name: "", symbol: "", image: "", creator: null, priceUsd: 1 }, price: { ...PRICE, at: 0 }, txs, ledger: ledger(...txs), isCut: false, missing: 0, holdingNow: null, accounts: [], bundles: [] });
const proven = (second: "same" | "other" | "silent" = "same") => ({ state: "proven", second }) as Proving;

test("only a full set of proofs without grave small print is sworn", () => {
  const clean = flagsOf(caseOf(tx([10, 9], [0, 1000]), tx([9, 11], [1000, 0])));
  assert.equal(standingOf([proven(), proven()], clean), "sworn");
  assert.equal(standingOf([proven(), { state: "expired", second: "same", isSealed: true }], clean), "partly");
  assert.equal(standingOf([proven(), proven("other")], clean), "partly");
  assert.equal(standingOf([proven(), { state: "waiting" }], clean), "checking");
  assert.equal(standingOf([{ state: "unchecked", why: "" }], clean), "unproven");
  assert.equal(standingOf([], clean), "unproven");
  const gift = flagsOf(caseOf(tx([10, 9], [0, 100]), tx([9, 9], [100, 1000], { isPlain: true })));
  assert.equal(standingOf([proven(), proven()], gift), "partly");
});
test("whoever made the coin is named", () => {
  const mine = caseOf(tx([10, 9], [0, 1000]));
  mine.coin.creator = ME;
  assert.ok(flagsOf(mine).some(({ title, weight }) => title === "Made this coin" && weight === "grave"));
});
test("a sale that was paid to another account gives no result, not a loss", () => {
  const l = ledger(tx([10, 9], [0, 1000]), tx([9, 8.999], [1000, 0], { poolSol: [100, 98] }));
  assert.equal(l.fills[1].kind, "elsewhere");
  assert.equal(l.profit, null);
});
test("coins that were paid for with another coin give no result either", () => {
  const swap = tx([10, 9.999995], [0, 1000]);
  swap.meta!.preTokenBalances.push(coin(4, ME, 50, "another"));
  swap.meta!.postTokenBalances.push(coin(4, ME, 0, "another"));
  assert.equal(fillOf(swap, ME, MINT).kind, "swapped");
  assert.equal(ledger(tx([10, 9], [0, 1000]), swap).profit, null);
});
test("rent is what the account really paid, not a fixed sum", () => {
  const sale = tx([1, 1 - 0.00078 - 0.000005], [1000, 0], { poolSol: [100, 97] });
  sale.keys.push("new account");
  sale.meta!.preBalances.push(0);
  sale.meta!.postBalances.push(780_000);
  sale.meta!.postTokenBalances.push({ accountIndex: 5, mint: "another", owner: ME, uiTokenAmount: { amount: "0", decimals: 6 } });
  assert.equal(fillOf(sale, ME, MINT).kind, "elsewhere");
});
