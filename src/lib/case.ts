import { reckon, sameOutcome, type Ledger, type Tx } from "./ledger.ts";
import { checkProof, type Verdict } from "./proof.ts";
import { patiently, pooled, WITNESS_RPC } from "./solana.ts";
import { accountsOf, bundlesWith, coinOf, historyOf, leaderOf, proofOf, settledTransaction, solPrice, tradesOf, transaction, type Bundle, type Coin, type Sealed } from "./sources.ts";

// A case: one wallet, one coin, all the evidence.

/** So many transactions a browser goes through. Whoever has more is a machine. */
export const MOST = 120;
const WIDTH = 8;

export type Price = { sol: number | null; solUsd: number | null; at: number };
export type Case = {
  wallet: string;
  coin: Coin;
  price: Price;
  txs: Tx[];
  ledger: Ledger;
  /** There are more transactions than were read. */
  isCut: boolean;
  /** Transactions that are there, but that nobody would hand out. */
  missing: number;
  /** What the accounts hold right now, to hold against the sum of the transactions. */
  holdingNow: number | null;
  accounts: string[];
  bundles: Bundle[];
};
export type Snapshot = { id: string; wallet: string; coin: Coin; signatures: string[]; isCut: boolean; missing: number; price: Price; createdAt: number };

export type Proving =
  | { state: "waiting" }
  | { state: "proven"; verdict: Verdict; second: "same" | "other" | "silent"; isSealed: boolean; isLeaderFresh: boolean }
  | { state: "expired"; second: "same" | "other" | "silent"; isSealed: boolean }
  | { state: "broken"; verdict: Verdict }
  | { state: "unchecked"; why: string };

const archive = new Map<string, Promise<Sealed | null>>();
/** What our archive keeps of a transaction. It is a cupboard, no authority: whatever comes out of it is checked. */
export function sealedFill(signature: string): Promise<Sealed | null> {
  let kept = archive.get(signature);
  if (!kept) {
    kept = fetch(`/api/fill/${signature}`).then((r) => (r.ok ? (r.json() as Promise<Sealed>) : null));
    kept.then((found) => found ?? archive.delete(signature), () => archive.delete(signature));
    archive.set(signature, kept);
  }
  return kept;
}
export async function whichSealed(signatures: readonly string[]): Promise<Set<string>> {
  if (!signatures.length) return new Set();
  const response = await fetch("/api/which", { method: "POST", body: JSON.stringify({ signatures }) });
  return new Set(response.ok ? ((await response.json()) as { sealed: string[] }).sealed : []);
}

/** What was kept of how it ended, by Blood Client's word or else by that of the second source. */
const outcomeOf = ({ tx, second }: Sealed): Tx | null => (tx.meta ? tx : second?.meta ? { ...second, isSecondHand: true } : null);

async function readAll(signatures: readonly string[], sealed: ReadonlySet<string>, onStep: (done: number, of: number) => void) {
  let done = 0;
  const found = await pooled(signatures, WIDTH, async (signature) => {
    const kept = sealed.has(signature) ? await sealedFill(signature).catch(() => null) : null;
    const tx = (kept && outcomeOf(kept)) ?? (await patiently(() => settledTransaction(signature)).catch(() => null));
    onStep(++done, signatures.length);
    return tx ?? kept?.tx ?? null;
  });
  return found.filter((tx): tx is Tx => tx !== null);
}

export async function openCase(wallet: string, mint: string, onStep: (done: number, of: number) => void = () => {}): Promise<{ case: Case; sealed: Set<string> }> {
  const [coin, trades, { accounts, holding }, bundles] = await Promise.all([
    patiently(() => coinOf(mint)),
    patiently(() => tradesOf(mint)).catch(() => []),
    accountsOf(wallet, mint),
    bundlesWith(mint, wallet).catch(() => []),
  ]);
  const { signatures, isCut } = await historyOf(accounts, MOST);
  const list = signatures.map(({ signature }) => signature);
  const sealed = await whichSealed(list).catch(() => new Set<string>());
  const txs = await readAll(list, sealed, onStep);
  const solUsd = solPrice(trades);
  const price = { solUsd, sol: coin.priceUsd !== null && solUsd ? coin.priceUsd / solUsd : null, at: Date.now() };
  return {
    sealed,
    case: { wallet, coin, price, txs, ledger: reckon(txs, wallet, mint, price), isCut, missing: list.length - txs.length, holdingNow: holding, accounts, bundles },
  };
}

/** A sealed card, from what was kept. Only the price of what was still held is our word, and it is as of then. */
export async function openSnapshot(snapshot: Snapshot, onStep: (done: number, of: number) => void = () => {}): Promise<{ case: Case; sealed: Set<string> }> {
  const { wallet, coin, signatures, price, isCut } = snapshot;
  const sealed = new Set(signatures);
  const [txs, bundles] = await Promise.all([readAll(signatures, sealed, onStep), bundlesWith(coin.mint, wallet).catch(() => [])]);
  const missing = Math.max(snapshot.missing, signatures.length - txs.length);
  return { sealed, case: { wallet, coin, price, txs, ledger: reckon(txs, wallet, coin.mint, price), isCut, missing, holdingNow: null, accounts: [], bundles } };
}

export async function proveFill(tx: Tx, wallet: string, isSealed: boolean): Promise<Proving> {
  const { signature, slot } = tx;
  try {
    const kept = isSealed ? await sealedFill(signature) : null;
    const [proof, named, second] = await Promise.all([
      kept ? kept.proof : patiently(() => proofOf(signature)),
      patiently(() => leaderOf(slot), 2).catch(() => null),
      tx.isSecondHand ? null : (kept?.second ?? transaction(signature, WITNESS_RPC).catch(() => null)),
    ]);
    const opinion = !second ? "silent" : sameOutcome(tx, second) ? "same" : "other";
    if (!proof) return { state: "expired", second: opinion, isSealed: Boolean(kept) };
    const leader = named ?? kept?.leader;
    if (!leader) return { state: "unchecked", why: "Nobody independent could say whose block this was" };
    const verdict = await checkProof(proof, { signature, wallet, slot, leader });
    if (!verdict.isProven) return { state: "broken", verdict };
    return { state: "proven", verdict, second: opinion, isSealed: Boolean(kept), isLeaderFresh: Boolean(named) };
  } catch (error) {
    return { state: "unchecked", why: error instanceof Error ? error.message : "The line broke" };
  }
}

export type Flag = { weight: "grave" | "minor"; title: string; text: string };
const percent = (part: number) => `${part > 0 && part < 0.01 ? "under 1" : Math.round(part * 100)}%`;

/** What a screenshot would leave out. */
export function flagsOf({ ledger: l, coin, wallet, isCut, missing, holdingNow, bundles }: Case): Flag[] {
  const flags: Flag[] = [];
  const came = l.opening + l.bought + l.received;
  const say = (weight: Flag["weight"], title: string, text: string) => flags.push({ weight, title, text });
  if (isCut) say("grave", "More trades than we read", `Only the newest ${MOST} transactions are on this card.`);
  if (missing) say("grave", `${missing} ${missing === 1 ? "transaction" : "transactions"} missing`, "The node lists them but did not hand them out, so the total may be off.");
  if (l.received > came * 0.001) say("grave", "Coins it never bought", `${percent(l.received / came)} of the coins were sent here. They do not count as profit.`);
  if (l.opening > came * 0.001) say("grave", "Held before the record starts", `${percent(l.opening / came)} of the coins were here before the oldest trade we can read. They do not count as profit.`);
  if (l.sent > came * 0.001) say("grave", "Coins moved out", `${percent(l.sent / came)} of the coins were sent away without a sale. They count as worth nothing.`);
  const count = (kind: string) => l.fills.filter((fill) => fill.kind === kind).length;
  if (count("elsewhere")) say("grave", "Paid out elsewhere", `The money of ${count("elsewhere")} ${count("elsewhere") === 1 ? "sale" : "sales"} went to another account. So nobody can tell from this wallet what it made.`);
  if (count("swapped")) say("grave", "Swapped for other coins", "Some of it was traded against another coin, not SOL or dollars. So there is no fair figure.");
  if (coin.creator === wallet) say("grave", "Made this coin", "This wallet is the creator of the coin it traded.");
  const unknown = count("unknown");
  if (unknown) say("grave", "Results unknown", `Nobody could tell how ${unknown} ${unknown === 1 ? "transaction" : "transactions"} ended, so the total may be off.`);
  else if (l.gaps) say("grave", "Gap in the record", "A balance jumps between two trades. Something in between is missing.");
  if (holdingNow !== null && Math.abs(holdingNow - l.holding) > Math.max(1e-6, came * 0.001)) say("grave", "Balance does not add up", "The wallet holds another amount than these trades lead to. A newer trade may still be on its way.");
  if (bundles.length) say("minor", "Bought in a bundle", `Blood Client saw it buy together with ${Math.max(...bundles.map(({ of }) => of)) - 1 || "other"} other wallets.`);
  if (l.failed) say("minor", `${l.failed} failed ${l.failed === 1 ? "try" : "tries"}`, "Their fees are part of the cost.");
  if (l.isOpen && l.worth !== null) say("minor", "Not sold yet", "Part of the result is the price of coins it still holds.");
  if (l.hasDollars) say("minor", "Traded in dollars too", "Stablecoins are counted at today's price of SOL.");
  return flags;
}

export type Standing = "checking" | "sworn" | "partly" | "unproven" | "broken";
/** What may be written on the card. Nothing but a full set of proofs makes it "sworn". */
export function standingOf(provings: readonly Proving[], flags: readonly Flag[]): Standing {
  if (provings.some(({ state }) => state === "broken")) return "broken";
  if (provings.some(({ state }) => state === "waiting")) return "checking";
  const proven = provings.filter((p) => p.state === "proven" && p.second !== "other").length;
  if (!proven) return "unproven";
  return proven === provings.length && !flags.some(({ weight }) => weight === "grave") ? "sworn" : "partly";
}
