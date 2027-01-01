import { ATA_PROGRAM, STABLES, TOKEN_PROGRAMS, WSOL } from "./solana.ts";

// From what transactions did to a wallet to what it made. Nothing in this file asks anybody anything.

type TokenBalance = { accountIndex: number; mint: string; owner?: string; uiTokenAmount: { amount: string; decimals: number } };
export type Meta = {
  err: unknown;
  fee: number;
  preBalances: number[];
  postBalances: number[];
  preTokenBalances: TokenBalance[];
  postTokenBalances: TokenBalance[];
  loadedAddresses?: { writable: string[]; readonly: string[] };
};
/** What is kept of a transaction: enough to reckon with, and no more. */
export type Tx = {
  signature: string;
  slot: number;
  time: number | null;
  signers: number;
  keys: string[];
  programs: string[];
  /** Null as long as nobody has vouched for how it ended. */
  meta: Meta | null;
  /** Set if only the second source could say how it ended. */
  isSecondHand?: true;
};

type RawTx = {
  slot: number;
  blockTime: number | null;
  transaction: {
    signatures: string[];
    message: { header: { numRequiredSignatures: number }; accountKeys: string[]; instructions: { programIdIndex: number }[] };
  };
  meta: (Meta & Record<string, unknown>) | null;
};

export function slim(raw: RawTx): Tx {
  const { message, signatures } = raw.transaction;
  const loaded = raw.meta?.loadedAddresses;
  const keys = [...message.accountKeys, ...(loaded?.writable ?? []), ...(loaded?.readonly ?? [])];
  // Blood Client empties the balances of a result that it could not confirm. Then the result is open, not "nothing moved".
  const isTold = raw.meta && raw.meta.postBalances?.length === keys.length && raw.meta.preTokenBalances && raw.meta.postTokenBalances;
  const balances = (list: TokenBalance[] | undefined) =>
    (list ?? []).map(({ accountIndex, mint, owner, uiTokenAmount: { amount, decimals } }) => ({ accountIndex, mint, owner, uiTokenAmount: { amount, decimals } }));
  return {
    signature: signatures[0],
    slot: raw.slot,
    time: raw.blockTime,
    signers: message.header.numRequiredSignatures,
    keys,
    programs: [...new Set(message.instructions.map(({ programIdIndex }) => keys[programIdIndex]))],
    meta: !isTold || !raw.meta ? null : {
      err: raw.meta.err,
      fee: raw.meta.fee,
      preBalances: raw.meta.preBalances,
      postBalances: raw.meta.postBalances,
      preTokenBalances: balances(raw.meta.preTokenBalances),
      postTokenBalances: balances(raw.meta.postTokenBalances),
    },
  };
}

/** Whether two sources tell the same about how a transaction ended. */
export function sameOutcome(one: Tx, other: Tx): boolean {
  const told = ({ meta }: Tx) =>
    meta &&
    JSON.stringify([
      meta.err,
      meta.fee,
      meta.preBalances,
      meta.postBalances,
      ...[meta.preTokenBalances, meta.postTokenBalances].map((list) => list.map((b) => `${b.accountIndex}:${b.mint}:${b.uiTokenAmount.amount}`).sort()),
    ]);
  const [a, b] = [told(one), told(other)];
  return a !== null && a === b;
}

export type Kind = "buy" | "sell" | "received" | "sent" | "swapped" | "elsewhere" | "failed" | "unknown" | "nothing";
export type Fill = {
  signature: string;
  slot: number;
  time: number | null;
  kind: Kind;
  /** Coins that came (+) or went (-). */
  coins: number;
  /** What the wallet's SOL did, fees, tips and rent included. */
  sol: number;
  /** What its dollars did. */
  usd: number;
  /** Its token accounts in this transaction: what each held before and after. */
  accounts: { key: string; before: number; after: number }[];
  isSigned: boolean;
};

// A transaction that only calls these moves things. It cannot trade.
const PLAIN = new Set<string>([
  "11111111111111111111111111111111",
  "ComputeBudget111111111111111111111111111111",
  "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
  "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
  ATA_PROGRAM,
  ...TOKEN_PROGRAMS,
]);
const LAMPORTS = 1e9;
/** Up to so many SOL may be lost to tips before a sale without proceeds looks strange. */
const TIPS = 0.02;

function heldBy(list: TokenBalance[], wallet: string, isMint: (mint: string) => boolean): number {
  return list.reduce((sum, { owner, mint, uiTokenAmount: u }) => (owner === wallet && isMint(mint) ? sum + Number(u.amount) / 10 ** u.decimals : sum), 0);
}

function accountsIn(meta: Meta, keys: string[], wallet: string, mint: string): Fill["accounts"] {
  const found = new Map<string, { key: string; before: number; after: number }>();
  for (const [list, when] of [[meta.preTokenBalances, "before"], [meta.postTokenBalances, "after"]] as const) {
    for (const { accountIndex, mint: one, owner, uiTokenAmount: u } of list) {
      if (owner !== wallet || one !== mint) continue;
      const key = keys[accountIndex];
      const account = found.get(key) ?? { key, before: 0, after: 0 };
      account[when] = Number(u.amount) / 10 ** u.decimals;
      found.set(key, account);
    }
  }
  return [...found.values()];
}

/** What one transaction did to a wallet and its coins of `mint`. */
export function fillOf(tx: Tx, wallet: string, mint: string): Fill {
  const place = tx.keys.indexOf(wallet);
  const isSigned = place >= 0 && place < tx.signers;
  const base = { signature: tx.signature, slot: tx.slot, time: tx.time, isSigned };
  const { meta } = tx;
  if (!meta) return { ...base, kind: "unknown", coins: 0, sol: 0, usd: 0, accounts: [] };

  const is = (one: string) => (other: string) => one === other;
  const accounts = accountsIn(meta, tx.keys, wallet, mint);
  const isStable = (other: string) => STABLES.has(other);
  const change = (match: (mint: string) => boolean) => heldBy(meta.postTokenBalances, wallet, match) - heldBy(meta.preTokenBalances, wallet, match);
  const coins = accounts.reduce((sum, { before, after }) => sum + after - before, 0);
  const lamports = place < 0 ? 0 : (meta.postBalances[place] - meta.preBalances[place]) / LAMPORTS;
  const sol = lamports + (mint === WSOL ? 0 : change(is(WSOL)));
  const usd = change(isStable);
  const told = { ...base, coins, sol, usd, accounts };

  if (meta.err) return { ...told, kind: "failed" };
  if (coins === 0) return { ...told, kind: "nothing" };
  const isPlain = tx.programs.every((program) => PLAIN.has(program));

  // Rent for accounts that were opened or closed is no price. How much it is differs, so it is read from the account.
  const own = new Set([...meta.preTokenBalances, ...meta.postTokenBalances].filter(({ owner }) => owner === wallet).map(({ accountIndex }) => accountIndex));
  const wrapped = (list: TokenBalance[], i: number) => Number(list.find(({ accountIndex, mint: one }) => accountIndex === i && one === WSOL)?.uiTokenAmount.amount ?? 0);
  let rent = 0;
  for (const i of own) {
    if (meta.preBalances[i] === 0) rent += meta.postBalances[i] - wrapped(meta.postTokenBalances, i);
    if (meta.postBalances[i] === 0) rent -= meta.preBalances[i] - wrapped(meta.preTokenBalances, i);
  }
  const fee = place === 0 ? meta.fee : 0;
  const price = sol + (fee + rent) / LAMPORTS;
  if (isPlain) return { ...told, kind: coins > 0 ? "received" : "sent" };
  if (coins > 0 ? price < -1e-9 || usd < 0 : price > 1e-9 || usd > 0) return { ...told, kind: coins > 0 ? "buy" : "sell" };

  // No money on this side. Did another coin go the other way?
  const isOther = (other: string) => other !== mint && other !== WSOL && !STABLES.has(other);
  const others = [...new Set([...meta.preTokenBalances, ...meta.postTokenBalances].filter((b) => b.owner === wallet && isOther(b.mint)).map((b) => b.mint))];
  if (others.some((other) => change(is(other)) * coins < 0)) return { ...told, kind: "swapped" };
  if (coins > 0) return { ...told, kind: "received" };

  // Somebody paid for the coins if an account lost SOL. Where it is next to nothing, tips ate it up. Otherwise it went to another account.
  const lost = Math.max(0, ...meta.postBalances.map((post, i) => (i === place || own.has(i) || post === 0 ? 0 : meta.preBalances[i] - post))) / LAMPORTS;
  return { ...told, kind: lost === 0 ? "sent" : lost < TIPS ? "sell" : "elsewhere" };
}

export type Ledger = {
  fills: Fill[];
  bought: number;
  sold: number;
  received: number;
  sent: number;
  /** Coins that lay in the wallet before the first transaction that we can see. */
  opening: number;
  holding: number;
  spent: number;
  earned: number;
  /** How much of all coins that came in the wallet has paid for, from 0 to 1. */
  backed: number;
  /** What the coins it holds are worth, or null if nobody knows a price. */
  worth: number | null;
  /** In SOL. Only coins that the wallet has paid for count. Null without a purchase, or without a price for what it holds. */
  profit: number | null;
  percent: number | null;
  failed: number;
  /** How often a balance is another one than the trade before has left. Something in between is missing. */
  gaps: number;
  hasDollars: boolean;
  isOpen: boolean;
};

const DUST = 1e-9;

/** All of a wallet's dealings with a coin, and what they came to. `txs` newest first, as the node lists them. */
export function reckon(txs: readonly Tx[], wallet: string, mint: string, price: { sol: number | null; solUsd: number | null }): Ledger {
  const fills = [...new Map(txs.map((tx) => [tx.signature, tx])).values()].reverse().map((tx) => fillOf(tx, wallet, mint)).filter(({ kind }) => kind !== "nothing");
  fills.sort((a, b) => a.slot - b.slot);

  const inSol = ({ sol, usd }: Fill) => sol + (usd && price.solUsd ? usd / price.solUsd : 0);
  const sum = (kind: Kind, of: (fill: Fill) => number) => fills.reduce((total, fill) => (fill.kind === kind ? total + of(fill) : total), 0);
  const held = new Map<string, number>();
  let [opening, gaps] = [0, 0];
  for (const { kind, accounts } of fills) {
    if (kind === "failed") continue;
    for (const { key, before, after } of accounts) {
      const last = held.get(key);
      if (last === undefined) opening += before;
      else if (Math.abs(last - before) > Math.max(1e-6, before * 1e-9)) gaps++;
      held.set(key, after);
    }
  }
  const holding = [...held.values()].reduce((total, amount) => total + amount, 0);
  const [bought, received] = [sum("buy", (f) => f.coins), sum("received", (f) => f.coins)];
  const [sold, sent] = [-sum("sell", (f) => f.coins), -sum("sent", (f) => f.coins)];
  // Fees of a failed try, and rent and fees of a transfer, are costs as well.
  const costs = -(sum("failed", inSol) + sum("sent", inSol) + Math.min(0, sum("received", inSol)));
  const spent = -sum("buy", inSol) + Math.max(0, costs);
  const earned = sum("sell", inSol);

  const came = opening + bought + received;
  const backed = came > 0 ? bought / came : 0;
  const isOpen = holding > DUST;
  const worth = isOpen ? (price.sol === null ? null : holding * price.sol) : 0;
  const hasDollars = fills.some(({ usd }) => usd !== 0);
  // Where coins were paid for in another coin, or the money went to another account, nobody can say what was made.
  const isOffBooks = fills.some(({ kind }) => kind === "swapped" || kind === "elsewhere");
  const isKnown = bought > 0 && !isOffBooks && worth !== null && !(hasDollars && !price.solUsd);
  const profit = isKnown ? (earned + worth!) * backed - spent : null;
  return {
    fills, bought, sold, received, sent, opening, holding, spent, earned, backed, worth, profit,
    percent: profit !== null && spent > 0 ? (profit / spent) * 100 : null,
    failed: fills.filter(({ kind }) => kind === "failed").length,
    gaps, hasDollars, isOpen,
  };
}

/** The coins a wallet has moved in a transaction, without money. */
export function coinsIn(tx: Tx, wallet: string): string[] {
  const all = [...(tx.meta?.preTokenBalances ?? []), ...(tx.meta?.postTokenBalances ?? [])];
  const mints = new Set(all.filter(({ owner, mint }) => owner === wallet && mint !== WSOL && !STABLES.has(mint)).map(({ mint }) => mint));
  return [...mints].filter((mint) => heldBy(tx.meta!.preTokenBalances, wallet, (m) => m === mint) !== heldBy(tx.meta!.postTokenBalances, wallet, (m) => m === mint));
}
