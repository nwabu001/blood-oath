import { coinsIn, type Tx } from "../lib/ledger.ts";
import { WITNESS_RPC } from "../lib/solana.ts";
import { leaderOf, proofOf, settledTransaction, signaturesOf, transaction, type Sealed } from "../lib/sources.ts";

// The cupboard. It fetches everything itself from the node, so nobody can put anything of their own in it,
// and the browser checks whatever comes out of it again.

export type Env = {
  ARCHIVE: KVNamespace;
  DB: D1Database;
  ASSETS: { fetch(request: Request): Promise<Response> };
  WATCHER: { idFromName(name: string): unknown; get(id: unknown): { fetch(url: string): Promise<Response> } };
};
export interface KVNamespace {
  get(key: string, type: "stream"): Promise<ReadableStream | null>;
  put(key: string, value: string): Promise<void>;
}
export interface D1Statement {
  bind(...values: unknown[]): D1Statement;
  first<T>(): Promise<T | null>;
  all<T>(): Promise<{ results: T[] }>;
  run(): Promise<unknown>;
}
export interface D1Database {
  prepare(sql: string): D1Statement;
  batch(statements: D1Statement[]): Promise<unknown>;
}

export const DAY_MS = 86_400_000;
/** What the free plan can take in a day, with something left for the wallets under oath. */
const [MOST_BY_HAND, MOST_A_DAY] = [700, 950];
export const MOST_OATHS = 12;
export const OATH_MS = 8 * DAY_MS;

export class Refusal extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

/** Wakes the clock that looks after the wallets under oath, if it does not run already. */
export const wake = (env: Env) => env.WATCHER.get(env.WATCHER.idFromName("the one")).fetch("https://watcher/wake");

const isThere = (env: Env, signature: string) => env.DB.prepare("SELECT 1 AS yes FROM fills WHERE signature = ?").bind(signature).first<{ yes: number }>();
async function makeRoom(env: Env, most: number): Promise<void> {
  const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM fills WHERE sealed_at > ?").bind(Date.now() - DAY_MS).first<{ n: number }>();
  if ((row?.n ?? 0) >= most) throw new Refusal("Today's space for new seals is used up. Try again tomorrow.", 429);
}

/** The second source turns servers away now and then. What it says cannot be made up for later. */
async function insist<T>(ask: () => Promise<T | null>): Promise<T | null> {
  for (let tries = 1; tries <= 3; tries++) {
    const answer = await ask().catch(() => null);
    if (answer) return answer;
    await new Promise((next) => setTimeout(next, 400 * tries));
  }
  return null;
}

async function keep(env: Env, tx: Tx): Promise<void> {
  const { signature, slot } = tx;
  const [proof, second, leader] = await Promise.all([
    proofOf(signature),
    tx.isSecondHand ? null : insist(() => transaction(signature, WITNESS_RPC)),
    insist(() => leaderOf(slot)),
  ]);
  const sealed: Sealed = { v: 1, signature, slot, sealedAt: Date.now(), tx, second, leader, proof };
  await env.ARCHIVE.put(signature, JSON.stringify(sealed));
  await env.DB.prepare("INSERT OR IGNORE INTO fills VALUES (?, ?, ?, ?)").bind(signature, slot, proof ? 1 : 0, sealed.sealedAt).run();
}

/** Seals one transaction that somebody asked for. */
export async function sealFill(env: Env, signature: string): Promise<void> {
  if (await isThere(env, signature)) return;
  await makeRoom(env, MOST_BY_HAND);
  const tx = await settledTransaction(signature);
  if (!tx) throw new Refusal("Blood Client does not know this transaction.", 404);
  if (!tx.meta && Date.now() / 1000 - (tx.time ?? 0) < 180) throw new Refusal("This trade is too fresh. Its result is confirmed in a minute or two.", 425);
  await keep(env, tx);
}

type Oath = { wallet: string; since: number; last_signature: string | null };
/** A run may ask 50 questions in all, and a trade takes four or a few more. No wallet may use up the day for the others. */
const [A_LOOK, FILLS_A_RUN, FILLS_A_DAY] = [100, 7, 250];

/**
 * Looks after the wallets under oath, those first that have waited longest. Oldest trades come first, because their proofs
 * run out first. What does not fit in one run is there for the next.
 */
export async function watch(env: Env): Promise<{ active: number; looked: number; sealed: number }> {
  const { results } = await env.DB.prepare("SELECT wallet, since, last_signature FROM oaths WHERE until > ? ORDER BY last_look LIMIT ?").bind(Date.now(), MOST_OATHS).all<Oath>();
  let [left, sealed, looked] = [FILLS_A_RUN, 0, 0];
  for (const oath of results) {
    if (left <= 0) break;
    looked++;
    let [last, note] = [oath.last_signature, null as string | null];
    try {
      const fresh = (await signaturesOf(oath.wallet, { limit: A_LOOK, ...(last ? { until: last } : {}) })).filter(({ blockTime }) => (blockTime ?? 0) * 1000 >= oath.since);
      if (fresh.length === A_LOOK) note = "busy";
      // The newest minutes may not be confirmed yet.
      const ripe = fresh.filter(({ blockTime }) => Date.now() / 1000 - (blockTime ?? 0) > 120).reverse();
      if (ripe.length) {
        await makeRoom(env, MOST_A_DAY);
        const today = await env.DB.prepare("SELECT COUNT(*) AS n FROM witnessed WHERE wallet = ? AND time > ?").bind(oath.wallet, Date.now() / 1000 - 86_400).first<{ n: number }>();
        if ((today?.n ?? 0) >= FILLS_A_DAY) throw new Refusal("This wallet has used up its day.", 429);
      }
      for (const { signature, slot, blockTime } of ripe) {
        if (left <= 0) break;
        left--;
        const isKept = await isThere(env, signature);
        const tx = isKept ? null : await settledTransaction(signature);
        if (isKept || (tx && (!tx.meta || coinsIn(tx, oath.wallet).length))) {
          if (tx) await keep(env, tx);
          await env.DB.prepare("INSERT OR IGNORE INTO witnessed VALUES (?, ?, ?, ?)").bind(oath.wallet, signature, slot, blockTime).run();
          sealed++;
        }
        last = signature;
      }
    } catch (error) {
      note = error instanceof Refusal ? "full" : "retry";
    }
    await env.DB.prepare("UPDATE oaths SET last_signature = ?, last_look = ?, note = ? WHERE wallet = ?").bind(last, Date.now(), note, oath.wallet).run();
  }
  return { active: results.length, looked, sealed };
}
