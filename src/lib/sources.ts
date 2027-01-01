import type { BloodProofBundle } from "../vendor/blood-verify.ts";
import { slim, type Tx } from "./ledger.ts";
import { BLOOD_MARKET, BLOOD_NODE, BLOOD_RPC, getJson, patiently, rpc, RpcError, TOKEN_PROGRAMS, tokenAccountOf, WITNESS_RPC } from "./solana.ts";

// Every question that is asked, by the browser and by our server alike.

const TX = { encoding: "json", maxSupportedTransactionVersion: 1 };
export type Signature = { signature: string; slot: number; blockTime: number | null; err: unknown };
export type Coin = { mint: string; name: string; symbol: string; image: string; creator: string | null; priceUsd: number | null };
export type Trade = { signature: string; time: number; side: "buy" | "sell"; usd: number; sol: number | null; amount: number; trader: string };
/** What is kept of a transaction for good. `proof` is null if it came too late for one. */
export type Sealed = { v: 1; signature: string; slot: number; sealedAt: number; tx: Tx; second: Tx | null; leader: string | null; proof: BloodProofBundle | null };

export const transaction = async (signature: string, from = BLOOD_RPC): Promise<Tx | null> => {
  const raw = await rpc<Parameters<typeof slim>[0] | null>(from, "getTransaction", [signature, TX]);
  return raw && slim(raw);
};

/** A transaction and how it ended. Where Blood Client is not sure of the result, the second source is asked. */
export async function settledTransaction(signature: string): Promise<Tx | null> {
  const tx = await transaction(signature);
  if (!tx || tx.meta) return tx;
  const other = await transaction(signature, WITNESS_RPC).catch(() => null);
  return other?.meta ? { ...other, isSecondHand: true } : tx;
}

/** The proof that a transaction is in its block, or null if the node has none any more. */
export async function proofOf(signature: string): Promise<BloodProofBundle | null> {
  const response = await fetch(`${BLOOD_NODE}/v1/proof/tx/${signature}?v=3`, { signal: AbortSignal.timeout(15_000) });
  if (response.status === 404) return null;
  if (!response.ok) throw new RpcError(`The node answered ${response.status}`, response.status);
  return (await response.json()) as BloodProofBundle;
}

/** Whose turn a slot was, by the word of somebody who is not Blood Client. */
export const leaderOf = async (slot: number): Promise<string> => (await rpc<string[]>(WITNESS_RPC, "getSlotLeaders", [slot, 1]))[0];

export const signaturesOf = (address: string, more: { limit?: number; until?: string; before?: string } = {}) =>
  rpc<Signature[]>(BLOOD_RPC, "getSignaturesForAddress", [address, { limit: 200, ...more }]);

/** Every account where the wallet holds or has held the coin, closed ones included. */
export async function accountsOf(wallet: string, mint: string): Promise<{ accounts: string[]; holding: number | null }> {
  const [derived, open] = await Promise.all([
    Promise.all(TOKEN_PROGRAMS.map((program) => tokenAccountOf(wallet, mint, program))),
    patiently(() =>
      rpc<{ value: { pubkey: string; account: { data: { parsed: { info: { tokenAmount: { uiAmountString: string } } } } } }[] }>(BLOOD_RPC, "getTokenAccountsByOwner", [wallet, { mint }, { encoding: "jsonParsed" }]),
    ).catch(() => null),
  ]);
  const accounts = [...new Set([...derived, ...(open?.value.map(({ pubkey }) => pubkey) ?? [])])];
  const holding = open && open.value.reduce((sum, { account }) => sum + Number(account.data.parsed.info.tokenAmount.uiAmountString), 0);
  return { accounts, holding };
}

/** The newest transactions of all these accounts, each one once. */
export async function historyOf(accounts: readonly string[], most: number): Promise<{ signatures: Signature[]; isCut: boolean }> {
  const lists = await Promise.all(accounts.map((account) => patiently(() => signaturesOf(account, { limit: most + 1 }))));
  const all = [...new Map(lists.flat().map((one) => [one.signature, one])).values()].sort((a, b) => b.slot - a.slot);
  return { signatures: all.slice(0, most), isCut: all.length > most };
}

type MarketCoin = { mint: string; name: string; symbol: string; image: string; creator: string | null; price: number | null };
const coinFrom = ({ mint, name, symbol, image, creator, price }: MarketCoin): Coin => ({ mint, name, symbol, image, creator, priceUsd: price });
export const coinOf = async (mint: string) => coinFrom(await getJson<MarketCoin>(`${BLOOD_MARKET}/coin/${mint}`));
export const topCoins = async (time: "5m" | "1h" = "1h") => (await getJson<{ coins: MarketCoin[] }>(`${BLOOD_MARKET}/top/${time}`)).coins.map(coinFrom);
export const findCoins = async (words: string) => (await getJson<{ coins: MarketCoin[] }>(`${BLOOD_MARKET}/find/${encodeURIComponent(words)}`)).coins.map(coinFrom);
export const tradesOf = async (mint: string) => (await getJson<{ trades: Trade[] }>(`${BLOOD_MARKET}/trades/${mint}`)).trades;

/** A SOL in dollars, as the trades of a coin tell it. */
export function solPrice(trades: readonly Trade[]): number | null {
  const rates = trades.filter(({ usd, sol }) => sol && sol > 0.001 && usd > 0).map(({ usd, sol }) => usd / sol!).sort((a, b) => a - b);
  return rates[Math.floor(rates.length / 2)] ?? null;
}

export type Bundle = { payers: string[]; of: number };
/** The groups that bought together with this wallet. */
export async function bundlesWith(mint: string, wallet: string): Promise<Bundle[]> {
  const { groups } = await getJson<{ groups: { payers?: string[]; of?: number; wallets?: [string, ...unknown[]][] }[] }>(`${BLOOD_MARKET}/bundles/${mint}`);
  return groups.filter(({ wallets }) => wallets?.some(([one]) => one === wallet)).map(({ payers, of, wallets }) => ({ payers: payers ?? [], of: of ?? wallets!.length }));
}
