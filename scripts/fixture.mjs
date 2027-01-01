// Records one real trade with its proof: node scripts/fixture.mjs
import { writeFile } from "node:fs/promises";
import { leaderOf, proofOf, topCoins, tradesOf, transaction } from "../src/lib/sources.ts";
import { WITNESS_RPC } from "../src/lib/solana.ts";
const { mint } = (await topCoins("1h"))[0];
const trade = (await tradesOf(mint)).filter((t) => Date.now() / 1000 - t.time > 90 || true).at(-1);
const [tx, second, proof] = await Promise.all([transaction(trade.signature), transaction(trade.signature, WITNESS_RPC), proofOf(trade.signature)]);
await writeFile("test/fixtures/trade.json", JSON.stringify({ wallet: trade.trader, mint, side: trade.side, leader: await leaderOf(tx.slot), tx, second, proof }));
console.log(trade.side, tx.slot, Boolean(tx.meta), Boolean(second?.meta));
