// Seals a card from the command line: node scripts/seal.mjs <wallet> <mint> [site]
import { MOST } from "../src/lib/case.ts";
import { pooled } from "../src/lib/solana.ts";
import { accountsOf, historyOf } from "../src/lib/sources.ts";
const [wallet, mint, site = "https://bloodoath.pages.dev"] = process.argv.slice(2);
const post = async (path, body) => { const r = await fetch(site + path, { method: "POST", body: JSON.stringify(body) }); return [r.status, await r.json()]; };
const { signatures } = await historyOf((await accountsOf(wallet, mint)).accounts, MOST);
const told = await pooled(signatures.toReversed(), 4, async ({ signature }) => (await post("/api/seal", { signature }))[0]);
const [, card] = await post("/api/card", { wallet, mint });
console.log(wallet.slice(0, 4), told.join(" "), card.id ? `${site}/s/${card.id}` : card.error);
