// Holds the watch against the chain: has every coin trade since the oath been sealed? node scripts/audit.mjs <wallet>
import { coinsIn } from "../src/lib/ledger.ts";
import { pooled } from "../src/lib/solana.ts";
import { settledTransaction, signaturesOf } from "../src/lib/sources.ts";
const [wallet, site = "https://bloodoath.pages.dev"] = process.argv.slice(2);
const { oath, witnessed } = await (await fetch(`${site}/api/oath/${wallet}`)).json();
const kept = new Set(witnessed.map(({ signature }) => signature));
const due = (await signaturesOf(wallet, { limit: 200 })).filter(({ blockTime }) => blockTime * 1000 >= oath.since && Date.now() / 1000 - blockTime > 360);
const trades = (await pooled(due, 6, async ({ signature }) => { const tx = await settledTransaction(signature); return tx && (!tx.meta || coinsIn(tx, wallet).length) ? signature : null; })).filter(Boolean);
const proofs = (await pooled([...kept], 6, async (s) => Boolean((await (await fetch(`${site}/api/fill/${s}`)).json()).proof))).filter(Boolean).length;
console.log(`${wallet.slice(0, 4)}: ${due.length} transactions due, ${trades.length} coin trades, missing ${trades.filter((s) => !kept.has(s)).length}; sealed ${kept.size}, with proof ${proofs}`);
