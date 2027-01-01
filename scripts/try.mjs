// Opens real cases against the live network: node scripts/try.mjs [mint] [how many wallets]
import { openCase, proveFill, flagsOf, standingOf } from "../src/lib/case.ts";
import { pooled } from "../src/lib/solana.ts";
import { tradesOf, topCoins } from "../src/lib/sources.ts";
const real = globalThis.fetch;
globalThis.fetch = (url, init) => (String(url).startsWith("/api/") ? Promise.resolve(new Response("", { status: 404 })) : real(url, init));
const mint = process.argv[2] ?? (await topCoins("1h"))[0].mint;
const wallets = [...new Set((await tradesOf(mint)).map((t) => t.trader))].slice(0, Number(process.argv[3] ?? 6));
await pooled(wallets, 3, async (wallet) => {
  const t = Date.now();
  try {
    const { case: c } = await openCase(wallet, mint);
    const l = c.ledger;
    const some = l.fills.slice(-12);
    const p = await pooled(some, 4, (f) => proveFill(c.txs.find((x) => x.signature === f.signature), wallet, false));
    console.log(JSON.stringify({ wallet, coin: c.coin.symbol, ms: Date.now() - t, txs: c.txs.length, kinds: l.fills.reduce((a, f) => ((a[f.kind] = (a[f.kind] ?? 0) + 1), a), {}), profit: l.profit?.toFixed(4), pct: l.percent?.toFixed(1), spent: l.spent.toFixed(4), earned: l.earned.toFixed(4), hold: l.holding, now: c.holdingNow, proofs: p.map((x) => x.state + ":" + (x.second ?? x.why ?? x.verdict?.why)).join(" "), flags: flagsOf(c).map((f) => f.title), standing: standingOf(p, flagsOf(c)) }));
  } catch (e) { console.log(wallet, String(e)); }
});
