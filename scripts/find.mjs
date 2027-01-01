// Looks for cards worth showing: node scripts/find.mjs <mint> — profitable or not, with every trade still provable
import { openCase, flagsOf } from "../src/lib/case.ts";
import { pooled } from "../src/lib/solana.ts";
import { tradesOf, topCoins } from "../src/lib/sources.ts";
const real = globalThis.fetch;
globalThis.fetch = (u, i) => (String(u).startsWith("/api/") ? Promise.resolve(new Response("", { status: 404 })) : real(u, i));
const coins = (await topCoins("1h")).slice(Number(process.argv[2] ?? 0), Number(process.argv[2] ?? 0) + 3);
const end = Date.now() + 40_000;
for (const c of coins) {
  const t = await tradesOf(c.mint).catch(() => []);
  const n = new Map(); for (const x of t) n.set(x.trader, (n.get(x.trader) ?? 0) + 1);
  const w = [...new Set(t.filter((x) => x.side === "sell" && x.usd > 40 && n.get(x.trader) < 6).map((x) => x.trader))].slice(0, 14);
  await pooled(w, 4, async (wallet) => {
    if (Date.now() > end) return;
    const r = await openCase(wallet, c.mint).catch(() => null); if (!r) return;
    const l = r.case.ledger; const first = l.fills[0]; if (!first || l.fills.length < 4 || l.fills.length > 30) return;
    const age = (Date.now() / 1000 - first.time) / 60;
    console.log(c.symbol, wallet, c.mint, "fills", l.fills.length, "age", age.toFixed(0) + "m", l.percent?.toFixed(0) + "%", l.profit?.toFixed(2), flagsOf(r.case).map((f) => f.weight[0] + ":" + f.title).join("; "));
  });
}
