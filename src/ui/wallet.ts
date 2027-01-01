import { sealedFill } from "../lib/case.ts";
import { coinsIn, type Tx } from "../lib/ledger.ts";
import { isAddress, patiently, pooled } from "../lib/solana.ts";
import { coinOf, settledTransaction, signaturesOf } from "../lib/sources.ts";
import { trouble } from "./case.ts";
import { $, go, main, post, toast } from "./dom.ts";
import { ago, esc, short, when } from "./text.ts";

type Oath = { oath: { since: number; until: number; lastLook: number | null; note: string | null } | null; witnessed: { signature: string; slot: number; time: number | null }[] };
const NOTES: Record<string, string> = {
  busy: "It trades so much that some proofs may be missed.",
  full: "Its seals for today are used up. Trades until tomorrow may go without a proof.",
  retry: "The last look failed. The next one is a few minutes away.",
};
const LOOK_BACK = 60;

export async function walletPage(leave: AbortSignal, wallet: string): Promise<void> {
  if (!isAddress(wallet)) return trouble("That is not a wallet", "Check the address and paste it again.");
  document.title = `${short(wallet)} | Blood Oath`;
  main().innerHTML = `
<section class="wrap wallet">
  <h1 class="mono">${short(wallet)}</h1>
  <div id="oath" class="oath"><p class="quiet">Looking for an oath…</p></div>
  <h2>Coins it traded lately</h2>
  <p class="sub">Pick a coin to see what it made, trade by trade.</p>
  <ul id="coins" class="rows"><li class="quiet" role="status">Reading its last ${LOOK_BACK} transactions…</li></ul>
</section>`;
  const found = await fetch(`/api/oath/${wallet}`).then((r) => (r.ok ? (r.json() as Promise<Oath>) : null)).catch(() => null);
  if (leave.aborted) return;
  showOath(wallet, found);
  await showCoins(leave, wallet, found);
}

function showOath(wallet: string, found: Oath | null): void {
  const box = $("#oath");
  const oath = found?.oath;
  const isOn = oath && oath.until > Date.now();
  const count = found?.witnessed.length ?? 0;
  const sealed = `${count === 200 ? "200 or more" : count} coin ${count === 1 ? "trade" : "trades"} sealed`;
  if (!found) {
    box.innerHTML = `<p>The oath of this wallet did not load. Reload the page to try again.</p>`;
  } else if (isOn) {
    const late = oath.lastLook ? `Last look ${ago(oath.lastLook / 1000)}.` : "The first look comes within a few minutes.";
    box.innerHTML = `<h2>Under oath</h2><p>Since ${when(oath.since)}. ${sealed}. ${late} ${NOTES[oath.note ?? ""] ?? ""}</p><p>The watch ends ${when(oath.until)}.</p>`;
  } else {
    box.innerHTML = `<h2>${oath ? "Its oath has run out" : "Put it under oath"}</h2><p>${oath ? `It ended ${when(oath.until)}. ${sealed}. ` : ""}From now on, every coin it trades gets sealed within minutes, good or bad. It lasts eight days, and anybody may ask for it.</p><button class="main">Start watching</button>`;
    const button = $<HTMLButtonElement>("button", box);
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await post("/api/oath", { wallet });
        toast("This wallet is under oath now.");
        go(location.pathname);
      } catch (error) {
        toast((error as Error).message);
        button.disabled = false;
      }
    });
  }
}

async function showCoins(leave: AbortSignal, wallet: string, found: Oath | null): Promise<void> {
  const list = $("#coins");
  try {
    const kept = new Set(found?.witnessed.map(({ signature }) => signature));
    const recent = (await patiently(() => signaturesOf(wallet, { limit: LOOK_BACK }))).filter(({ err }) => !err).map(({ signature }) => signature);
    const all = [...new Set([...recent, ...kept])];
    const txs = await pooled(all, 8, async (signature): Promise<Tx | null> => {
      const sealed = kept.has(signature) ? await sealedFill(signature).catch(() => null) : null;
      return sealed?.tx ?? settledTransaction(signature).catch(() => null);
    });
    const coins = new Map<string, { trades: number; sealed: number; time: number }>();
    for (const tx of txs) {
      if (!tx) continue;
      for (const mint of coinsIn(tx, wallet)) {
        const had = coins.get(mint) ?? { trades: 0, sealed: 0, time: 0 };
        coins.set(mint, { trades: had.trades + 1, sealed: had.sealed + (kept.has(tx.signature) ? 1 : 0), time: Math.max(had.time, tx.time ?? 0) });
      }
    }
    const rows = await Promise.all([...coins].sort((a, b) => b[1].time - a[1].time).slice(0, 20).map(async ([mint, seen]) => ({ mint, seen, name: await coinOf(mint).then(({ symbol }) => symbol, () => null) })));
    if (leave.aborted) return;
    list.innerHTML = rows.length
      ? rows.map(({ mint, seen, name }) => {
          const inside = `<b>${esc(name ?? short(mint))}</b><span>${seen.trades} ${seen.trades === 1 ? "trade" : "trades"}${seen.sealed ? `, ${seen.sealed} sealed` : ""}</span><span class="end">${ago(seen.time)}</span>`;
          return `<li>${name ? `<a href="/c/${wallet}/${mint}">${inside}</a>` : `<span class="row">${inside}</span>`}</li>`;
        }).join("")
      : `<li class="quiet">It has not traded a coin in its last ${LOOK_BACK} transactions.</li>`;
  } catch {
    if (!leave.aborted) list.innerHTML = `<li class="quiet">Blood Client did not answer. Reload the page to try again.</li>`;
  }
}
