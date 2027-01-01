import { TOKEN_PROGRAMS, tokenAccountOf } from "../lib/solana.ts";
import { signaturesOf, topCoins, tradesOf, type Coin, type Trade } from "../lib/sources.ts";
import { $, go, main } from "./dom.ts";
import { readPicture, whereTo } from "./find.ts";
import { showSpecimen } from "./case.ts";
import { ago, amount, esc, short } from "./text.ts";

/** A card with a clean record: 26 trades, every one proven. */
const EXAMPLE = "gbWJCKq4ujG";

type Recent = { cards: { id: string; wallet: string; symbol: string; at: number }[]; oaths: { wallet: string; since: number; trades: number }[]; places: number };

export function home(leave: AbortSignal): void {
  main().innerHTML = `
<section class="hero wrap">
  <div>
    <h1>PnL cards that can't lie</h1>
    <p class="lead">Anyone can fake a profit screenshot. Here your own browser proves every trade against the Solana block it landed in.</p>
    <form id="find" novalidate>
      <label for="what">Wallet, trade or card link</label>
      <div class="field"><input id="what" autocomplete="off" spellcheck="false" autocapitalize="off" aria-describedby="wrong"><button class="main">Check it</button></div>
      <p id="wrong" class="wrong" role="alert"></p>
      <p class="drop"><label class="link" for="picture">Got sent a card? Open the picture</label><input id="picture" type="file" accept="image/*"></p>
    </form>
  </div>
  <a id="specimen" class="specimen" aria-busy="true"><span class="blank"></span></a>
</section>
<section class="wrap">
  <h2>Traded just now</h2>
  <p class="sub">Pick one. Blood Client keeps the proof of a trade for a little over an hour, so each of these sales can still be proven.</p>
  <ul id="fresh" class="rows"><li class="quiet">Reading the newest trades…</li></ul>
</section>
<section class="wrap two">
  <div>
    <h2>Under oath</h2>
    <p class="sub">A wallet under oath has every coin trade sealed as it happens. Losses too. Nobody can leave one out later.</p>
    <ul id="oaths" class="rows"><li class="quiet">Loading…</li></ul>
  </div>
  <div>
    <h2>Sealed lately</h2>
    <p class="sub">A sealed card keeps its proofs after the node has dropped them.</p>
    <ul id="cards" class="rows"><li class="quiet">Loading…</li></ul>
  </div>
</section>`;

  const wrong = (text: string) => ($("#wrong").textContent = text);
  const button = $<HTMLButtonElement>("#find button");
  const open = async (where: () => Promise<string>) => {
    wrong("");
    button.disabled = true;
    try {
      const path = await where();
      if (!leave.aborted) go(path);
    } catch (error) {
      wrong((error as Error).message);
    } finally {
      button.disabled = false;
    }
  };
  $("#find").addEventListener("submit", (event) => {
    event.preventDefault();
    void open(() => whereTo($<HTMLInputElement>("#what").value));
  });
  $("#picture").addEventListener("change", (event) => {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (file) void open(() => readPicture(file));
  });
  addEventListener("dragover", (event) => event.preventDefault(), { signal: leave });
  addEventListener("drop", (event) => {
    event.preventDefault();
    const file = event.dataTransfer?.files[0];
    if (file) void open(() => readPicture(file));
  }, { signal: leave });
  addEventListener("paste", (event) => {
    const file = event.clipboardData?.files[0];
    if (file) void open(() => readPicture(file));
  }, { signal: leave });

  void fresh(leave);
  void recent(leave);
}

async function fresh(leave: AbortSignal): Promise<void> {
  const list = $("#fresh");
  try {
    const coins = (await topCoins("1h")).slice(0, 4);
    const found = await Promise.all(coins.map((coin) => tradesOf(coin.mint).then((trades) => pick(trades).map((trade) => ({ coin, trade })), () => [])));
    if (leave.aborted) return;
    // Some traders let a program hold their coins. Nothing would be on their card.
    const own = await Promise.all(found.flat().map(async (one) => ((await hasOwnRecord(one.trade.trader, one.coin.mint).catch(() => false)) ? one : null)));
    if (leave.aborted) return;
    const rows = own.filter((one) => one !== null).sort((a, b) => b.trade.time - a.trade.time).slice(0, 8);
    list.innerHTML = rows.length ? rows.map(row).join("") : `<li class="quiet">No trades to show right now. Paste a wallet above.</li>`;
  } catch {
    if (!leave.aborted) list.innerHTML = `<li class="quiet">Blood Client did not answer. Paste a wallet above, or reload the page.</li>`;
  }
}
async function hasOwnRecord(wallet: string, mint: string): Promise<boolean> {
  const lists = await Promise.all((await Promise.all(TOKEN_PROGRAMS.map((program) => tokenAccountOf(wallet, mint, program)))).map((account) => signaturesOf(account, { limit: 2 })));
  return lists.some((list) => list.length > 1);
}
/** Sales of people, not of machines that trade every second. */
function pick(trades: Trade[]): Trade[] {
  const often = new Map<string, number>();
  for (const { trader } of trades) often.set(trader, (often.get(trader) ?? 0) + 1);
  const seen = new Set<string>();
  return trades.filter((t) => t.side === "sell" && t.usd > 20 && often.get(t.trader)! <= 4 && !seen.has(t.trader) && seen.add(t.trader)).slice(0, 3);
}
const row = ({ coin, trade }: { coin: Coin; trade: Trade }) =>
  `<li><a href="/c/${trade.trader}/${coin.mint}"><b>${esc(coin.symbol)}</b><span class="mono">${short(trade.trader)}</span><span>sold $${amount(trade.usd)}</span><span class="end">${ago(trade.time)}</span></a></li>`;

async function recent(leave: AbortSignal): Promise<void> {
  const found = await fetch("/api/recent").then((r) => (r.ok ? (r.json() as Promise<Recent>) : null)).catch(() => null);
  if (leave.aborted) return;
  const { cards, oaths, places } = found ?? { cards: [], oaths: [], places: 0 };
  const none = (text: string) => `<li class="quiet">${found ? text : "This list did not load. Reload the page to try again."}</li>`;
  $("#cards").innerHTML = cards.map((c) => `<li><a href="/s/${c.id}"><b>${esc(c.symbol)}</b><span class="mono">${short(c.wallet)}</span><span class="end">${ago(c.at / 1000)}</span></a></li>`).join("") || none("No card is sealed yet. Open a trade and seal the first one.");
  $("#oaths").innerHTML = oaths.map((o) => `<li><a href="/w/${o.wallet}"><b class="mono">${short(o.wallet)}</b><span>${o.trades} ${o.trades === 1 ? "trade" : "trades"} sealed</span><span class="end">since ${ago(o.since / 1000)}</span></a></li>`).join("") || none(`All ${places} places are free. Open a wallet to put it under oath.`);
  await showSpecimen($<HTMLAnchorElement>("#specimen"), [EXAMPLE, ...cards.map(({ id }) => id)], leave);
}
