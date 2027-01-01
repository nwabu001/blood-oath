import { flagsOf, openCase, openSnapshot, proveFill, sealedFill, standingOf, type Case, type Proving, type Snapshot } from "../lib/case.ts";
import type { Fill, Kind, Tx } from "../lib/ledger.ts";
import { checkProof } from "../lib/proof.ts";
import { BLOOD_WS, patiently, pooled } from "../lib/solana.ts";
import { proofOf } from "../lib/sources.ts";
import { cardPng, drawCard, fetchPicture, type Face } from "./card.ts";
import { $, go, main, post, toast } from "./dom.ts";
import { amount, esc, short, signed, when } from "./text.ts";

const KIND: Record<Kind, string> = { buy: "Bought", sell: "Sold", received: "Received", sent: "Sent away", swapped: "Swapped", elsewhere: "Sold, paid elsewhere", failed: "Failed", unknown: "Unknown", nothing: "" };
const PROVE_WIDTH = 6;

type Room = { of: Case; sealed: Set<string>; provings: Map<string, Proving>; picture: string | null; snapshot: Snapshot | null };

function faceOf({ of, provings, picture, snapshot }: Room): Face {
  const all = of.ledger.fills.map(({ signature }) => provings.get(signature) ?? ({ state: "waiting" } as const));
  const flags = flagsOf(of);
  return {
    of, flags, picture,
    standing: standingOf(all, flags),
    proven: all.filter(({ state }) => state === "proven").length,
    rings: all.map((p) => ({ blockId: p.state === "proven" ? p.verdict.blockId : null, isBroken: p.state === "broken" })),
    link: `${location.origin}${snapshot ? `/s/${snapshot.id}` : `/c/${of.wallet}/${of.coin.mint}`}`,
  };
}

async function proveAll(room: Room, leave: AbortSignal, onStep: () => void): Promise<void> {
  const byId = new Map(room.of.txs.map((tx) => [tx.signature, tx]));
  // Oldest first: their proofs run out first.
  await pooled(room.of.ledger.fills, PROVE_WIDTH, async ({ signature }) => {
    if (leave.aborted) return;
    room.provings.set(signature, await proveFill(byId.get(signature)!, room.of.wallet, room.sealed.has(signature)));
    if (!leave.aborted) onStep();
  });
}

const loadSnapshot = async (id: string) => {
  const response = await fetch(`/api/card/${id}`);
  if (!response.ok) throw new Error(response.status === 404 ? "There is no card at this address. Check the link." : "The card did not load. Please try again.");
  return (await response.json()) as Snapshot;
};

/** A real card for the front page, checked right there like any other. */
export async function showSpecimen(box: HTMLAnchorElement, ids: string[], leave: AbortSignal): Promise<void> {
  for (const id of ids.slice(0, 3)) {
    try {
      const snapshot = await loadSnapshot(id);
      const [{ case: of, sealed }, picture] = await Promise.all([openSnapshot(snapshot), fetchPicture(snapshot.coin.mint)]);
      if (of.ledger.percent === null) continue;
      const room: Room = { of, sealed, picture, snapshot, provings: new Map() };
      const draw = () => (box.innerHTML = drawCard(faceOf(room)));
      if (leave.aborted) return;
      draw();
      box.href = `/s/${id}`;
      box.removeAttribute("aria-busy");
      await proveAll(room, leave, draw);
      return;
    } catch {
      // The next one may do.
    }
  }
  if (!leave.aborted) box.remove();
}

export async function casePage(leave: AbortSignal, asked: { wallet: string; mint: string } | { id: string }): Promise<void> {
  main().innerHTML = `<section class="wrap wait"><h1>Reading the trades</h1><p id="step" role="status">Asking Blood Client…</p><progress id="bar"></progress></section>`;
  const onStep = (done: number, all: number) => {
    if (leave.aborted) return;
    $("#step").textContent = `${done} of ${all} transactions read`;
    Object.assign($<HTMLProgressElement>("#bar"), { max: all, value: done });
  };
  let room: Room;
  try {
    const snapshot = "id" in asked ? await loadSnapshot(asked.id) : null;
    const opened = snapshot ? await openSnapshot(snapshot, onStep) : await openCase((asked as { wallet: string }).wallet, (asked as { mint: string }).mint, onStep);
    room = { of: opened.case, sealed: opened.sealed, snapshot, provings: new Map(), picture: await fetchPicture(opened.case.coin.mint) };
  } catch (error) {
    if (!leave.aborted) trouble("This card did not open", error instanceof Error && "id" in asked ? error.message : "Blood Client did not answer for this coin. Check the address, or try again in a moment.");
    return;
  }
  if (leave.aborted) return;
  const { of, snapshot } = room;
  document.title = `${of.coin.symbol} by ${short(of.wallet)} | Blood Oath`;
  if (!of.ledger.fills.length) {
    trouble(`No ${of.coin.symbol} trades in this wallet`, "It may trade through a program that holds the coins for it. Then there is nothing under its own name to prove.", `<a class="button" href="/w/${of.wallet}">Open the wallet</a>`);
    return;
  }

  main().innerHTML = `
<section class="wrap case">
  <div class="left">
    <div id="card" class="card"></div>
    <div class="acts">
      ${snapshot ? `<button id="link" class="main">Copy link</button>` : `<button id="seal" class="main">Seal this card</button>`}
      <button id="save">Save picture</button>
      <button id="break" disabled>Try to break it</button>
    </div>
    <p class="hint">${snapshot ? `Sealed ${when(snapshot.createdAt)}. <a href="/c/${of.wallet}/${of.coin.mint}">See it as of now</a>` : "Sealing keeps the proofs for good. The node drops them after a little over an hour."}</p>
  </div>
  <div class="right">
    <h1 id="headline"></h1>
    <p id="told" class="lead" role="status"></p>
    <div id="fresh-trade" hidden><button>A new trade came in. Read it</button></div>
    <div id="print"></div>
    <h2>Every trade</h2>
    <ol id="fills" class="fills"></ol>
  </div>
</section>`;

  const draw = () => {
    const face = faceOf(room);
    $("#card").innerHTML = drawCard(face);
    const all = of.ledger.fills.length;
    const states = [...room.provings.values()];
    const count = (state: Proving["state"]) => states.filter((p) => p.state === state).length;
    $("#headline").textContent = { checking: "Checking the proofs", sworn: "Every trade is proven", partly: face.proven === all ? "Proven, with small print" : "Part of this is proven", unproven: "Nothing here is proven", broken: "This proof is broken" }[face.standing];
    const words = [`Your browser has proven ${face.proven} of ${all}.`];
    if (count("expired")) words.push(`${count("expired")} ${count("expired") === 1 ? "has" : "have"} no proof at the node, so there you take Blood Client's word.`);
    if (count("unchecked")) words.push(`${count("unchecked")} could not be checked just now. Reload to try again.`);
    if (face.standing === "broken") words.splice(0, 9, "One digit is not what the leader of the block has signed. The mathematics notices at once.");
    $("#told").textContent = words.join(" ");
    $<HTMLButtonElement>("#break").disabled = face.proven === 0 && face.standing !== "broken";
  };
  const redraw = () => {
    draw();
    for (const fill of of.ledger.fills) {
      const item = document.getElementById(`f-${fill.signature}`);
      const proving = room.provings.get(fill.signature);
      if (!item || !proving || item.dataset.state === proving.state) continue;
      item.outerHTML = fillRow(fill, proving);
    }
  };
  const flags = flagsOf(of);
  $("#print").innerHTML = flags.length ? `<h2>The small print</h2><ul class="flags">${flags.map((f) => `<li class="${f.weight}"><b>${esc(f.title)}</b> ${esc(f.text)}</li>`).join("")}</ul>` : "";
  $("#fills").innerHTML = [...of.ledger.fills].reverse().map((fill) => fillRow(fill, { state: "waiting" })).join("");
  draw();

  $("#save").addEventListener("click", async () => {
    try {
      const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(await cardPng(drawCard(faceOf(room)))), download: `blood-oath-${of.coin.symbol.replace(/[^\w-]/g, "") || "card"}.png` });
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
      toast("Picture saved. Its code leads back to the proof.");
    } catch {
      toast("The picture could not be made. Take a screenshot, the code works there too.");
    }
  });
  document.getElementById("link")?.addEventListener("click", async () => {
    await navigator.clipboard.writeText(location.href).then(() => toast("Link copied"), () => toast(location.href));
  });
  document.getElementById("seal")?.addEventListener("click", () => void seal(room, leave));
  breaker(room, redraw);
  if (!snapshot) listen(room, leave);

  await proveAll(room, leave, redraw);
}

function fillRow(fill: Fill, proving: Proving): string {
  const word = { waiting: "Checking…", proven: "Proven", expired: "No proof left", broken: "Broken", unchecked: "Not checked" }[proving.state];
  const money = [Math.abs(fill.sol) >= (fill.usd ? 0.001 : 0.00001) && `${signed(fill.sol, 4, amount)} SOL`, Math.abs(fill.usd) >= 0.01 && `${signed(fill.usd, 2, amount)} USD`].filter(Boolean).join(", ");
  const lines: string[] = [];
  if (proving.state === "proven" || proving.state === "broken") {
    const { checks, leader, blockId } = proving.verdict;
    const [good, bad] = [checks.filter(({ isOk }) => isOk), checks.filter(({ isOk }) => !isOk)];
    if (proving.state === "proven") {
      lines.push(`The transaction lies byte for byte in block <span class="mono">${fill.slot.toLocaleString("en-US")}</span>.`);
      lines.push(`<span class="mono">${short(leader)}</span> was to make this block and signed it. ${proving.isLeaderFresh ? "PublicNode named this leader just now, not Blood Client." : "PublicNode named this leader when the trade was sealed."}`);
      lines.push(fill.isSigned ? "This wallet signed the transaction." : "Somebody else signed the transaction.");
      if (blockId) lines.push(`Block id <span class="mono wide">${esc(blockId)}</span>`);
    }
    lines.push(`${good.length} of ${checks.length} checks hold.`, ...bad.slice(0, 3).map(({ detail }) => `Refused: ${esc(detail)}`));
  }
  if (proving.state === "expired") lines.push("Nobody asked for the proof of this trade in time. Its figures are what Blood Client tells.");
  if (proving.state === "unchecked") lines.push(esc(proving.why));
  if (proving.state === "proven" || proving.state === "expired") {
    lines.push({ same: "PublicNode tells the same amounts as Blood Client.", other: "Careful: PublicNode tells other amounts than Blood Client.", silent: "No second source had the amounts." }[proving.second]);
  }
  return `<li id="f-${fill.signature}" data-state="${proving.state}"><details><summary><span class="kind ${fill.kind}">${KIND[fill.kind]}</span><span class="coins">${fill.coins ? amount(Math.abs(fill.coins)) : ""}</span><span class="money">${money}</span><span class="state">${word}</span></summary>
<div class="proof">${lines.map((line) => `<p>${line}</p>`).join("")}<p>${fill.time ? when(fill.time * 1000) : ""} <a href="https://bloodclient.app/explorer/tx/${fill.signature}" target="_blank" rel="noopener">Open in the explorer</a></p></div></details></li>`;
}

/** Changes one digit of a real proof and lets the same check judge it. */
function breaker(room: Room, redraw: () => void): void {
  const button = $<HTMLButtonElement>("#break");
  let whole: { signature: string; proving: Proving } | null = null;
  button.addEventListener("click", async () => {
    if (whole) {
      room.provings.set(whole.signature, whole.proving);
      whole = null;
      button.textContent = "Try to break it";
      redraw();
      return;
    }
    const fill = room.of.ledger.fills.findLast(({ signature }) => room.provings.get(signature)?.state === "proven");
    const proving = fill && room.provings.get(fill.signature);
    if (!fill || proving?.state !== "proven") return;
    button.disabled = true;
    try {
      const { signature, slot } = fill;
      const proof = (room.sealed.has(signature) ? (await sealedFill(signature))?.proof : null) ?? (await patiently(() => proofOf(signature)));
      if (!proof) throw new Error("The node has dropped this proof. Seal the card first.");
      const verdict = await checkProof(tamper(proof), { signature, slot, wallet: room.of.wallet, leader: proving.verdict.leader });
      whole = { signature, proving };
      room.provings.set(signature, verdict.isProven ? proving : { state: "broken", verdict });
      button.textContent = "Mend it";
      redraw();
      toast("We changed one digit of one trade. Your browser caught it.");
    } catch (error) {
      toast((error as Error).message);
    } finally {
      button.disabled = false;
    }
  });
}
export function tamper<T extends object>(proof: T): T {
  const copy = structuredClone(proof) as Record<string, unknown>;
  const field = ["transaction", "blockId", "fecRoot"].find((name) => typeof copy[name] === "string") ?? "blockId";
  const text = String(copy[field]);
  const at = Math.floor(text.length / 2);
  copy[field] = text.slice(0, at) + (text[at] === "2" ? "3" : "2") + text.slice(at + 1);
  return copy as T;
}

async function seal(room: Room, leave: AbortSignal): Promise<void> {
  const button = $<HTMLButtonElement>("#seal");
  button.disabled = true;
  const open = room.of.ledger.fills.map(({ signature }) => signature).filter((signature) => !room.sealed.has(signature));
  let [done, lost] = [0, 0];
  let full = "";
  const tell = () => (button.textContent = `Sealing ${done} of ${open.length}`);
  tell();
  await pooled(open, 4, async (signature) => {
    for (let tries = 0; !full && !leave.aborted; tries++) {
      try {
        await post("/api/seal", { signature });
        room.sealed.add(signature);
        break;
      } catch (error) {
        const { status, message } = error as Error & { status?: number };
        if (status === 429) full = message;
        else if (tries < (status === 425 ? 8 : 2)) {
          if (status === 425) button.textContent = "Waiting for the newest trade to be confirmed";
          await new Promise((next) => setTimeout(next, status === 425 ? 20_000 : 1500));
          continue;
        }
        lost++;
        break;
      }
    }
    done++;
    if (!leave.aborted) tell();
  });
  if (leave.aborted) return;
  try {
    if (full) throw new Error(full);
    const { id } = await post<{ id: string }>("/api/card", { wallet: room.of.wallet, mint: room.of.coin.mint });
    toast(lost ? `Sealed, but ${lost} ${lost === 1 ? "trade" : "trades"} could not be kept.` : "Sealed. This link stays provable.");
    if (!leave.aborted) go(`/s/${id}`);
  } catch (error) {
    toast((error as Error).message);
    button.disabled = false;
    button.textContent = "Seal this card";
  }
}

/** Blood Client's WebSocket says the moment this wallet trades the coin again. */
function listen({ of }: Room, leave: AbortSignal): void {
  const socket = new WebSocket(BLOOD_WS);
  leave.addEventListener("abort", () => socket.close());
  socket.onopen = () => of.accounts.forEach((account, id) => socket.send(JSON.stringify({ jsonrpc: "2.0", id, method: "logsSubscribe", params: [{ mentions: [account] }, { commitment: "confirmed" }] })));
  const known = new Set(of.txs.map(({ signature }) => signature));
  socket.onmessage = ({ data }) => {
    const signature = (JSON.parse(String(data)) as { params?: { result?: { value?: { signature?: string } } } }).params?.result?.value?.signature;
    if (!signature || known.has(signature) || leave.aborted) return;
    const box = $("#fresh-trade");
    box.hidden = false;
    $("button", box).onclick = () => go(location.pathname);
  };
}

export function trouble(title: string, text: string, more = ""): void {
  main().innerHTML = `<section class="wrap wait"><h1>${esc(title)}</h1><p class="lead">${esc(text)}</p><p class="acts">${more}<a class="button" href="/">Back to the start</a></p></section>`;
}
