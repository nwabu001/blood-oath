import { MOST, type Snapshot } from "../lib/case.ts";
import { encodeBase58, isAddress, isSignature } from "../lib/solana.ts";
import { accountsOf, coinOf, historyOf, signaturesOf, solPrice, tradesOf } from "../lib/sources.ts";
import { DAY_MS, MOST_OATHS, OATH_MS, Refusal, sealFill, wake, type Env } from "./archive.ts";

const json = (body: unknown, status = 200, cache = "no-store") =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": cache } });

async function bodyOf(request: Request): Promise<Record<string, unknown>> {
  const text = await request.text();
  if (text.length > 20_000) throw new Refusal("That is too long.", 413);
  try {
    const body: unknown = JSON.parse(text);
    if (body && typeof body === "object") return body as Record<string, unknown>;
  } catch {
    // Said below.
  }
  throw new Refusal("That is not JSON.");
}
const addressIn = (value: unknown, what: string) => {
  if (typeof value !== "string" || !isAddress(value)) throw new Refusal(`That is not ${what}.`);
  return value;
};

/** Writes down which transactions a card stands on. The list comes from the node, not from whoever asks. */
async function makeCard(env: Env, wallet: string, mint: string): Promise<string> {
  const { n } = (await env.DB.prepare("SELECT COUNT(*) AS n FROM cards WHERE created_at > ?").bind(Date.now() - DAY_MS).first<{ n: number }>())!;
  if (n >= 400) throw new Refusal("No more cards today. Try again tomorrow.", 429);
  const [coin, trades, { accounts }] = await Promise.all([coinOf(mint), tradesOf(mint).catch(() => []), accountsOf(wallet, mint)]);
  const { signatures, isCut } = await historyOf(accounts, MOST);
  if (!signatures.length) throw new Refusal("This wallet has never held this coin.", 404);
  const solUsd = solPrice(trades);
  const id = encodeBase58(crypto.getRandomValues(new Uint8Array(8)));
  const snapshot: Snapshot = {
    id, wallet, coin, isCut, missing: 0, createdAt: Date.now(),
    signatures: signatures.map(({ signature }) => signature),
    price: { solUsd, sol: coin.priceUsd !== null && solUsd ? coin.priceUsd / solUsd : null, at: Date.now() },
  };
  await env.DB.prepare("INSERT INTO cards VALUES (?, ?, ?, ?, ?, ?)").bind(id, wallet, mint, coin.symbol, JSON.stringify(snapshot), snapshot.createdAt).run();
  return id;
}

async function takeOath(env: Env, wallet: string) {
  const now = Date.now();
  const had = await env.DB.prepare("SELECT until FROM oaths WHERE wallet = ?").bind(wallet).first<{ until: number }>();
  if (had && had.until > now) {
    await env.DB.prepare("UPDATE oaths SET until = ? WHERE wallet = ?").bind(now + OATH_MS, wallet).run();
    await wake(env);
    return;
  }
  const { n } = (await env.DB.prepare("SELECT COUNT(*) AS n FROM oaths WHERE until > ?").bind(now).first<{ n: number }>())!;
  if (n >= MOST_OATHS) throw new Refusal(`All ${MOST_OATHS} places are taken. One is free again when an oath runs out.`, 429);
  const recent = await signaturesOf(wallet, { limit: 100 });
  const hours = recent.length === 100 ? (now / 1000 - (recent.at(-1)!.blockTime ?? 0)) / 3600 : Infinity;
  if (hours < 6) throw new Refusal("This wallet trades like a machine, more than we can keep up with.", 422);
  // An oath that ran out begins anew. What happened in between was not watched, and the page must not look as if it was.
  await env.DB.batch([
    env.DB.prepare("DELETE FROM witnessed WHERE wallet = ?").bind(wallet),
    env.DB.prepare("INSERT OR REPLACE INTO oaths VALUES (?, ?, ?, ?, NULL, NULL)").bind(wallet, now, now + OATH_MS, recent[0]?.signature ?? null),
  ]);
  await wake(env);
}

async function api(request: Request, env: Env, [what, which]: string[]): Promise<Response> {
  const isPost = request.method === "POST";
  if (what === "fill" && isSignature(which ?? "")) {
    const kept = await env.ARCHIVE.get(which, "stream");
    return kept ? new Response(kept, { headers: { "content-type": "application/json", "cache-control": "public, max-age=31536000, immutable" } }) : json({ error: "Not sealed." }, 404);
  }
  if (what === "which" && isPost) {
    const { signatures } = await bodyOf(request);
    const asked = Array.isArray(signatures) ? signatures.filter((one): one is string => typeof one === "string" && isSignature(one)).slice(0, MOST) : [];
    const sealed: string[] = [];
    for (let at = 0; at < asked.length; at += 60) {
      const some = asked.slice(at, at + 60);
      const { results } = await env.DB.prepare(`SELECT signature FROM fills WHERE signature IN (${some.map(() => "?").join()})`).bind(...some).all<{ signature: string }>();
      sealed.push(...results.map(({ signature }) => signature));
    }
    return json({ sealed });
  }
  if (what === "seal" && isPost) {
    const { signature } = await bodyOf(request);
    if (typeof signature !== "string" || !isSignature(signature)) throw new Refusal("That is not a transaction.");
    await sealFill(env, signature);
    return json({ ok: true });
  }
  if (what === "card" && isPost) {
    const { wallet, mint } = await bodyOf(request);
    return json({ id: await makeCard(env, addressIn(wallet, "a wallet"), addressIn(mint, "a coin")) });
  }
  if (what === "card" && which) {
    const row = await env.DB.prepare("SELECT body FROM cards WHERE id = ?").bind(which).first<{ body: string }>();
    return row ? new Response(row.body, { headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" } }) : json({ error: "There is no such card." }, 404);
  }
  if (what === "oath" && isPost) {
    const { wallet } = await bodyOf(request);
    await takeOath(env, addressIn(wallet, "a wallet"));
    return json({ ok: true });
  }
  if (what === "oath" && which) {
    addressIn(which, "a wallet");
    const oath = await env.DB.prepare("SELECT since, until, last_look AS lastLook, note FROM oaths WHERE wallet = ?").bind(which).first();
    const { results } = await env.DB.prepare("SELECT signature, slot, time FROM witnessed WHERE wallet = ? ORDER BY slot DESC LIMIT 200").bind(which).all();
    return json({ oath, witnessed: results });
  }
  if (what === "picture" && isAddress(which ?? "")) {
    // Blood Client's pictures may not be read from another site, and a card that is saved has to hold its picture.
    const answer = await fetch(`https://bloodclient.app/api/coin-image/${which}`, { signal: AbortSignal.timeout(8000) });
    const type = answer.headers.get("content-type")?.split(";")[0] ?? "";
    if (!answer.ok || !/^image\/(png|jpeg|webp|gif|avif)$/.test(type) || Number(answer.headers.get("content-length") ?? 0) > 3_000_000) return json({ error: "No picture." }, 404);
    return new Response(answer.body, { headers: { "content-type": type, "x-content-type-options": "nosniff", "cache-control": "public, max-age=86400" } });
  }
  if (what === "recent") {
    const [cards, oaths] = await Promise.all([
      env.DB.prepare("SELECT id, wallet, symbol, created_at AS at FROM cards ORDER BY created_at DESC LIMIT 6").all(),
      env.DB.prepare("SELECT o.wallet, o.since, (SELECT COUNT(*) FROM witnessed w WHERE w.wallet = o.wallet) AS trades FROM oaths o WHERE o.until > ? ORDER BY trades DESC LIMIT 12").bind(Date.now()).all(),
    ]);
    return json({ cards: cards.results, oaths: oaths.results, places: MOST_OATHS }, 200, "public, max-age=15");
  }
  return json({ error: "There is nothing here." }, 404);
}

/** A preview of a link cannot check anything. So it says whose card it is, and never a figure. */
async function page(request: Request, env: Env, url: URL): Promise<Response> {
  const shell = await env.ASSETS.fetch(new Request(new URL("/", url), request));
  const id = /^\/s\/(\w{6,16})$/.exec(url.pathname)?.[1];
  const row = id && (await env.DB.prepare("SELECT wallet, symbol FROM cards WHERE id = ?").bind(id).first<{ wallet: string; symbol: string }>().catch(() => null));
  if (!row) return shell;
  const escape = (text: string) => text.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
  const title = escape(`${row.symbol.slice(0, 20)} by ${row.wallet.slice(0, 4)}…${row.wallet.slice(-4)} | Blood Oath`);
  const html = (await shell.text()).replaceAll("Blood Oath: PnL cards that can't lie", title);
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300" } });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const [first, ...rest] = url.pathname.split("/").filter(Boolean);
    if (first !== "api") {
      const isPage = !first || (/^(c|s|w|how)$/.test(first) && !url.pathname.includes("."));
      return isPage ? page(request, env, url) : env.ASSETS.fetch(request);
    }
    try {
      return await api(request, env, rest);
    } catch (error) {
      if (error instanceof Refusal) return json({ error: error.message }, error.status);
      console.error(error);
      return json({ error: "Blood Client did not answer. Please try again." }, 502);
    }
  },
};
