import jsQR from "jsqr";
import { coinsIn } from "../lib/ledger.ts";
import { isAddress, isSignature, patiently } from "../lib/solana.ts";
import { settledTransaction } from "../lib/sources.ts";

const PATH = /^\/(?:s\/\w{6,16}|c\/\w{32,44}\/\w{32,44}|w\/\w{32,44})$/;

/** Where a pasted text leads: a card, a wallet or a trade. Throws with a sentence to show. */
export async function whereTo(text: string): Promise<string> {
  const asked = text.trim();
  if (!asked) throw new Error("Paste a wallet, a trade or the link of a card.");
  const path = cardPath(asked);
  if (path) return path;
  const word = asked.match(/[1-9A-HJ-NP-Za-km-z]{32,88}/g)?.find((one) => isAddress(one) || isSignature(one));
  if (!word) throw new Error("That is not a wallet, a trade or a card.");
  if (isAddress(word)) return `/w/${word}`;
  const tx = await patiently(() => settledTransaction(word)).catch(() => null);
  if (!tx) throw new Error("Blood Client does not know this trade. It keeps about the last ten days.");
  const wallet = tx.keys[0];
  const [coin] = coinsIn(tx, wallet);
  return coin ? `/c/${wallet}/${coin}` : `/w/${wallet}`;
}

/** Only a link to this very site is one of our cards. A code that leads elsewhere is how a fake would do it. */
function cardPath(text: string): string | null {
  try {
    const url = new URL(text.includes("://") ? text : `https://${text}`);
    return url.host === location.host && PATH.test(url.pathname) ? url.pathname : null;
  } catch {
    return null;
  }
}

export async function readPicture(file: Blob): Promise<string> {
  const bitmap = await createImageBitmap(file).catch(() => null);
  if (!bitmap) throw new Error("That file is not a picture.");
  for (const size of [1400, 800, 2200]) {
    const scale = Math.min(1, size / Math.max(bitmap.width, bitmap.height));
    const canvas = Object.assign(document.createElement("canvas"), { width: Math.round(bitmap.width * scale), height: Math.round(bitmap.height * scale) });
    const context = canvas.getContext("2d", { willReadFrequently: true })!;
    context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    const { data, width, height } = context.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(data, width, height);
    if (!code) continue;
    const path = cardPath(code.data);
    if (path) return path;
    throw new Error("The code on this picture does not lead to Blood Oath. Do not trust it.");
  }
  throw new Error("There is no Blood Oath code on this picture, so it proves nothing.");
}
