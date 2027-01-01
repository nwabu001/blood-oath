import qrcode from "qrcode-generator";
import type { Case, Flag, Standing } from "../lib/case.ts";
import { rosette, type Ring } from "./rosette.ts";
import { amount, esc, short, signed, when } from "./text.ts";

export const SIZE = 1080;
export const STAMP: Record<Standing, string> = { checking: "Checking", sworn: "Sworn", partly: "Partly sworn", unproven: "Not proven", broken: "Broken" };
export type Face = { of: Case; standing: Standing; rings: Ring[]; flags: Flag[]; proven: number; link: string; picture: string | null };

function qr(text: string, size: number): string {
  const code = qrcode(0, "M");
  code.addData(text);
  code.make();
  const count = code.getModuleCount();
  const cell = size / count;
  let path = "";
  for (let y = 0; y < count; y++) for (let x = 0; x < count; x++) if (code.isDark(y, x)) path += `M${(x * cell).toFixed(2)} ${(y * cell).toFixed(2)}h${(cell + 0.3).toFixed(2)}v${(cell + 0.3).toFixed(2)}h-${(cell + 0.3).toFixed(2)}z`;
  return `<path d="${path}" fill="#1b0a0d"/>`;
}

/** The card as a drawing. The page shows this very drawing, and the picture to save is made of it. */
export function drawCard({ of, standing, rings, flags, proven, link, picture }: Face): string {
  const { ledger: l, coin, wallet, price } = of;
  const has = l.percent !== null && l.profit !== null;
  const figure = has ? signed(l.percent!, Math.abs(l.percent!) < 10 ? 1 : 0) + "%" : "No result";
  const figureSize = Math.min(330, Math.floor(940 / (figure.length * 0.395)));
  const graves = flags.filter(({ weight }) => weight === "grave");
  const symbol = coin.symbol.length > 12 ? `${coin.symbol.slice(0, 11)}…` : coin.symbol;
  const isLoss = has && l.profit! < 0;
  const note = graves.length ? graves[0].title + (graves.length > 1 ? `, +${graves.length - 1} more` : "") : l.isOpen ? "Part of it is not sold yet" : "Everything sold";
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${SIZE} ${SIZE}" role="img" aria-label="${esc(`${symbol}: ${figure}. ${STAMP[standing]}, ${proven} of ${l.fills.length} trades proven.`)}">
<style>
.t{font-family:"Sofia Sans",sans-serif;fill:#1b0a0d}.x{font-family:"Sofia Sans Extra Condensed","Arial Narrow",sans-serif;fill:#1b0a0d}
.ring path{fill:none;stroke:#c4161c;stroke-width:1.5;opacity:.5}.ring-empty{fill:none;stroke:#1b0a0d;stroke-width:1.5;stroke-dasharray:3 9;opacity:.35}.ring-broken path{fill:none;stroke:#1b0a0d;stroke-width:2.5}
</style>
<rect width="${SIZE}" height="${SIZE}" fill="#f5f3f2"/>
<g transform="translate(690 500)">${rosette(rings, 440)}</g>
${picture ? `<clipPath id="face"><circle cx="112" cy="116" r="48"/></clipPath><image href="${picture}" x="64" y="68" width="96" height="96" clip-path="url(#face)" preserveAspectRatio="xMidYMid slice"/>` : ""}
<text class="x" x="${picture ? 182 : 64}" y="118" font-size="76" font-weight="800">${esc(symbol)}</text>
<text class="t" x="${picture ? 184 : 66}" y="163" font-size="35">${short(wallet)}</text>
<g transform="translate(842 54)"><rect x="-14" y="-14" width="202" height="202" fill="#f5f3f2"/>${qr(link, 174)}</g>
<text class="x" x="54" y="610" font-size="${figureSize}" font-weight="900" letter-spacing="-4">${figure}</text>
${has ? `<text class="x" x="64" y="704" font-size="74" font-weight="700">${signed(l.profit!, 2, amount)} SOL</text><text class="t" x="66" y="756" font-size="37">${isLoss ? "lost" : "made"} on ${amount(l.spent)} SOL, fees included</text>` : `<text class="t" x="66" y="690" font-size="37">${l.bought > 0 ? (graves.length ? "The small print says why" : "No price to reckon with") : "This wallet never bought this coin"}</text>`}
<rect y="826" width="${SIZE}" height="254" fill="${standing === "sworn" ? "#c4161c" : "#1b0a0d"}"/>
<text class="x" x="62" y="938" font-size="118" font-weight="900" style="fill:#f5f3f2">${STAMP[standing]}</text>
<text class="t" x="1018" y="896" font-size="40" font-weight="700" text-anchor="end" style="fill:#f5f3f2">${proven} of ${l.fills.length} proven</text>
<text class="t" x="1018" y="940" font-size="35" text-anchor="end" style="fill:#f5f3f2">${when(price.at)}</text>
<text class="t" x="66" y="1014" font-size="35" style="fill:#f5f3f2">${esc(note)}</text>
<text class="t" x="1018" y="1014" font-size="35" text-anchor="end" style="fill:#f5f3f2">${location.host}</text>
</svg>`;
}

const asDataUrl = (blob: Blob) =>
  new Promise<string>((done, fail) => {
    const reader = new FileReader();
    reader.onload = () => done(String(reader.result));
    reader.onerror = () => fail(reader.error);
    reader.readAsDataURL(blob);
  });
export const fetchPicture = (mint: string): Promise<string | null> =>
  fetch(`/api/picture/${mint}`, { signal: AbortSignal.timeout(8000) })
    .then(async (r) => (r.ok && r.headers.get("content-type")?.startsWith("image/") ? asDataUrl(await r.blob()) : null))
    .catch(() => null);

let fonts: Promise<string> | null = null;
const fontFaces = () =>
  (fonts ??= Promise.all(
    [["Sofia Sans", "sofia-sans", "400 700"], ["Sofia Sans Extra Condensed", "sofia-sans-extra-condensed", "500 900"]].map(async ([family, file, weight]) => {
      const data = await asDataUrl(await (await fetch(`/fonts/${file}.woff2`)).blob());
      return `@font-face{font-family:"${family}";font-weight:${weight};src:url(${data}) format("woff2")}`;
    }),
  ).then((all) => all.join("")));

/** The same drawing as a PNG. Pictures see no fonts from outside, so they have to go in. */
export async function cardPng(drawing: string): Promise<Blob> {
  const whole = drawing.replace("<style>", `<style>${await fontFaces()}`).replace("<svg ", `<svg width="${SIZE}" height="${SIZE}" `);
  const url = URL.createObjectURL(new Blob([whole], { type: "image/svg+xml" }));
  try {
    const image = new Image();
    image.src = url;
    await image.decode();
    const canvas = Object.assign(document.createElement("canvas"), { width: SIZE, height: SIZE });
    const context = canvas.getContext("2d")!;
    context.drawImage(image, 0, 0);
    // The first drawing may come before the fonts inside it are ready.
    await new Promise((done) => setTimeout(done, 120));
    context.drawImage(image, 0, 0);
    return await new Promise<Blob>((done, fail) => canvas.toBlob((blob) => (blob ? done(blob) : fail(new Error("The picture could not be made"))), "image/png"));
  } finally {
    URL.revokeObjectURL(url);
  }
}
