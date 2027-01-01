import { decodeBase58 } from "../vendor/blood-verify.ts";

export type Ring = { blockId: string | null; isBroken: boolean };
const TAU = Math.PI * 2;

/**
 * The seal. Every trade is a ring, engraved from the id of the very block it lies in: another block, another line.
 * A trade without a proof leaves a plain dashed circle, and a broken one tears.
 */
export function rosette(rings: readonly Ring[], radius: number): string {
  const shown = rings.slice(-28);
  const inner = radius * 0.3;
  const gap = (radius - inner) / Math.max(shown.length, 5);
  return shown
    .map(({ blockId, isBroken }, i) => {
      const middle = inner + gap * (i + 0.5);
      if (!blockId && !isBroken) return `<circle r="${middle.toFixed(1)}" class="ring-empty"/>`;
      const b = blockId ? decodeBase58(blockId) : new Uint8Array(32).fill(90);
      const [lobes, twist] = [7 + (b[0] % 12), 2 + (b[1] % 5)];
      const swing = Math.min(gap * 1.15, radius * 0.11);
      const strands = [0, 1, 2].map((strand) => {
        const points: string[] = [];
        for (let step = 0; step <= 240; step++) {
          const a = (step / 240) * TAU;
          const wave = Math.sin(a * lobes + (strand * TAU) / 3 + b[2]) * 0.62 + Math.sin(a * lobes * twist + b[3] + strand) * (0.16 + b[4] / 1200);
          const tear = isBroken && a > 0.5 && a < 1.5 ? gap * 1.6 * Math.sin(a * 47) : 0;
          const r = Math.min(radius, middle + wave * swing + tear);
          points.push(`${(r * Math.cos(a)).toFixed(1)} ${(r * Math.sin(a)).toFixed(1)}`);
        }
        return `<path d="M${points.join("L")}Z"/>`;
      });
      return `<g class="${isBroken ? "ring-broken" : "ring"}">${strands.join("")}</g>`;
    })
    .join("");
}
