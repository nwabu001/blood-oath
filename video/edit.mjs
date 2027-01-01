// Puts the scenes together: picture, voice and captions. node video/edit.mjs
import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { promisify } from "node:util";
const run = promisify(execFile), OUT = "video/build";
const lines = JSON.parse(readFileSync("video/lines.json", "utf8"));
const seconds = async (name) => { const { stderr } = await run("ffmpeg", ["-hide_banner", "-i", name]).catch((e) => e); const [, h, m, s] = /Duration: (\d+):(\d+):([\d.]+)/.exec(stderr); return +h * 3600 + +m * 60 + +s; };
const stamp = (t) => `0:${String(Math.floor(t / 60)).padStart(2, "0")}:${(t % 60).toFixed(2).padStart(5, "0")}`;
/** Cuts a line into captions of at most about 60 letters, at the ends of phrases where it can. */
function pieces(text) {
  const out = [];
  for (const phrase of text.split(/(?<=[.,]) /)) { const last = out.at(-1); if (last && last.length + phrase.length < 62 && !/\.$/.test(last)) out[out.length - 1] = `${last} ${phrase}`; else out.push(phrase); }
  return out.flatMap((p) => { if (p.length <= 66) return [p]; const cut = p.lastIndexOf(" ", p.length / 2 + 6); return [p.slice(0, cut), p.slice(cut + 1)]; });
}
const starts = [];
async function scene(i) {
  const talk = await seconds(`${OUT}/${i}.mp3`), all = pieces(lines[i]), letters = all.join("").length;
  const long = readFileSync(`${OUT}/s${i}/list.txt`, "utf8").match(/(?<=duration )[\d.]+/g).reduce((sum, d) => sum + Number(d), 0);
  let at = 0.1;
  const events = all.map((piece) => { const from = at; at += ((talk - 0.15) * piece.length) / letters; return `Dialogue: 0,${stamp(from)},${stamp(at)},C,,0,0,0,,${piece}`; });
  writeFileSync(`${OUT}/${i}.ass`, `[Script Info]\nScriptType: v4.00+\nPlayResX: 1920\nPlayResY: 1080\n[V4+ Styles]\nFormat: Name,Fontname,Fontsize,PrimaryColour,OutlineColour,BackColour,Bold,BorderStyle,Outline,Shadow,Alignment,MarginL,MarginR,MarginV\nStyle: C,Segoe UI Semibold,46,&H00F2F3F5,&H10000000,&H10000000,0,3,14,0,2,120,120,48\n[Events]\nFormat: Layer,Start,End,Style,Name,MarginL,MarginR,MarginV,Effect,Text\n${events.join("\n")}\n`);
  await run("ffmpeg", ["-y", "-hide_banner", "-f", "concat", "-safe", "0", "-i", `${OUT}/s${i}/list.txt`, "-i", `${OUT}/${i}.mp3`, "-filter_complex", `[0:v]scale=1920:1080:flags=lanczos,fps=30,ass=${OUT}/${i}.ass,format=yuv420p[v];[1:a]aresample=48000,apad[a]`, "-map", "[v]", "-map", "[a]", "-t", String(long), "-c:v", "libx264", "-preset", "fast", "-crf", "18", "-threads", "3", "-c:a", "aac", "-b:a", "192k", "-ac", "2", `${OUT}/part${i}.mp4`], { maxBuffer: 1e8 });
  starts[i] = await seconds(`${OUT}/part${i}.mp4`);
}
const todo = lines.map((_, i) => i);
await Promise.all([0, 1, 2].map(async () => { for (let i; (i = todo.shift()) !== undefined; ) await scene(i); }));
writeFileSync(`${OUT}/parts.txt`, lines.map((_, i) => `file 'part${i}.mp4'`).join("\n"));
await run("ffmpeg", ["-y", "-hide_banner", "-f", "concat", "-safe", "0", "-i", `${OUT}/parts.txt`, "-c:v", "copy", "-af", "loudnorm=I=-15:TP=-1.5", "-ar", "48000", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", "video/blood-oath-demo.mp4"], { maxBuffer: 1e8 });
let at = 0;
console.log(starts.map((s, i) => { const from = at; at += s; return `${i}:${from.toFixed(1)}`; }).join(" "), "total", at.toFixed(1));
