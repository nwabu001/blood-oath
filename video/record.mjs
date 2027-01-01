// Films the live site with a real Chrome: node video/record.mjs <chrome> [scene numbers]. Every scene becomes frames and a list for ffmpeg.
import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { accountsOf, historyOf } from "../src/lib/sources.ts";
const SITE = "https://bloodoath.pages.dev", OUT = "video/build", W = 1280, H = 720;
const only = process.argv[3]?.split(",").map(Number);
const length = (i) => { let t = ""; try { execFileSync("ffmpeg", ["-hide_banner", "-i", `${OUT}/${i}.mp3`], { stdio: ["ignore", "ignore", "pipe"] }); } catch (e) { t = String(e.stderr); } const [, h, m, s] = /Duration: (\d+):(\d+):([\d.]+)/.exec(t); return +h * 3600 + +m * 60 + +s; };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const file = (name) => `file:///${resolve("video", name).replaceAll("\\", "/")}`;

async function film(n, scene) {
  const port = 9400 + n, dir = `${OUT}/s${n}`;
  rmSync(dir, { recursive: true, force: true }); mkdirSync(dir, { recursive: true });
  const chrome = spawn(process.argv[2], ["--headless=new", "--hide-scrollbars", "--use-angle=d3d11", "--enable-gpu", "--ignore-gpu-blocklist", "--allow-file-access-from-files", "--force-device-scale-factor=1.5", `--window-size=${W},${H}`, `--remote-debugging-port=${port}`, `--user-data-dir=${process.env.TEMP}\\bo-film-${n}`, "about:blank"], { stdio: "ignore" });
  try {
    let page; for (let i = 0; i < 60 && !page; i++) { await wait(250); page = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.json()).then((l) => l.find((t) => t.type === "page")).catch(() => null); }
    const ws = new WebSocket(page.webSocketDebuggerUrl); await new Promise((r) => (ws.onopen = r));
    let id = 0; const open = new Map(), frames = []; let isOn = false;
    const send = (method, params = {}) => new Promise((done, fail) => { open.set(++id, [done, fail]); ws.send(JSON.stringify({ id, method, params })); });
    ws.onmessage = ({ data }) => {
      const m = JSON.parse(data);
      if (m.id) { const [done, fail] = open.get(m.id); open.delete(m.id); m.error ? fail(new Error(m.error.message)) : done(m.result); }
      else if (m.method === "Page.screencastFrame") { void send("Page.screencastFrameAck", { sessionId: m.params.sessionId }); if (isOn) { const name = `${String(frames.length).padStart(5, "0")}.jpg`; writeFileSync(`${dir}/${name}`, Buffer.from(m.params.data, "base64")); frames.push([name, m.params.metadata.timestamp]); } }
    };
    await send("Page.enable"); await send("Runtime.enable");
    await send("Emulation.setDeviceMetricsOverride", { width: W, height: H, deviceScaleFactor: 1.5, mobile: false });
    const js = async (expression) => { const r = await send("Runtime.evaluate", { expression: `(async()=>{${expression}})()`, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description); return r.result.value; };
    const until = async (test, ms = 30_000) => { for (const end = Date.now() + ms; Date.now() < end; await wait(150)) if (await js(`return Boolean(${test})`).catch(() => false)) return; throw new Error(`never: ${test}`); };
    const go = async (url) => { await send("Page.navigate", { url }); await wait(600); await until("document.readyState==='complete'"); };
    const hand = () => js(`if(!window.__h){const h=document.createElement('div');h.innerHTML='<svg width="30" height="36" viewBox="0 0 20 24"><path d="M2 1v18l5-4.500 3.200 7.500 3-1.300-3.200-7.300H17z" fill="#fff" stroke="#111" stroke-width="1.300"/></svg>';h.style.cssText='position:fixed;left:900px;top:560px;z-index:99;pointer-events:none;transition:left .8s cubic-bezier(.3,0,.2,1),top .8s cubic-bezier(.3,0,.2,1)';document.body.append(h);window.__h=h}`);
    const point = async (selector) => { await hand(); await js(`const e=document.querySelector(${JSON.stringify(selector)}),b=e.getBoundingClientRect();__h.style.left=b.left+Math.min(b.width/2,160)+'px';__h.style.top=b.top+b.height/2+'px'`); await wait(900); };
    const click = async (selector) => { await point(selector); await js(`document.querySelector(${JSON.stringify(selector)}).click()`); };
    const scroll = (selector, top = 90) => js(`const e=document.querySelector(${JSON.stringify(selector)}),from=scrollY,to=from+e.getBoundingClientRect().top-${top},t0=performance.now();await new Promise(r=>{const f=t=>{const k=Math.min(1,(t-t0)/900),s=k<.5?2*k*k:1-(2-2*k)**2/2;scrollTo(0,from+(to-from)*s);k<1?requestAnimationFrame(f):r()};requestAnimationFrame(f)})`);
    let from = 0;
    const roll = async () => { await send("Page.startScreencast", { format: "jpeg", quality: 92, maxWidth: 1920, maxHeight: 1080, everyNthFrame: 1 }); await js("const d=document.createElement('div');d.style.cssText='position:fixed;width:1px;height:1px;right:0;top:0;z-index:1;background:#1c0709';document.body.append(d);let k=0;setInterval(()=>d.style.opacity=(k^=1)?.99:1,80)"); isOn = true; from = Date.now(); };
    const talk = length(n), till = (part) => wait(Math.max(0, from + talk * 1000 * part - Date.now()));
    await scene({ go, js, until, click, point, scroll, roll, till, wait, hand });
    await till(1); await wait(450); isOn = false;
    const end = Date.now(); const first = frames[0][1];
    const total = (end - from) / 1000;
    writeFileSync(`${dir}/list.txt`, frames.map(([name, at], i) => `file '${name}'\nduration ${Math.max(0.001, (i + 1 < frames.length ? frames[i + 1][1] : first + total) - at).toFixed(4)}`).join("\n") + `\nfile '${frames.at(-1)[0]}'\n`);
    console.log(`scene ${n}: ${frames.length} frames, ${total.toFixed(1)} s, voice ${talk} s`);
  } finally { chrome.kill(); }
}

const proven = "document.querySelector('#headline')&&!document.querySelector('#headline').textContent.startsWith('Checking')";
const scenes = [
  async (s) => { await s.go(file("fake.html")); await s.js("await document.fonts.ready"); await s.roll(); await s.js("window.play()"); },
  async (s) => { await s.go(SITE); await s.until("document.querySelector('#specimen svg')?.textContent.includes('Sworn')"); await s.hand(); await s.roll(); await s.till(0.45); await s.point("#specimen"); },
  async (s) => {
    await s.go(SITE); await s.until("document.querySelector('#fresh a')");
    // A real row of the live list, one with a short history, so that the scene stays short.
    const rows = await s.js("return [...document.querySelectorAll('#fresh a')].map(a=>a.pathname)");
    const fit = (await Promise.all(rows.map(async (path) => { const [, , wallet, mint] = path.split("/"); const { signatures: l } = await historyOf((await accountsOf(wallet, mint)).accounts, 120); return { path, n: l.length, age: Date.now() / 1000 - l.at(-1)?.blockTime }; }))).filter(({ n, age }) => n > 2 && n < 13 && age < 3600).sort((x, y) => y.n - x.n)[0];
    if (!fit) throw new Error("no fitting row right now, film it again");
    console.log("row", fit.path, fit.n);
    await s.js(`document.querySelector('#fresh a[href="${fit.path}"]').id='pick'`);
    await s.hand(); await s.js("scrollTo(0,420)"); await s.roll(); await s.till(0.05); await s.click("#pick"); await s.until(proven); await s.till(0.75); await s.scroll("#fills");
  },
  async (s) => { await s.go(`${SITE}/s/gbWJCKq4ujG`); await s.until(proven); await s.js("document.querySelector('#fills').scrollIntoView();scrollBy(0,-120)"); await s.roll(); await s.till(0.06); await s.click("#fills li summary"); },
  async (s) => { await s.go(`${SITE}/s/gbWJCKq4ujG`); await s.until(proven); await s.js("document.querySelector('#toast').style.display='none'"); await s.roll(); await s.till(0.12); await s.click("#break"); },
  async (s) => { await s.go(`${SITE}/s/QfzF6PtsQVF`); await s.until(proven); await s.roll(); await s.till(0.15); await s.point("#print .grave"); },
  async (s) => { await s.go(`${SITE}/s/gbWJCKq4ujG`); await s.until(proven); await s.roll(); await s.till(0.45); await s.point(".hint"); },
  async (s) => { await s.go(`${SITE}/w/${process.env.OATH}`); await s.until("document.querySelector('#coins a')"); await s.roll(); await s.till(0.3); await s.point("#oath h2"); },
  async (s) => { await s.go(file("end.html")); await s.js("await document.fonts.ready"); await s.roll(); },
];
const todo = scenes.map((scene, n) => [n, scene]).filter(([n]) => !only || only.includes(n));
let failed = 0;
await Promise.all(Array.from({ length: Number(process.env.LANES ?? 1) }).map(async () => { for (let next; (next = todo.shift()); ) await film(...next).catch((e) => { failed++; console.log(`scene ${next[0]} failed: ${e.message}`); }); }));
process.exit(failed ? 1 : 0);
