// node scripts/shoot.mjs <chrome> <url|file> <width> <height> <scale> <wait ms> <out.png> [script to run before the picture]
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const [chrome, url, w, h, scale, wait, out, script] = process.argv.slice(2);
const home = mkdtempSync(join(tmpdir(), "bo-shot-"));
const child = spawn(chrome, ["--headless=new", "--remote-debugging-port=0", "--allow-file-access-from-files", `--user-data-dir=${home}`, "about:blank"]);
const address = await new Promise((ok) => { let s = ""; child.stderr.on("data", (d) => { s += d; const m = s.match(/ws:\/\/\S+/); if (m) ok(m[0]); }); });
const tabs = await (await fetch(`http://${new URL(address).host}/json`)).json();
const ws = new WebSocket(tabs.find((t) => t.type === "page").webSocketDebuggerUrl);
await new Promise((ok) => (ws.onopen = ok));
let n = 0; const open = new Map();
ws.onmessage = (e) => { const m = JSON.parse(e.data); open.get(m.id)?.(m.result); };
const send = (method, params = {}) => new Promise((ok) => { open.set(++n, ok); ws.send(JSON.stringify({ id: n, method, params })); });
await send("Emulation.setDeviceMetricsOverride", { width: +w, height: +h, deviceScaleFactor: +scale, mobile: +w < 600 });
await send("Page.navigate", { url });
await new Promise((ok) => setTimeout(ok, +wait));
if (script) { await send("Runtime.evaluate", { expression: script }); await new Promise((ok) => setTimeout(ok, 4500)); }
const { data } = await send("Page.captureScreenshot", { format: "png" });
writeFileSync(out, Buffer.from(data, "base64"));
await send("Browser.close").catch(() => {});
await new Promise((ok) => setTimeout(ok, 800));
try { rmSync(home, { recursive: true, force: true }); } catch {}
process.exit(0);
