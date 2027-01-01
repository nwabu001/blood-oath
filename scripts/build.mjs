import { build } from "esbuild";
import { cp, mkdir, rm } from "node:fs/promises";

await rm("dist", { recursive: true, force: true });
await mkdir("dist");
await cp("public", "dist", { recursive: true });
await cp("src/index.html", "dist/index.html");
const common = { bundle: true, format: "esm", target: "es2022", minify: true, logLevel: "warning" };
await Promise.all([
  build({ ...common, entryPoints: { app: "src/ui/main.ts" }, outdir: "dist", external: ["/fonts/*"], sourcemap: true }),
  build({ ...common, entryPoints: ["src/server/worker.ts"], outfile: "dist/_worker.js" }),
  build({ ...common, entryPoints: ["src/server/watcher.ts"], outfile: ".wrangler/watcher/index.js" }),
]);
