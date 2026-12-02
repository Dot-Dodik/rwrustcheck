import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const srcDir = path.join(rootDir, "src");
const distDir = path.join(rootDir, "dist");
const distAssets = path.join(distDir, "assets");

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distAssets, { recursive: true });

fs.copyFileSync(path.join(srcDir, "index.html"), path.join(distDir, "index.html"));
fs.copyFileSync(path.join(srcDir, "styles.css"), path.join(distAssets, "app.css"));
fs.copyFileSync(path.join(srcDir, "app.js"), path.join(distAssets, "app.js"));

// Sync into crates/web-api/static during local workspace development.
const crateStaticDir = path.resolve(rootDir, "..", "crates", "web-api", "static");
if (fs.existsSync(path.dirname(crateStaticDir))) {
  fs.rmSync(crateStaticDir, { recursive: true, force: true });
  fs.cpSync(distDir, crateStaticDir, { recursive: true });
}

console.log(`Built web-ui static assets into ${distDir}`);
