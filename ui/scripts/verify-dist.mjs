import fs from "node:fs";
import path from "node:path";

const uiRoot = path.resolve(import.meta.dirname, "..");
const distDir = path.join(uiRoot, "dist");

if (!fs.existsSync(distDir)) {
  console.error("dist/ directory does not exist.");
  process.exit(1);
}

function walk(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walk(full));
    } else {
      files.push(full);
    }
  }
  return files;
}

// Allowed W3C XML namespaces / React production error doc strings only (never network requests).
const ALLOWED_INERT_URLS = new Set([
  "http://www.w3.org/2000/svg",
  "http://www.w3.org/1999/xhtml",
  "http://www.w3.org/1999/xlink",
  "http://www.w3.org/1998/Math/MathML",
  "http://www.w3.org/XML/1998/namespace",
]);

// Tauri v2 local custom-protocol origins allowed strictly inside dist/index.html's CSP <meta>.
const ALLOWED_INDEX_CSP_ORIGINS = new Set([
  "http://diskrete-stream.localhost",
  "https://diskrete-stream.localhost",
  "http://ipc.localhost",
  "https://ipc.localhost",
]);

const errors = [];
const allFiles = walk(distDir);
for (const file of allFiles) {
  if (!/\.(js|mjs|html|css|svg|webmanifest)$/.test(file)) continue;
  const content = fs.readFileSync(file, "utf8");
  const rel = path.relative(uiRoot, file);
  const isIndexHtml = path.basename(file) === "index.html";

  if (/\beval\s*\(/.test(content)) {
    errors.push(`${rel}: contains eval(`);
  }
  if (/\bnew\s+Function\s*\(/.test(content)) {
    errors.push(`${rel}: contains new Function(`);
  }

  const urls = content.match(/https?:\/\/[^\s"'`<>\\);]+/gi) ?? [];
  for (const u of urls) {
    if (ALLOWED_INERT_URLS.has(u)) continue;
    if (isIndexHtml && ALLOWED_INDEX_CSP_ORIGINS.has(u)) continue;
    // React's compiled production error helper contains https://react.dev/errors/ (inert doc URL string, never fetched).
    if (u.startsWith("https://react.dev/errors")) continue;
    errors.push(`${rel}: unexpected external URL '${u}'`);
  }
}

if (errors.length > 0) {
  console.error("dist/ verification failed:\n" + errors.join("\n"));
  process.exit(1);
}

console.log(`dist/ verification passed (${allFiles.length} built files, zero eval/new Function/external URLs).`);
