import fs from "node:fs";
import path from "node:path";

const uiRoot = path.resolve(import.meta.dirname, "..");
const srcDir = path.join(uiRoot, "src");
const publicDir = path.join(uiRoot, "public");

const FORBIDDEN_PATTERNS = [
  { name: "eval(", regex: /\beval\s*\(/ },
  { name: "new Function(", regex: /\bnew\s+Function\s*\(/ },
  { name: "dangerouslySetInnerHTML", regex: /\bdangerouslySetInnerHTML\b/ },
  { name: "innerHTML", regex: /\.innerHTML\b/ },
  { name: "outerHTML", regex: /\.outerHTML\b/ },
  { name: "document.write", regex: /\bdocument\.write\b/ },
];

function walkFiles(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (/\.(ts|tsx|js|mjs|html|css|webmanifest)$/.test(entry.name)) {
      results.push(full);
    }
  }
  return results;
}

const filesToScan = [
  ...walkFiles(srcDir).filter((f) => !f.includes(`${path.sep}tests${path.sep}`)),
  ...walkFiles(publicDir),
  path.join(uiRoot, "index.html"),
];

const ALLOWED_META_CSP_ORIGINS = new Set([
  "http://www.w3.org/2000/svg",
  "http://diskrete-stream.localhost",
  "https://diskrete-stream.localhost",
  "http://ipc.localhost",
  "https://ipc.localhost",
]);

function validateIndexMetaCsp(htmlContent) {
  const match = htmlContent.match(
    /<meta\s+[^>]*http-equiv=["']Content-Security-Policy["'][^>]*content=(?:"([^"]+)"|'([^']+)')[^>]*>/i,
  );
  if (!match) {
    return ["index.html: missing <meta http-equiv=\"Content-Security-Policy\">"];
  }
  const csp = (match[1] ?? match[2] ?? "").trim();
  const issues = [];
  if (!csp) {
    issues.push("index.html: empty Content-Security-Policy meta tag");
    return issues;
  }
  const directives = new Map();
  for (const rawDir of csp.split(";")) {
    const trimmed = rawDir.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    const name = parts[0].toLowerCase();
    const values = parts.slice(1).map((v) => v.toLowerCase());
    directives.set(name, values);
    for (const val of values) {
      if (
        val === "*" ||
        val === "'unsafe-eval'" ||
        val === "'unsafe-inline'" ||
        val === "ws:" ||
        val === "wss:" ||
        val === "http:" ||
        val === "https:"
      ) {
        issues.push(`index.html: CSP directive '${name}' forbids wildcard/unsafe source '${val}'`);
      }
    }
  }
  if (!directives.get("default-src")?.includes("'self'")) {
    issues.push("index.html: CSP missing default-src 'self'");
  }
  if (!directives.get("script-src")?.includes("'self'")) {
    issues.push("index.html: CSP missing script-src 'self'");
  }
  if (!directives.get("object-src")?.includes("'none'")) {
    issues.push("index.html: CSP missing object-src 'none'");
  }
  if (!directives.get("media-src")?.includes("diskrete-stream:")) {
    issues.push("index.html: CSP media-src missing diskrete-stream: alignment with Tauri");
  }
  if (!directives.get("connect-src")?.includes("ipc:")) {
    issues.push("index.html: CSP connect-src missing ipc: alignment with Tauri");
  }
  return issues;
}

const violations = [];
for (const file of filesToScan) {
  const content = fs.readFileSync(file, "utf8");
  for (const rule of FORBIDDEN_PATTERNS) {
    if (rule.regex.test(content)) {
      violations.push(`${path.relative(uiRoot, file)}: matched forbidden ${rule.name}`);
    }
  }
  if (path.basename(file) === "index.html") {
    violations.push(...validateIndexMetaCsp(content));
  }
  if (!file.endsWith(".ts") && !file.endsWith(".tsx")) {
    const externalRefs = content.match(/https?:\/\/[^\s"'`)>;]+/gi) ?? [];
    for (const url of externalRefs) {
      const allowed =
        path.basename(file) === "index.html"
          ? ALLOWED_META_CSP_ORIGINS.has(url)
          : url === "http://www.w3.org/2000/svg";
      if (!allowed) {
        violations.push(`${path.relative(uiRoot, file)}: external URL ${url}`);
      }
    }
  }
}

if (violations.length > 0) {
  console.error("CSP / Security policy violations:\n" + violations.join("\n"));
  process.exit(1);
}

console.log(`Policy check passed across ${filesToScan.length} files.`);
