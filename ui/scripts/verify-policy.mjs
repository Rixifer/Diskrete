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

const violations = [];
for (const file of filesToScan) {
  const content = fs.readFileSync(file, "utf8");
  for (const rule of FORBIDDEN_PATTERNS) {
    if (rule.regex.test(content)) {
      violations.push(`${path.relative(uiRoot, file)}: matched forbidden ${rule.name}`);
    }
  }
  if (!file.endsWith(".ts") && !file.endsWith(".tsx")) {
    const externalRefs = content.match(/https?:\/\/[^\s"'`)>]+/gi) ?? [];
    for (const url of externalRefs) {
      if (url !== "http://www.w3.org/2000/svg") {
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
