#!/usr/bin/env node
// Zero-dependency SPDX 2.3 SBOM & SHA256SUMS generator and verifier for Diskrete.
//
// Outputs:
//   - sbom-rust.spdx.json (from `cargo metadata --format-version 1 --locked`)
//   - sbom-ui.spdx.json   (from `ui/package.json` + `pnpm --dir ui licenses list --json`)
//   - SHA256SUMS          (deterministic SHA-256 manifest over release artifacts)
//
// Usage:
//   node packaging/scripts/generate_sbom_and_checksums.mjs --artifacts-dir <dir> --out-dir <dir>
//   node packaging/scripts/generate_sbom_and_checksums.mjs --verify --artifacts-dir <dir> --out-dir <dir>

import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

function parseArgs(argv) {
  const defaultRoot = path.resolve(import.meta.dirname, "..", "..");
  const opts = {
    repoRoot: defaultRoot,
    artifactsDir: null,
    outDir: null,
    verify: false,
    skipRust: false,
    skipUi: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case "--repo-root":
        opts.repoRoot = path.resolve(requireNext(argv, ++i, "--repo-root"));
        break;
      case "--artifacts-dir":
        opts.artifactsDir = path.resolve(requireNext(argv, ++i, "--artifacts-dir"));
        break;
      case "--out-dir":
        opts.outDir = path.resolve(requireNext(argv, ++i, "--out-dir"));
        break;
      case "--verify":
        opts.verify = true;
        break;
      case "--skip-rust":
        opts.skipRust = true;
        break;
      case "--skip-ui":
        opts.skipUi = true;
        break;
      default:
        throw new Error(`Unknown argument '${arg}'`);
    }
  }

  if (!opts.outDir) {
    opts.outDir = opts.artifactsDir ?? process.cwd();
  }
  if (!opts.artifactsDir) {
    opts.artifactsDir = opts.outDir;
  }
  return opts;
}

function requireNext(argv, idx, flag) {
  if (idx >= argv.length) {
    throw new Error(`Missing value for ${flag}`);
  }
  return argv[idx];
}

function resolveDeterministicTimestamp(repoRoot) {
  const envEpoch = process.env.SOURCE_DATE_EPOCH;
  if (envEpoch !== undefined && envEpoch !== "") {
    const secs = Number(envEpoch);
    if (!Number.isFinite(secs) || secs < 0) {
      throw new Error(`Invalid SOURCE_DATE_EPOCH '${envEpoch}'`);
    }
    return new Date(Math.floor(secs) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  }
  try {
    const out = execFileSync("git", ["log", "-1", "--format=%ct"], {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    const secs = Number(out);
    if (Number.isFinite(secs) && secs > 0) {
      return new Date(secs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    }
  } catch {
    // Fallback if git history unavailable (e.g., source tarball)
  }
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function runCommand(cmd, args, cwd) {
  if (process.platform === "win32" && cmd === "pnpm") {
    const comspec = process.env.ComSpec || "cmd.exe";
    return execFileSync(comspec, ["/d", "/c", "pnpm", ...args], {
      cwd,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
  }
  return execFileSync(cmd, args, {
    cwd,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function sanitizeSpdxId(raw) {
  return raw.replace(/[^A-Za-z0-9.-]/g, "-");
}

function compareAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function normalizeSpdxLicense(raw) {
  if (!raw || typeof raw !== "string") {
    return "NOASSERTION";
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return "NOASSERTION";
  }
  if (trimmed.includes("/") && !trimmed.includes(" OR ") && !trimmed.includes(" AND ")) {
    return trimmed
      .split("/")
      .map((s) => s.trim())
      .filter(Boolean)
      .join(" OR ");
  }
  return trimmed;
}

function generateRustSpdx(repoRoot, createdTimestamp) {
  const rawMeta = runCommand(
    "cargo",
    ["metadata", "--format-version", "1", "--locked", "--manifest-path", path.join(repoRoot, "Cargo.toml")],
    repoRoot
  );
  const meta = JSON.parse(rawMeta);
  const packagesRaw = Array.isArray(meta.packages) ? meta.packages : [];
  const sortedPackages = [...packagesRaw].sort((a, b) => {
    const byName = compareAscii(a.name, b.name);
    if (byName !== 0) return byName;
    const byVer = compareAscii(a.version, b.version);
    if (byVer !== 0) return byVer;
    return compareAscii(a.id, b.id);
  });

  const usedIds = new Set(["SPDXRef-DOCUMENT"]);
  const pkgIdToSpdx = new Map();
  const spdxPackages = [];

  for (const pkg of sortedPackages) {
    let candidate = `SPDXRef-crate-${sanitizeSpdxId(pkg.name)}-${sanitizeSpdxId(pkg.version)}`;
    if (usedIds.has(candidate)) {
      const digest = crypto.createHash("sha256").update(String(pkg.id)).digest("hex").slice(0, 8);
      candidate = `${candidate}-${digest}`;
    }
    usedIds.add(candidate);
    pkgIdToSpdx.set(pkg.id, candidate);

    const license = normalizeSpdxLicense(pkg.license);
    spdxPackages.push({
      SPDXID: candidate,
      name: pkg.name,
      versionInfo: pkg.version,
      downloadLocation: pkg.repository || pkg.homepage || "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: license,
      licenseDeclared: license,
      copyrightText: "NOASSERTION",
      supplier: "NOASSERTION",
      externalRefs: pkg.source
        ? [
            {
              referenceCategory: "PACKAGE-MANAGER",
              referenceType: "purl",
              referenceLocator: `pkg:cargo/${pkg.name}@${pkg.version}`,
            },
          ]
        : [],
    });
  }

  const relationships = [];
  const workspaceMembers = Array.isArray(meta.workspace_members)
    ? [...meta.workspace_members].sort(compareAscii)
    : [];
  for (const memberId of workspaceMembers) {
    const spdxId = pkgIdToSpdx.get(memberId);
    if (spdxId) {
      relationships.push({
        spdxElementId: "SPDXRef-DOCUMENT",
        relationshipType: "DESCRIBES",
        relatedSpdxElement: spdxId,
      });
    }
  }

  const resolveNodes = Array.isArray(meta.resolve?.nodes) ? [...meta.resolve.nodes] : [];
  resolveNodes.sort((a, b) => compareAscii(a.id, b.id));
  for (const node of resolveNodes) {
    const fromId = pkgIdToSpdx.get(node.id);
    if (!fromId) continue;
    const deps = Array.isArray(node.deps) ? [...node.deps] : [];
    const depPkgs = deps
      .map((d) => pkgIdToSpdx.get(d.pkg))
      .filter(Boolean)
      .sort(compareAscii);
    for (const depId of new Set(depPkgs)) {
      relationships.push({
        spdxElementId: fromId,
        relationshipType: "DEPENDS_ON",
        relatedSpdxElement: depId,
      });
    }
  }

  const workspaceVersion = sortedPackages.find((p) => p.name === "bt-app")?.version || "0.3.2";

  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: "diskrete-rust",
    documentNamespace: `https://github.com/Rixifer/Diskrete/spdx/diskrete-rust-${workspaceVersion}`,
    creationInfo: {
      created: createdTimestamp,
      creators: ["Tool: diskrete-generate-sbom-1.0"],
      licenseListVersion: "3.25",
    },
    packages: spdxPackages,
    relationships,
  };
}

function generateUiSpdx(repoRoot, createdTimestamp) {
  const uiDir = path.join(repoRoot, "ui");
  const pkgJson = JSON.parse(fs.readFileSync(path.join(uiDir, "package.json"), "utf8"));
  const rawLicenses = runCommand("pnpm", ["licenses", "list", "--json"], uiDir);
  const licenseMap = JSON.parse(rawLicenses);

  const rootName = String(pkgJson.name || "diskrete-ui");
  const rootVer = String(pkgJson.version || "0.3.2");
  const rootLicense = normalizeSpdxLicense(pkgJson.license || "MPL-2.0");
  const rootSpdxId = `SPDXRef-npm-${sanitizeSpdxId(rootName)}-${sanitizeSpdxId(rootVer)}`;

  const seenPkgs = new Map();
  for (const [bucketLic, entries] of Object.entries(licenseMap)) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      const name = String(entry.name || "").trim();
      if (!name) continue;
      const versions = Array.isArray(entry.versions) && entry.versions.length > 0
        ? entry.versions.map(String)
        : ["0.0.0"];
      const license = normalizeSpdxLicense(entry.license || bucketLic);
      for (const version of versions) {
        const key = `${name}@${version}`;
        if (!seenPkgs.has(key)) {
          seenPkgs.set(key, {
            name,
            version,
            license,
            homepage: entry.homepage || "NOASSERTION",
            author: entry.author || "NOASSERTION",
          });
        }
      }
    }
  }

  const sortedDeps = [...seenPkgs.values()].sort((a, b) => {
    const byName = compareAscii(a.name, b.name);
    return byName !== 0 ? byName : compareAscii(a.version, b.version);
  });

  const usedIds = new Set(["SPDXRef-DOCUMENT", rootSpdxId]);
  const packages = [
    {
      SPDXID: rootSpdxId,
      name: rootName,
      versionInfo: rootVer,
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: rootLicense,
      licenseDeclared: rootLicense,
      copyrightText: "NOASSERTION",
      supplier: "NOASSERTION",
    },
  ];
  const relationships = [
    {
      spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "DESCRIBES",
      relatedSpdxElement: rootSpdxId,
    },
  ];

  for (const dep of sortedDeps) {
    let spdxId = `SPDXRef-npm-${sanitizeSpdxId(dep.name)}-${sanitizeSpdxId(dep.version)}`;
    if (usedIds.has(spdxId)) {
      const digest = crypto
        .createHash("sha256")
        .update(`${dep.name}@${dep.version}`)
        .digest("hex")
        .slice(0, 8);
      spdxId = `${spdxId}-${digest}`;
    }
    usedIds.add(spdxId);

    packages.push({
      SPDXID: spdxId,
      name: dep.name,
      versionInfo: dep.version,
      downloadLocation: dep.homepage || "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: dep.license,
      licenseDeclared: dep.license,
      copyrightText: "NOASSERTION",
      supplier: dep.author === "NOASSERTION" ? "NOASSERTION" : `Person: ${dep.author}`,
      externalRefs: [
        {
          referenceCategory: "PACKAGE-MANAGER",
          referenceType: "purl",
          referenceLocator: `pkg:npm/${dep.name.replace(/^@/, "%40")}@${dep.version}`,
        },
      ],
    });
    relationships.push({
      spdxElementId: rootSpdxId,
      relationshipType: "DEPENDS_ON",
      relatedSpdxElement: spdxId,
    });
  }

  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: "diskrete-ui",
    documentNamespace: `https://github.com/Rixifer/Diskrete/spdx/diskrete-ui-${rootVer}`,
    creationInfo: {
      created: createdTimestamp,
      creators: ["Tool: diskrete-generate-sbom-1.0"],
      licenseListVersion: "3.25",
    },
    packages,
    relationships,
  };
}

function sha256FileHex(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(64 * 1024);
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      hash.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function collectArtifactFiles(rootDir, curDir = rootDir) {
  if (!fs.existsSync(curDir)) {
    return [];
  }
  const results = [];
  for (const entry of fs.readdirSync(curDir, { withFileTypes: true })) {
    const full = path.join(curDir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectArtifactFiles(rootDir, full));
    } else if (entry.isFile()) {
      const rel = path.relative(rootDir, full).replace(/\\/g, "/");
      if (rel === "SHA256SUMS" || rel.endsWith(".sig")) {
        continue;
      }
      results.push({ full, rel });
    }
  }
  return results;
}

function generateChecksums(artifactsDir, outDir) {
  const files = collectArtifactFiles(artifactsDir);
  files.sort((a, b) => compareAscii(a.rel, b.rel));
  const lines = files.map((f) => `${sha256FileHex(f.full)}  ${f.rel}`);
  const outPath = path.join(outDir, "SHA256SUMS");
  fs.writeFileSync(outPath, lines.length > 0 ? `${lines.join("\n")}\n` : "", "utf8");
  return { outPath, count: lines.length };
}

function validateSpdxFile(filePath, expectedName) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing SPDX SBOM file: ${filePath}`);
  }
  const doc = JSON.parse(fs.readFileSync(filePath, "utf8"));
  if (doc.spdxVersion !== "SPDX-2.3") {
    throw new Error(`${filePath}: expected spdxVersion 'SPDX-2.3', got '${doc.spdxVersion}'`);
  }
  if (doc.dataLicense !== "CC0-1.0") {
    throw new Error(`${filePath}: expected dataLicense 'CC0-1.0', got '${doc.dataLicense}'`);
  }
  if (doc.SPDXID !== "SPDXRef-DOCUMENT") {
    throw new Error(`${filePath}: expected SPDXID 'SPDXRef-DOCUMENT'`);
  }
  if (expectedName && doc.name !== expectedName) {
    throw new Error(`${filePath}: expected name '${expectedName}', got '${doc.name}'`);
  }
  if (!doc.documentNamespace || typeof doc.documentNamespace !== "string") {
    throw new Error(`${filePath}: missing documentNamespace`);
  }
  if (!doc.creationInfo?.created || !Array.isArray(doc.creationInfo?.creators)) {
    throw new Error(`${filePath}: invalid creationInfo`);
  }
  if (!Array.isArray(doc.packages) || doc.packages.length === 0) {
    throw new Error(`${filePath}: packages array must be non-empty`);
  }

  const seenIds = new Set(["SPDXRef-DOCUMENT"]);
  for (const pkg of doc.packages) {
    if (!pkg.SPDXID || !pkg.name || !pkg.versionInfo || !pkg.licenseConcluded) {
      throw new Error(`${filePath}: invalid package entry (${JSON.stringify(pkg)})`);
    }
    if (seenIds.has(pkg.SPDXID)) {
      throw new Error(`${filePath}: duplicate SPDXID '${pkg.SPDXID}'`);
    }
    seenIds.add(pkg.SPDXID);
  }
  if (!Array.isArray(doc.relationships) || doc.relationships.length === 0) {
    throw new Error(`${filePath}: relationships array must be non-empty`);
  }
  const hasDescribes = doc.relationships.some(
    (r) => r.spdxElementId === "SPDXRef-DOCUMENT" && r.relationshipType === "DESCRIBES"
  );
  if (!hasDescribes) {
    throw new Error(`${filePath}: missing SPDXRef-DOCUMENT DESCRIBES relationship`);
  }
  return doc.packages.length;
}

function verifyChecksums(artifactsDir, outDir) {
  const sumsPath = path.join(outDir, "SHA256SUMS");
  if (!fs.existsSync(sumsPath)) {
    throw new Error(`Missing SHA256SUMS file: ${sumsPath}`);
  }
  const raw = fs.readFileSync(sumsPath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.length > 0);
  if (lines.length === 0) {
    throw new Error(`SHA256SUMS is empty: ${sumsPath}`);
  }

  const resolvedRoot = path.resolve(artifactsDir);
  let verifiedCount = 0;
  for (const line of lines) {
    const match = /^([0-9a-f]{64})  (.+)$/.exec(line);
    if (!match) {
      throw new Error(`Malformed SHA256SUMS line: '${line}'`);
    }
    const [, expectedHash, relPath] = match;
    if (
      relPath.startsWith("/") ||
      relPath.startsWith("\\") ||
      relPath.includes("..") ||
      relPath.includes("\0")
    ) {
      throw new Error(`Unsafe artifact path in SHA256SUMS: '${relPath}'`);
    }
    const targetPath = path.resolve(resolvedRoot, relPath);
    if (
      targetPath !== resolvedRoot &&
      !targetPath.startsWith(resolvedRoot + path.sep)
    ) {
      throw new Error(`Path escape in SHA256SUMS: '${relPath}'`);
    }
    if (!fs.existsSync(targetPath)) {
      throw new Error(`Artifact listed in SHA256SUMS missing: '${relPath}'`);
    }
    const actualHash = sha256FileHex(targetPath);
    if (actualHash !== expectedHash) {
      throw new Error(
        `SHA-256 mismatch for '${relPath}': expected ${expectedHash}, got ${actualHash}`
      );
    }
    verifiedCount += 1;
  }
  return verifiedCount;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  fs.mkdirSync(opts.outDir, { recursive: true });

  if (opts.verify) {
    let rustPkgs = 0;
    let uiPkgs = 0;
    if (!opts.skipRust) {
      rustPkgs = validateSpdxFile(path.join(opts.outDir, "sbom-rust.spdx.json"), "diskrete-rust");
    }
    if (!opts.skipUi) {
      uiPkgs = validateSpdxFile(path.join(opts.outDir, "sbom-ui.spdx.json"), "diskrete-ui");
    }
    const checked = verifyChecksums(opts.artifactsDir, opts.outDir);
    console.log(
      `VERIFIED: SHA256SUMS (${checked} files), sbom-rust.spdx.json (${rustPkgs} pkgs), sbom-ui.spdx.json (${uiPkgs} pkgs)`
    );
    return;
  }

  const created = resolveDeterministicTimestamp(opts.repoRoot);
  let rustPkgs = 0;
  let uiPkgs = 0;

  if (!opts.skipRust) {
    const rustDoc = generateRustSpdx(opts.repoRoot, created);
    fs.writeFileSync(
      path.join(opts.outDir, "sbom-rust.spdx.json"),
      `${JSON.stringify(rustDoc, null, 2)}\n`,
      "utf8"
    );
    rustPkgs = rustDoc.packages.length;
  }
  if (!opts.skipUi) {
    const uiDoc = generateUiSpdx(opts.repoRoot, created);
    fs.writeFileSync(
      path.join(opts.outDir, "sbom-ui.spdx.json"),
      `${JSON.stringify(uiDoc, null, 2)}\n`,
      "utf8"
    );
    uiPkgs = uiDoc.packages.length;
  }

  const sums = generateChecksums(opts.artifactsDir, opts.outDir);
  console.log(
    `GENERATED: ${sums.count} SHA256SUMS entries, sbom-rust.spdx.json (${rustPkgs} pkgs), sbom-ui.spdx.json (${uiPkgs} pkgs) @ ${created}`
  );
}

main();
