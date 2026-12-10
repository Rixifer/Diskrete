#!/usr/bin/env node
// Zero-dependency Markdown release notes generator for Diskrete GitHub Releases.
//
// Builds a clear download table, first-run SmartScreen/Gatekeeper guidance,
// verification commands, and the matching CHANGELOG section.

import fs from "node:fs";
import path from "node:path";

function parseArgs(argv) {
  const opts = {
    tag: null,
    version: null,
    repo: "Rixifer/Diskrete",
    artifactsDir: null,
    changelog: "CHANGELOG.md",
    out: null,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case "--tag":
        opts.tag = requireNext(argv, ++i, "--tag");
        break;
      case "--version":
        opts.version = requireNext(argv, ++i, "--version");
        break;
      case "--repo":
        opts.repo = requireNext(argv, ++i, "--repo");
        break;
      case "--artifacts-dir":
        opts.artifactsDir = path.resolve(requireNext(argv, ++i, "--artifacts-dir"));
        break;
      case "--changelog":
        opts.changelog = path.resolve(requireNext(argv, ++i, "--changelog"));
        break;
      case "--out":
        opts.out = path.resolve(requireNext(argv, ++i, "--out"));
        break;
      default:
        throw new Error(`Unknown argument '${arg}'`);
    }
  }

  if (!opts.tag) {
    throw new Error("Missing required --tag <vX.Y.Z>");
  }
  if (!opts.version) {
    opts.version = opts.tag.replace(/^v/, "");
  }
  if (!opts.artifactsDir) {
    throw new Error("Missing required --artifacts-dir <dir>");
  }
  if (!opts.out) {
    throw new Error("Missing required --out <path>");
  }
  return opts;
}

function requireNext(argv, idx, flag) {
  if (idx >= argv.length) {
    throw new Error(`Missing value for ${flag}`);
  }
  return argv[idx];
}

function formatBytes(bytes) {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractChangelogSection(changelogPath, version) {
  if (!fs.existsSync(changelogPath)) {
    throw new Error(`Missing CHANGELOG file: ${changelogPath}`);
  }
  const raw = fs.readFileSync(changelogPath, "utf8");
  const lines = raw.split(/\r?\n/);
  const headingRe = new RegExp(`^## \\[${escapeRegExp(version)}\\](?:\\s|$)`);
  const nextHeadingRe = /^## \[/;

  let startIdx = -1;
  for (let i = 0; i < lines.length; i += 1) {
    if (headingRe.test(lines[i])) {
      startIdx = i + 1;
      break;
    }
  }
  if (startIdx === -1) {
    throw new Error(`Section '## [${version}]' not found in ${changelogPath}`);
  }

  let endIdx = lines.length;
  for (let i = startIdx; i < lines.length; i += 1) {
    if (nextHeadingRe.test(lines[i])) {
      endIdx = i;
      break;
    }
  }

  const section = lines.slice(startIdx, endIdx);
  while (section.length > 0 && section[0].trim() === "") {
    section.shift();
  }
  while (section.length > 0 && section[section.length - 1].trim() === "") {
    section.pop();
  }
  if (section.length === 0) {
    throw new Error(`Section '## [${version}]' in ${changelogPath} is empty`);
  }
  return section.join("\n");
}

function collectArtifacts(artifactsDir) {
  if (!fs.existsSync(artifactsDir)) {
    throw new Error(`Artifacts directory does not exist: ${artifactsDir}`);
  }
  const entries = fs.readdirSync(artifactsDir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const name = entry.name;
    if (
      name === "SHA256SUMS" ||
      name === "release-manifest.json" ||
      name.endsWith(".sig")
    ) {
      continue;
    }
    const stat = fs.statSync(path.join(artifactsDir, name));
    files.push({ filename: name, sizeBytes: stat.size });
  }
  files.sort((a, b) => (a.filename < b.filename ? -1 : a.filename > b.filename ? 1 : 0));
  return files;
}

function downloadUrl(repo, tag, filename) {
  return `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(filename)}`;
}

function classifyArtifacts(files) {
  const installers = [];
  const serverBundles = [];

  const desktopMatchers = [
    {
      platform: "Windows (64-bit)",
      notes: "Recommended Windows installer",
      match: (f) => f.filename.toLowerCase().endsWith("-setup.exe") || f.filename.toLowerCase().endsWith(".exe"),
    },
    {
      platform: "macOS (Apple Silicon & Intel)",
      notes: "Universal app bundle",
      match: (f) => f.filename.toLowerCase().endsWith(".dmg"),
    },
    {
      platform: "Linux (Ubuntu / Debian)",
      notes: "APT / dpkg package (x86_64)",
      match: (f) => f.filename.toLowerCase().endsWith(".deb"),
    },
    {
      platform: "Linux (Fedora / RHEL / openSUSE)",
      notes: "RPM package (x86_64)",
      match: (f) => f.filename.toLowerCase().endsWith(".rpm"),
    },
    {
      platform: "Linux (Portable)",
      notes: "Run on most x86_64 distros",
      match: (f) => f.filename.toLowerCase().endsWith(".appimage"),
    },
  ];

  const matched = new Set();
  for (const spec of desktopMatchers) {
    for (const file of files) {
      if (!matched.has(file.filename) && spec.match(file)) {
        installers.push({
          platform: spec.platform,
          notes: spec.notes,
          filename: file.filename,
          sizeBytes: file.sizeBytes,
        });
        matched.add(file.filename);
      }
    }
  }

  for (const file of files) {
    if (matched.has(file.filename)) continue;
    const lower = file.filename.toLowerCase();
    if (lower.includes("x86_64-unknown-linux-gnu.tar.gz")) {
      serverBundles.push({
        label: "Linux x86_64",
        filename: file.filename,
        sizeBytes: file.sizeBytes,
      });
    } else if (lower.includes("aarch64-unknown-linux-gnu.tar.gz")) {
      serverBundles.push({
        label: "Linux ARM64",
        filename: file.filename,
        sizeBytes: file.sizeBytes,
      });
    }
  }

  return { installers, serverBundles };
}

function buildReleaseNotes(opts) {
  const files = collectArtifacts(opts.artifactsDir);
  const { installers, serverBundles } = classifyArtifacts(files);
  if (installers.length === 0) {
    throw new Error(`No desktop installers found in ${opts.artifactsDir}`);
  }

  const changelogBody = extractChangelogSection(opts.changelog, opts.version);
  const exampleVerifyFile = installers[0].filename;
  const repoOwner = opts.repo.split("/")[0] || "Rixifer";

  const lines = [];
  lines.push(`# Diskrete ${opts.tag}`);
  lines.push("");
  lines.push("## Desktop Installers");
  lines.push("");
  lines.push("| Platform | Download | Size | Notes |");
  lines.push("| --- | --- | --- | --- |");
  for (const item of installers) {
    const url = downloadUrl(opts.repo, opts.tag, item.filename);
    lines.push(
      `| ${item.platform} | [${item.filename}](${url}) | ${formatBytes(item.sizeBytes)} | ${item.notes} |`
    );
  }
  lines.push("");

  if (serverBundles.length > 0) {
    lines.push("## Headless Server / CLI (`diskreted` + `diskrete-ctl` + `systemd` unit)");
    lines.push("");
    for (const srv of serverBundles) {
      const url = downloadUrl(opts.repo, opts.tag, srv.filename);
      lines.push(`- **${srv.label}:** [${srv.filename}](${url}) (${formatBytes(srv.sizeBytes)})`);
    }
    lines.push("");
  }

  lines.push("## First-Run Security Notice (Windows & macOS)");
  lines.push("");
  lines.push(
    "Diskrete is an independent open-source project and does not yet use a paid commercial Authenticode EV or Apple Developer certificate. On first launch, Windows SmartScreen (\"Windows protected your PC\" / \"Unknown publisher\") or macOS Gatekeeper may show a warning before opening the app."
  );
  lines.push("");
  lines.push("- **Windows:** Click **More info**, then click **Run anyway**.");
  lines.push(
    "- **macOS:** Right-click `Diskrete.app` and click **Open**, or go to **System Settings -> Privacy & Security** and click **Open Anyway**."
  );
  lines.push("");
  lines.push("You can verify your download against the signed manifest, checksums, and build attestation before running it:");
  lines.push("");
  lines.push("```bash");
  lines.push("sha256sum -c SHA256SUMS");
  lines.push(`diskrete-ctl check-release --manifest-file release-manifest.json --sig-file release-manifest.json.sig --artifact-file ${exampleVerifyFile}`);
  lines.push(`gh attestation verify ${exampleVerifyFile} --owner ${repoOwner}`);
  lines.push("```");
  lines.push("");
  lines.push("## What's Changed");
  lines.push("");
  lines.push(changelogBody);
  lines.push("");
  lines.push("## Verification & SBOMs");
  lines.push("");
  lines.push(
    "`SHA256SUMS`, `release-manifest.json`, and its Ed25519 signature `release-manifest.json.sig` are attached to this release. Reproducible SPDX 2.3 SBOMs (`sbom-rust.spdx.json` and `sbom-ui.spdx.json`) are attached as workflow artifacts on the release run in GitHub Actions."
  );
  lines.push("");

  return `${lines.join("\n")}`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const markdown = buildReleaseNotes(opts);
  fs.mkdirSync(path.dirname(opts.out), { recursive: true });
  fs.writeFileSync(opts.out, markdown, "utf8");
  console.log(`Generated release notes: ${opts.out}`);
}

main();
