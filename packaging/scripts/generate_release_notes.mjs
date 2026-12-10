#!/usr/bin/env node
// Zero-dependency Markdown release notes generator for Diskrete GitHub Releases.
//
// Puts concise user-facing highlights and desktop downloads first, with
// technical changelog details, headless server bundles, and verification
// commands tucked into collapsible sections below.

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

function trimEmptyEdgeLines(lines) {
  const out = [...lines];
  while (out.length > 0 && out[0].trim() === "") {
    out.shift();
  }
  while (out.length > 0 && out[out.length - 1].trim() === "") {
    out.pop();
  }
  return out;
}

function extractChangelogSection(changelogPath, version) {
  if (!fs.existsSync(changelogPath)) {
    throw new Error(`Missing CHANGELOG file: ${changelogPath}`);
  }
  const raw = fs.readFileSync(changelogPath, "utf8");
  const lines = raw.split(/\r?\n/);
  const headingRe = new RegExp(`^## \\[${escapeRegExp(version)}\\](?:\\s|$)`);
  const nextHeadingRe = /^## \[/;
  const technicalRe = /^###\s+Technical Details\s*$/i;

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

  const section = trimEmptyEdgeLines(lines.slice(startIdx, endIdx));
  if (section.length === 0) {
    throw new Error(`Section '## [${version}]' in ${changelogPath} is empty`);
  }

  const techIdx = section.findIndex((line) => technicalRe.test(line));
  if (techIdx === -1) {
    return {
      summary: section.join("\n"),
      technical: null,
    };
  }

  const summaryLines = trimEmptyEdgeLines(section.slice(0, techIdx));
  const technicalLines = trimEmptyEdgeLines(section.slice(techIdx + 1));
  if (summaryLines.length === 0) {
    throw new Error(`Section '## [${version}]' in ${changelogPath} is missing summary content before Technical Details`);
  }

  return {
    summary: summaryLines.join("\n"),
    technical: technicalLines.length > 0 ? technicalLines.join("\n") : null,
  };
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
      name.endsWith(".sig") ||
      name.toLowerCase().startsWith("linuxdeploy")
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
      notes: "Experimental preview (universal app bundle, not yet hardware-tested)",
      match: (f) => f.filename.toLowerCase().endsWith(".dmg"),
    },
    {
      platform: "Linux (Ubuntu / Debian)",
      notes: "Experimental preview (APT / dpkg package, x86_64)",
      match: (f) => f.filename.toLowerCase().endsWith(".deb"),
    },
    {
      platform: "Linux (Fedora / RHEL / openSUSE)",
      notes: "Experimental preview (RPM package, x86_64)",
      match: (f) => f.filename.toLowerCase().endsWith(".rpm"),
    },
    {
      platform: "Linux (Portable)",
      notes: "Experimental preview (AppImage, x86_64)",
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

  const { summary, technical } = extractChangelogSection(opts.changelog, opts.version);
  const exampleVerifyFile = installers[0].filename;
  const repoOwner = opts.repo.split("/")[0] || "Rixifer";
  const changelogTagUrl = `https://github.com/${opts.repo}/blob/${encodeURIComponent(opts.tag)}/CHANGELOG.md`;

  const lines = [];
  lines.push("## What's New");
  lines.push("");
  lines.push(summary);
  lines.push("");

  lines.push("## Download");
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

  lines.push(
    "> **First-time install note (Windows & macOS):** Diskrete is an independent open-source project and does not yet use a paid commercial signing certificate, so your OS may warn on first launch. On **Windows**, click **More info** -> **Run anyway**. On **macOS**, right-click `Diskrete.app` -> **Open** (or allow it under **System Settings > Privacy & Security**; if macOS reports an unsigned app as damaged, run `xattr -cr /Applications/Diskrete.app`)."
  );
  lines.push("");

  lines.push("<details>");
  lines.push("<summary>Technical details</summary>");
  lines.push("");
  if (technical) {
    lines.push(technical);
    lines.push("");
  }
  lines.push(`Full changelog: [CHANGELOG.md](${changelogTagUrl})`);
  lines.push("");
  lines.push("</details>");
  lines.push("");

  lines.push("<details>");
  lines.push("<summary>Headless server packages &amp; download verification</summary>");
  lines.push("");
  if (serverBundles.length > 0) {
    lines.push("### Headless Server / CLI (`diskreted` + `diskrete-ctl` + `systemd` unit)");
    lines.push("");
    lines.push(
      "Linux headless server bundles are tested in Linux CI with `ip netns` leak verification and reproducible builds."
    );
    lines.push("");
    for (const srv of serverBundles) {
      const url = downloadUrl(opts.repo, opts.tag, srv.filename);
      lines.push(`- **${srv.label}:** [${srv.filename}](${url}) (${formatBytes(srv.sizeBytes)})`);
    }
    lines.push("");
  }
  lines.push(
    "Verify your download using `SHA256SUMS`, the signed `release-manifest.json` (`release-manifest.json.sig`), or GitHub build provenance attestations (`sbom-rust.spdx.json` and `sbom-ui.spdx.json` are attached as workflow artifacts on the release run):"
  );
  lines.push("");
  lines.push("```bash");
  lines.push("sha256sum -c SHA256SUMS");
  lines.push(`diskrete-ctl check-release --manifest-file release-manifest.json --sig-file release-manifest.json.sig --artifact-file ${exampleVerifyFile}`);
  lines.push(`gh attestation verify ${exampleVerifyFile} --owner ${repoOwner}`);
  lines.push("```");
  lines.push("");
  lines.push("</details>");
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
