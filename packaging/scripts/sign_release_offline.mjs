#!/usr/bin/env node
// Zero-dependency offline Ed25519 release manifest signer and verifier for Diskrete.
//
// Emits detached `release-manifest.json.sig` (128 lowercase hex chars + LF)
// matching `bt-app::release_check` and `diskrete-ctl check-release`.
//
// Modes:
//   Sign (default):
//     node packaging/scripts/sign_release_offline.mjs \
//       --manifest <path> --key-file <path> \
//       [--out-sig <path>] [--expected-pubkey-hex <64-hex>] [--artifacts-dir <dir>]
//
//   Verify:
//     node packaging/scripts/sign_release_offline.mjs --verify \
//       --manifest <path> --sig <path> --pubkey-hex <64-hex> [--artifacts-dir <dir>]
//
//   Print derived public key:
//     node packaging/scripts/sign_release_offline.mjs --print-pubkey --key-file <path>

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const MAX_RELEASE_MANIFEST_BYTES = 256 * 1024;
const MAX_RELEASE_SIGNATURE_BYTES = 4 * 1024;
const MAX_KEY_FILE_BYTES = 8 * 1024;

// RFC 8410 ASN.1 DER prefixes for Ed25519 PKCS#8 v1 private seed and SPKI public key.
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function usage() {
  return [
    "Usage:",
    "  Sign (default):",
    "    node packaging/scripts/sign_release_offline.mjs \\",
    "      --manifest <path> --key-file <path> \\",
    "      [--out-sig <path>] [--expected-pubkey-hex <64-hex>] [--artifacts-dir <dir>]",
    "",
    "  Verify:",
    "    node packaging/scripts/sign_release_offline.mjs --verify \\",
    "      --manifest <path> --sig <path> --pubkey-hex <64-hex> [--artifacts-dir <dir>]",
    "",
    "  Print derived public key:",
    "    node packaging/scripts/sign_release_offline.mjs --print-pubkey --key-file <path>",
  ].join("\n");
}

function requireNext(argv, idx, flag) {
  if (idx >= argv.length) {
    throw new Error(`Missing value for ${flag}`);
  }
  return argv[idx];
}

function parseArgs(argv) {
  const opts = {
    mode: "sign",
    manifestPath: null,
    keyFile: null,
    outSigPath: null,
    sigPath: null,
    pubkeyHex: null,
    expectedPubkeyHex: null,
    artifactsDir: null,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case "-h":
      case "--help":
        opts.mode = "help";
        return opts;
      case "--verify":
        if (opts.mode === "print-pubkey") {
          throw new Error("--verify and --print-pubkey are mutually exclusive");
        }
        opts.mode = "verify";
        break;
      case "--print-pubkey":
        if (opts.mode === "verify") {
          throw new Error("--print-pubkey and --verify are mutually exclusive");
        }
        opts.mode = "print-pubkey";
        break;
      case "--manifest":
        opts.manifestPath = path.resolve(requireNext(argv, ++i, "--manifest"));
        break;
      case "--key-file":
        opts.keyFile = path.resolve(requireNext(argv, ++i, "--key-file"));
        break;
      case "--out-sig":
        opts.outSigPath = path.resolve(requireNext(argv, ++i, "--out-sig"));
        break;
      case "--sig":
        opts.sigPath = path.resolve(requireNext(argv, ++i, "--sig"));
        break;
      case "--pubkey-hex":
        opts.pubkeyHex = requireNext(argv, ++i, "--pubkey-hex");
        break;
      case "--expected-pubkey-hex":
        opts.expectedPubkeyHex = requireNext(argv, ++i, "--expected-pubkey-hex");
        break;
      case "--artifacts-dir":
        opts.artifactsDir = path.resolve(requireNext(argv, ++i, "--artifacts-dir"));
        break;
      case "--key-hex":
      case "--private-key":
        throw new Error(
          `Refusing '${arg}' on CLI argv: private signing keys must be read from --key-file <path>`
        );
      default:
        if (arg.startsWith("--key-hex=") || arg.startsWith("--private-key=")) {
          throw new Error(
            "Refusing private key material on CLI argv: private signing keys must be read from --key-file <path>"
          );
        }
        throw new Error(`Unknown argument '${arg}'`);
    }
  }

  return opts;
}

function hasControlChars(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isAsciiDigits(str) {
  return str.length > 0 && /^[0-9]+$/.test(str);
}

function isValidSemver(raw) {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (!trimmed || hasControlChars(trimmed)) return false;

  let versionAndPre = trimmed;
  const plusIdx = trimmed.indexOf("+");
  if (plusIdx !== -1) {
    versionAndPre = trimmed.slice(0, plusIdx);
    const build = trimmed.slice(plusIdx + 1);
    if (!build) return false;
    const buildParts = build.split(".");
    if (!buildParts.every((p) => /^[0-9A-Za-z-]+$/.test(p))) return false;
  }

  let core = versionAndPre;
  const dashIdx = versionAndPre.indexOf("-");
  if (dashIdx !== -1) {
    core = versionAndPre.slice(0, dashIdx);
    const pre = versionAndPre.slice(dashIdx + 1);
    if (!pre) return false;
    const preParts = pre.split(".");
    for (const part of preParts) {
      if (!/^[0-9A-Za-z-]+$/.test(part)) return false;
      if (isAsciiDigits(part) && part.length > 1 && part.startsWith("0")) {
        return false;
      }
    }
  }

  const coreParts = core.split(".");
  if (coreParts.length !== 3) return false;
  return coreParts.every(
    (part) => isAsciiDigits(part) && !(part.length > 1 && part.startsWith("0"))
  );
}

function isLeapYear(year) {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function validateUtcRfc3339(raw, fieldName) {
  if (typeof raw !== "string") {
    throw new Error(`Manifest '${fieldName}' must be a UTC RFC 3339 string`);
  }
  const s = raw.trim();
  if (s.length < 20 || !/^[\x20-\x7e]+$/.test(s)) {
    throw new Error(`Manifest '${fieldName}' must be UTC RFC 3339 (YYYY-MM-DDTHH:MM:SSZ)`);
  }
  const match =
    /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?[Zz]$/.exec(s);
  if (!match) {
    throw new Error(
      `Manifest '${fieldName}' ('${raw}') must be UTC RFC 3339 (YYYY-MM-DDTHH:MM:SSZ)`
    );
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (
    year < 1970 ||
    year > 9999 ||
    month < 1 ||
    month > 12 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    throw new Error(`Manifest '${fieldName}' contains out-of-range date/time fields`);
  }
  const monthDays = [
    31,
    isLeapYear(year) ? 29 : 28,
    31,
    30,
    31,
    30,
    31,
    31,
    30,
    31,
    30,
    31,
  ];
  if (day < 1 || day > monthDays[month - 1]) {
    throw new Error(`Manifest '${fieldName}' contains invalid calendar day`);
  }
}

function readBoundedFile(filePath, minBytes, maxBytes, label) {
  const st = fs.statSync(filePath);
  if (!st.isFile()) {
    throw new Error(`${label} path '${filePath}' is not a regular file`);
  }
  if (st.size < minBytes || st.size > maxBytes) {
    throw new Error(
      `${label} file '${filePath}' size ${st.size} outside ${minBytes}..=${maxBytes} bytes`
    );
  }
  const buf = fs.readFileSync(filePath);
  if (buf.length < minBytes || buf.length > maxBytes) {
    throw new Error(
      `${label} file '${filePath}' read size ${buf.length} outside ${minBytes}..=${maxBytes} bytes`
    );
  }
  return buf;
}

function validateManifestBytes(manifestBytes) {
  let manifest;
  try {
    manifest = JSON.parse(manifestBytes.toString("utf8"));
  } catch (err) {
    throw new Error(`Manifest JSON parse error: ${err.message}`);
  }
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("Manifest root must be a JSON object");
  }
  if (!isValidSemver(manifest.version)) {
    throw new Error(`Invalid manifest SemVer version '${manifest.version}'`);
  }
  if (typeof manifest.tag !== "string" || !manifest.tag.trim() || hasControlChars(manifest.tag)) {
    throw new Error("Manifest tag must be non-empty without control characters");
  }
  validateUtcRfc3339(manifest.published_at, "published_at");

  if (manifest.seq !== undefined && manifest.seq !== null) {
    if (!Number.isSafeInteger(manifest.seq) || manifest.seq < 1) {
      throw new Error("Manifest seq must be an integer >= 1");
    }
  }
  if (manifest.expires_at !== undefined && manifest.expires_at !== null) {
    validateUtcRfc3339(manifest.expires_at, "expires_at");
  }
  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) {
    throw new Error("Manifest must list at least one artifact");
  }

  const seenFilenames = new Set();
  for (const art of manifest.artifacts) {
    if (!art || typeof art !== "object" || Array.isArray(art)) {
      throw new Error("Manifest artifact entry must be an object");
    }
    if (
      typeof art.target !== "string" ||
      !art.target.trim() ||
      hasControlChars(art.target)
    ) {
      throw new Error("Artifact target must be non-empty without control characters");
    }
    if (
      typeof art.filename !== "string" ||
      !art.filename.trim() ||
      art.filename !== art.filename.trim() ||
      hasControlChars(art.filename) ||
      art.filename.includes("/") ||
      art.filename.includes("\\") ||
      art.filename.includes("..")
    ) {
      throw new Error(`Unsafe artifact filename '${art.filename}'`);
    }
    if (typeof art.sha256 !== "string" || !/^[0-9a-fA-F]{64}$/.test(art.sha256)) {
      throw new Error(`Invalid artifact SHA-256 digest '${art.sha256}'`);
    }
    if (!Number.isSafeInteger(art.size_bytes) || art.size_bytes < 0) {
      throw new Error(`Invalid artifact size_bytes for '${art.filename}'`);
    }
    if (seenFilenames.has(art.filename)) {
      throw new Error(`Duplicate artifact filename '${art.filename}'`);
    }
    seenFilenames.add(art.filename);
  }
  return manifest;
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

function verifyArtifactsInDir(manifest, artifactsDir) {
  const rootStat = fs.lstatSync(artifactsDir);
  if (!rootStat.isDirectory()) {
    throw new Error(`Artifacts directory '${artifactsDir}' is not a directory`);
  }
  const resolvedRoot = path.resolve(artifactsDir);
  for (const art of manifest.artifacts) {
    const candidate = path.resolve(resolvedRoot, art.filename);
    if (!candidate.startsWith(resolvedRoot + path.sep)) {
      throw new Error(`Artifact path escapes artifacts-dir: '${art.filename}'`);
    }
    if (!fs.existsSync(candidate)) {
      throw new Error(`Missing artifact file in '${artifactsDir}': '${art.filename}'`);
    }
    const lst = fs.lstatSync(candidate);
    if (!lst.isFile()) {
      throw new Error(`Artifact '${art.filename}' must be a regular file (symlinks rejected)`);
    }
    if (lst.size !== art.size_bytes) {
      throw new Error(
        `Artifact size mismatch for '${art.filename}': expected ${art.size_bytes} bytes, got ${lst.size} bytes`
      );
    }
    const actualSha = sha256FileHex(candidate);
    if (actualSha !== art.sha256.toLowerCase()) {
      throw new Error(
        `Artifact SHA-256 mismatch for '${art.filename}': expected ${art.sha256.toLowerCase()}, got ${actualSha}`
      );
    }
  }
}

function parsePubkeyHex(rawHex, label = "pubkey-hex") {
  if (typeof rawHex !== "string") {
    throw new Error(`Expected 64-character hex ${label}`);
  }
  const trimmed = rawHex.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    throw new Error(`${label} must be 64 hexadecimal characters`);
  }
  const pubBytes = Buffer.from(trimmed, "hex");
  if (pubBytes.every((b) => b === 0)) {
    throw new Error(`${label} cannot be all-zero`);
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, pubBytes]);
  const keyObj = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
  return {
    hex: trimmed.toLowerCase(),
    keyObj,
  };
}

function derivePubkeyFromPrivateKey(privKey) {
  const pubKey = crypto.createPublicKey(privKey);
  const spki = pubKey.export({ format: "der", type: "spki" });
  if (
    spki.length !== ED25519_SPKI_PREFIX.length + 32 ||
    !spki.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)
  ) {
    throw new Error("Derived Ed25519 SPKI public key has unexpected structure");
  }
  const rawPub = spki.subarray(ED25519_SPKI_PREFIX.length);
  if (rawPub.every((b) => b === 0)) {
    throw new Error("Derived Ed25519 public key cannot be all-zero");
  }
  return {
    pubKey,
    pubkeyHex: rawPub.toString("hex"),
  };
}

function loadOfflinePrivateKey(keyFile) {
  const st = fs.lstatSync(keyFile);
  if (!st.isFile()) {
    throw new Error(`Private key path '${keyFile}' must be a regular file (symlinks rejected)`);
  }
  if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
    throw new Error(
      `Private key file '${keyFile}' has overly permissive mode ${(st.mode & 0o777).toString(8)}; require owner-only (0600 or 0400)`
    );
  }
  if (st.size < 32 || st.size > MAX_KEY_FILE_BYTES) {
    throw new Error(
      `Private key file '${keyFile}' size ${st.size} outside 32..=${MAX_KEY_FILE_BYTES} bytes`
    );
  }

  const rawBuf = fs.readFileSync(keyFile);
  let seedBuf = null;
  let pkcs8Der = null;
  try {
    let privKey;
    const text = rawBuf.toString("utf8");
    if (text.includes("-----BEGIN PRIVATE KEY-----")) {
      privKey = crypto.createPrivateKey({ key: text.trim(), format: "pem" });
      if (privKey.asymmetricKeyType !== "ed25519") {
        throw new Error(
          `Expected Ed25519 PKCS#8 PEM key, got '${privKey.asymmetricKeyType ?? "unknown"}'`
        );
      }
    } else if (rawBuf.length === 32) {
      if (rawBuf.every((b) => b === 0)) {
        throw new Error("Ed25519 private key seed cannot be all-zero");
      }
      pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, rawBuf]);
      privKey = crypto.createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
    } else {
      const trimmed = text.trim();
      if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) {
        throw new Error(
          "Private key file must be PKCS#8 PEM, 64-character hex seed, or raw 32-byte seed"
        );
      }
      seedBuf = Buffer.from(trimmed, "hex");
      if (seedBuf.every((b) => b === 0)) {
        throw new Error("Ed25519 private key seed cannot be all-zero");
      }
      pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seedBuf]);
      privKey = crypto.createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
    }

    const { pubKey, pubkeyHex } = derivePubkeyFromPrivateKey(privKey);
    return { privKey, pubKey, pubkeyHex };
  } finally {
    rawBuf.fill(0);
    if (seedBuf) seedBuf.fill(0);
    if (pkcs8Der) pkcs8Der.fill(0);
  }
}

function parseSignatureBytes(raw) {
  if (raw.length === 64) {
    return raw;
  }
  const text = raw.toString("utf8").trim();
  if (text.length === 128) {
    if (!/^[0-9a-fA-F]{128}$/.test(text)) {
      throw new Error("Malformed 128-character hex Ed25519 signature");
    }
    return Buffer.from(text, "hex");
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new Error("Signature must be raw 64 bytes, 128-char hex, or standard base64");
  }
  const decoded = Buffer.from(text, "base64");
  if (decoded.length !== 64) {
    throw new Error(`Decoded base64 signature must be 64 bytes, got ${decoded.length}`);
  }
  return decoded;
}

function runPrintPubkey(opts) {
  if (!opts.keyFile) {
    throw new Error("--print-pubkey requires --key-file <path>");
  }
  const { pubkeyHex } = loadOfflinePrivateKey(opts.keyFile);
  process.stdout.write(`${pubkeyHex}\n`);
}

function runSign(opts) {
  if (!opts.manifestPath) {
    throw new Error("Missing required --manifest <path>");
  }
  if (!opts.keyFile) {
    throw new Error("Missing required --key-file <path>");
  }
  const outSigPath = opts.outSigPath ?? `${opts.manifestPath}.sig`;

  const manifestBytes = readBoundedFile(
    opts.manifestPath,
    1,
    MAX_RELEASE_MANIFEST_BYTES,
    "manifest"
  );
  const manifest = validateManifestBytes(manifestBytes);
  if (opts.artifactsDir) {
    verifyArtifactsInDir(manifest, opts.artifactsDir);
  }

  const { privKey, pubKey, pubkeyHex } = loadOfflinePrivateKey(opts.keyFile);
  if (opts.expectedPubkeyHex !== null) {
    const expected = parsePubkeyHex(opts.expectedPubkeyHex, "expected-pubkey-hex");
    if (expected.hex !== pubkeyHex) {
      throw new Error(
        `Signing key public key mismatch: expected ${expected.hex}, derived ${pubkeyHex}`
      );
    }
  }

  const sigBuf = crypto.sign(null, manifestBytes, privKey);
  if (sigBuf.length !== 64 || !crypto.verify(null, manifestBytes, pubKey, sigBuf)) {
    throw new Error("Internal signature self-verification failed");
  }

  fs.mkdirSync(path.dirname(outSigPath), { recursive: true });
  fs.writeFileSync(outSigPath, `${sigBuf.toString("hex")}\n`, "utf8");

  const manifestSha256 = crypto.createHash("sha256").update(manifestBytes).digest("hex");
  const extras = [];
  if (manifest.seq !== undefined && manifest.seq !== null) {
    extras.push(`seq=${manifest.seq}`);
  }
  if (manifest.expires_at !== undefined && manifest.expires_at !== null) {
    extras.push(`expires_at=${manifest.expires_at}`);
  }
  const extraText = extras.length > 0 ? ` ${extras.join(" ")}` : "";
  console.log(
    `SIGNED: version=${manifest.version} tag=${manifest.tag}${extraText} artifacts=${manifest.artifacts.length} manifest_sha256=${manifestSha256} pubkey_hex=${pubkeyHex} out_sig=${outSigPath}`
  );
}

function runVerify(opts) {
  if (!opts.manifestPath) {
    throw new Error("--verify requires --manifest <path>");
  }
  if (!opts.sigPath) {
    throw new Error("--verify requires --sig <path>");
  }
  if (opts.pubkeyHex === null) {
    throw new Error("--verify requires --pubkey-hex <64-hex>");
  }

  const manifestBytes = readBoundedFile(
    opts.manifestPath,
    1,
    MAX_RELEASE_MANIFEST_BYTES,
    "manifest"
  );
  const manifest = validateManifestBytes(manifestBytes);
  const rawSig = readBoundedFile(opts.sigPath, 1, MAX_RELEASE_SIGNATURE_BYTES, "signature");
  const sigBytes = parseSignatureBytes(rawSig);
  const { hex, keyObj } = parsePubkeyHex(opts.pubkeyHex, "pubkey-hex");

  if (!crypto.verify(null, manifestBytes, keyObj, sigBytes)) {
    throw new Error("Ed25519 manifest signature verification failed");
  }
  if (opts.artifactsDir) {
    verifyArtifactsInDir(manifest, opts.artifactsDir);
  }

  const manifestSha256 = crypto.createHash("sha256").update(manifestBytes).digest("hex");
  console.log(
    `VERIFIED: version=${manifest.version} tag=${manifest.tag} artifacts=${manifest.artifacts.length} manifest_sha256=${manifestSha256} pubkey_hex=${hex}`
  );
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  switch (opts.mode) {
    case "help":
      console.log(usage());
      return;
    case "print-pubkey":
      runPrintPubkey(opts);
      return;
    case "verify":
      runVerify(opts);
      return;
    case "sign":
      runSign(opts);
      return;
    default:
      throw new Error(`Unsupported mode '${opts.mode}'`);
  }
}

try {
  main();
} catch (err) {
  console.error(`ERROR: ${err.message}`);
  process.exit(1);
}
