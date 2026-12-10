# Release Signing & Reproducible Verification

Diskrete releases are signed with detached Ed25519 signatures over `release-manifest.json` and checked against SHA-256 artifact digests. Startup performs zero automatic update checks or telemetry requests; the same pinned root key, manifest schema, and anti-rollback checks back both `diskrete-ctl check-release` and the opt-in daemon/desktop updater (`[updates]`, off by default).

---

## 1. Trust Model & Fail-Closed Invariants

### Compile-Time Root Key Slot (`DISKRETE_PINNED_RELEASE_PUBKEY_HEX`)

Release binaries embed the 64-character hexadecimal Ed25519 verifying key via `option_env!("DISKRETE_PINNED_RELEASE_PUBKEY_HEX")` in `crates/bt-app/src/release_check.rs`. When `DISKRETE_PINNED_RELEASE_PUBKEY_HEX` is unset, empty, or all-zero, `diskrete-ctl check-release` (without `--pubkey-hex`) and the opt-in updater fail closed with `PinnedRootKeyUnconfigured`.

### Strict Ed25519 Verification

`bt_app::release_check` verifies exact raw `release-manifest.json` bytes with `ed25519_dalek::VerifyingKey::verify_strict`. Any whitespace change, field reordering, or trailing edit after signing invalidates the signature.

### Anti-Downgrade & Anti-Rollback Protection

Candidate `version` values are parsed as strict SemVer 2.0.0 and compared against `--current-version` (defaulting to `CARGO_PKG_VERSION`). Downgrades fail unless `--allow-downgrade` is passed. Optional `seq` (monotonic integer `>= 1`, checked against `--min-seq` or persisted `min_seq` in SQLite `app_meta`) and `expires_at` (UTC RFC 3339 timestamp) guard against replay of older signed manifests.

### Compartment-Routed Remote Fetch

When `diskrete-ctl check-release --manifest-url <https://...>` runs, an explicit network compartment (`--compartment-mode`, `--vpn-interface`, or `--socks5-endpoint`) is required. Plaintext HTTP, HTTP redirect downgrades, IDNA/punycode hosts, embedded URL credentials, and SSRF targets are rejected, and payload sizes are bounded (`256 KiB` manifest, `4 KiB` signature).

---

## 2. Manifest & Signature Format

`release-manifest.json` (max `262,144` bytes / `256 KiB`):

```json
{
  "version": "0.3.1",
  "tag": "v0.3.1",
  "published_at": "2026-12-10T00:00:00Z",
  "seq": 4,
  "expires_at": "2027-06-10T00:00:00Z",
  "artifacts": [
    {
      "target": "x86_64-unknown-linux-gnu",
      "filename": "diskrete-v0.3.1-x86_64-unknown-linux-gnu.tar.gz",
      "sha256": "<64-hex>",
      "size_bytes": 12345678
    }
  ]
}
```

- `seq` and `expires_at` are optional; if present, `seq` must be `>= 1` and `expires_at` must be UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
- `artifacts` must be non-empty, with unique path-safe filenames (no `/`, `\`, `..`, leading/trailing whitespace, or control characters), 64-hex SHA-256 digests, and exact `size_bytes`.
- `release-manifest.json.sig` (max `4,096` bytes / `4 KiB`): the canonical format written by `packaging/scripts/sign_release_offline.mjs` is the 128-character lowercase hex Ed25519 signature followed by a single LF (`\n`). `bt_app::release_check` also accepts raw 64-byte binary or standard base64 signatures.

---

## 3. Air-Gapped Key Generation & Storage

Generate the root signing key on an offline, single-user machine and never commit private keys or pass them in CI logs or CLI arguments.

```bash
umask 077
mkdir -p ~/.diskrete-release-keys
openssl genpkey -algorithm ED25519 -out ~/.diskrete-release-keys/release-root.pem
chmod 0400 ~/.diskrete-release-keys/release-root.pem

# Derive the 64-character hex Ed25519 verifying key for GitHub repository variable
# `RELEASE_SIGNING_PUBLIC_KEY_HEX` and `DISKRETE_PINNED_RELEASE_PUBKEY_HEX`:
node packaging/scripts/sign_release_offline.mjs \
  --print-pubkey \
  --key-file ~/.diskrete-release-keys/release-root.pem
```

Configure GitHub repository variables (Settings -> Secrets and variables -> Actions -> Variables):

- `RELEASE_SIGNING_PUBLIC_KEY_HEX`: 64-hex output from `--print-pubkey`.
- `RELEASE_SIGNING_MODE`: set to `offline` so tagged builds run in two-stage offline-signed mode instead of reading a CI private key secret.

Keep an encrypted backup of `release-root.pem` in cold storage. `packaging/scripts/sign_release_offline.mjs` enforces owner-only permissions (`0600` or `0400` on Unix) and rejects `--key-hex` or `--private-key` CLI flags so secrets stay out of shell history and process listings.

---

## 4. Two-Stage Offline Signing Ceremony

The release workflow (`.github/workflows/release.yml`) supports three modes:

- `offline-stage`: Builds all targets, runs Linux reproducible build verification, generates `sbom-rust.spdx.json`, `sbom-ui.spdx.json` (uploaded separately as workflow artifacts `sbom-spdx-<tag>` and under `sbom/` in the staged bundle), `SHA256SUMS`, and `release-manifest.json`, and uploads the unsigned bundle (`release-unsigned-<tag>`) without publishing a GitHub Release.
- `offline-publish`: Downloads the staged bundle from `stage_run_id`, attaches the offline-generated signature, verifies both `sign_release_offline.mjs --verify` and `diskrete-ctl check-release`, creates SLSA build provenance attestations, and publishes the GitHub Release.
- `ci-secret`: Single-pass signing when `RELEASE_SIGNING_PRIVATE_KEY_HEX` is stored in GitHub Actions Secrets.

### Step-by-Step Ceremony

1. Stage the release on GitHub Actions by pushing a `vX.Y.Z` tag with `vars.RELEASE_SIGNING_MODE=offline`, or running `workflow_dispatch` with `mode=offline-stage`, `tag=vX.Y.Z`, and optional `manifest_seq` / `manifest_expires_at`. Record the workflow Run ID (`<STAGE_RUN_ID>`).
2. Download the staged `release-unsigned-<tag>` artifact into a clean inspection directory and verify SBOMs and `SHA256SUMS` before signing:

   ```bash
   mkdir -p ~/diskrete-stage && cd ~/diskrete-stage
   # Extract release-unsigned-vX.Y.Z.zip into ./ (contains assets/ and sbom/)
   node /path/to/repo/packaging/scripts/generate_sbom_and_checksums.mjs \
     --verify \
     --artifacts-dir ./assets \
     --out-dir ./sbom
   ```

3. Transfer `./` to the air-gapped signing host and sign offline:

   ```bash
   node /path/to/repo/packaging/scripts/sign_release_offline.mjs \
     --manifest ./assets/release-manifest.json \
     --key-file ~/.diskrete-release-keys/release-root.pem \
     --artifacts-dir ./assets \
     --expected-pubkey-hex "<64-HEX-PINNED-PUBKEY>" \
     --out-sig ./assets/release-manifest.json.sig
   ```

   This checks manifest bounds and schema, verifies every artifact's size and SHA-256 digest on disk, verifies the private key derives `<64-HEX-PINNED-PUBKEY>`, signs the exact raw manifest bytes, self-verifies the signature, and writes `release-manifest.json.sig`.

4. Cross-verify with `diskrete-ctl check-release`:

   ```bash
   ./diskrete-ctl check-release \
     --manifest-file ./assets/release-manifest.json \
     --sig-file ./assets/release-manifest.json.sig \
     --pubkey-hex "<64-HEX-PINNED-PUBKEY>" \
     --artifact-file ./assets/diskrete-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz \
     --current-version "0.0.0"
   ```

5. Trigger `.github/workflows/release.yml` via `workflow_dispatch` with `mode: offline-publish`, `tag: vX.Y.Z`, `stage_run_id: <STAGE_RUN_ID>`, and `offline_signature_hex` set to the 128-character hex string from `release-manifest.json.sig`. `publish-offline-signed` fails closed unless `SHA256SUMS`, both SPDX SBOMs, `sign_release_offline.mjs --verify`, and `diskrete-ctl check-release` all succeed.

---

## 5. Independent Reproducible Linux Build Verification

During every Linux release build (`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`), CI runs `packaging/scripts/verify_reproducible_linux.sh` to build `diskreted` and `diskrete-ctl` in a second isolated checkout path under the same `SOURCE_DATE_EPOCH`, `CARGO_INCREMENTAL=0`, `LC_ALL=C`, `TZ=UTC`, `ZERO_AR_DATE=1`, `--remap-path-prefix`, and `-ffile-prefix-map` flags, failing on any byte or SHA-256 mismatch.

Rebuilders can run the same two-path proof locally (offline after `cargo fetch --locked`):

```bash
export DISKRETE_PINNED_RELEASE_PUBKEY_HEX="<64-HEX-PINNED-PUBKEY>"
bash packaging/scripts/verify_reproducible_linux.sh \
  --target x86_64-unknown-linux-gnu \
  --source-date-epoch "$(git log -1 --format=%ct)"
```

---

## 6. End-User Verification Commands

Verify downloaded release files offline using the pinned key compiled into `diskrete-ctl` (or pass `--pubkey-hex` explicitly):

```bash
sha256sum -c SHA256SUMS

diskrete-ctl check-release \
  --manifest-file release-manifest.json \
  --sig-file release-manifest.json.sig \
  --artifact-file diskrete-v0.3.1-x86_64-unknown-linux-gnu.tar.gz
```

Or verify over an explicit network compartment (`vpn_interface` or `socks5_proxy`):

```bash
diskrete-ctl check-release \
  --compartment-mode vpn_interface \
  --vpn-interface wg0 \
  --manifest-url https://github.com/Rixifer/Diskrete/releases/download/v0.3.1/release-manifest.json \
  --sig-url https://github.com/Rixifer/Diskrete/releases/download/v0.3.1/release-manifest.json.sig \
  --artifact-file diskrete-v0.3.1-x86_64-unknown-linux-gnu.tar.gz
```

---

## 7. Key Rotation & Compromise Response

1. Generate a new offline Ed25519 key pair in cold storage (`openssl genpkey -algorithm ED25519 ...`) and record its 64-hex public key via `--print-pubkey`.
2. Publish a security advisory documenting the key transition fingerprint, update `RELEASE_SIGNING_PUBLIC_KEY_HEX` in repository variables, and tag the next release so compiled binaries pin the new root key.
3. For a suspected key compromise, delete any compromised GitHub secret (if `ci-secret` was ever used), rotate `RELEASE_SIGNING_PUBLIC_KEY_HEX` immediately, increment `manifest_seq` above any compromised manifest, set a short `expires_at` on new manifests, and advise users to pass `--min-seq` and the new `--pubkey-hex` until updated binaries are installed.
