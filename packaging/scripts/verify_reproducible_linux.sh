#!/usr/bin/env bash
set -euo pipefail

# Verify byte-for-byte reproducible Linux release builds of `diskreted` and
# `diskrete-ctl` across two distinct checkout/build paths under the same
# `SOURCE_DATE_EPOCH`.

usage() {
  cat <<'EOF'
Usage: verify_reproducible_linux.sh [OPTIONS]

Build `diskreted` and `diskrete-ctl` in isolated, path-remapped checkouts and
verify byte-for-byte identical SHA-256 outputs.

Options:
  --repo <dir>                Repository root (default: two levels above script)
  --target <triple>           Rust target triple (default: x86_64-unknown-linux-gnu)
  --source-date-epoch <secs>  Deterministic timestamp (default: $SOURCE_DATE_EPOCH or HEAD %ct)
  --existing-bin-dir <dir>    Compare prebuilt binaries in <dir> against a fresh second path
  --work-root <dir>           Parent temp directory for isolated builds
  --working-tree              Copy working-tree Rust files instead of `git archive HEAD`
  --keep-workdir              Preserve temporary build directories after exit
  -h, --help                  Show this help message and exit
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

REPO_ROOT="${DEFAULT_REPO_ROOT}"
TARGET="x86_64-unknown-linux-gnu"
EPOCH="${SOURCE_DATE_EPOCH:-}"
EXISTING_BIN_DIR=""
WORK_ROOT="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
USE_WORKING_TREE=0
KEEP_WORKDIR=0

require_arg() {
  local flag="$1"
  local remaining="$2"
  if [[ "${remaining}" -lt 2 ]]; then
    echo "ERROR: ${flag} requires a value." >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      require_arg "$1" "$#"
      REPO_ROOT="$2"
      shift 2
      ;;
    --target)
      require_arg "$1" "$#"
      TARGET="$2"
      shift 2
      ;;
    --source-date-epoch)
      require_arg "$1" "$#"
      EPOCH="$2"
      shift 2
      ;;
    --existing-bin-dir)
      require_arg "$1" "$#"
      EXISTING_BIN_DIR="$2"
      shift 2
      ;;
    --work-root)
      require_arg "$1" "$#"
      WORK_ROOT="$2"
      shift 2
      ;;
    --working-tree)
      USE_WORKING_TREE=1
      shift
      ;;
    --keep-workdir)
      KEEP_WORKDIR=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'." >&2
      usage >&2
      exit 2
      ;;
  esac
done

for tool in cargo sha256sum tar mktemp cmp awk stat; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: required tool '${tool}' not found in PATH." >&2
    exit 1
  fi
done

if [[ ! "${TARGET}" =~ ^[a-zA-Z0-9_.-]+$ ]]; then
  echo "ERROR: invalid Rust target triple '${TARGET}'." >&2
  exit 2
fi

if [[ ! -d "${REPO_ROOT}" ]]; then
  echo "ERROR: repository directory '${REPO_ROOT}' does not exist." >&2
  exit 1
fi
REPO_ROOT="$(cd "${REPO_ROOT}" && pwd)"

if [[ ! -f "${REPO_ROOT}/Cargo.toml" || ! -f "${REPO_ROOT}/Cargo.lock" ]]; then
  echo "ERROR: '${REPO_ROOT}' must contain Cargo.toml and Cargo.lock." >&2
  exit 1
fi

if [[ -z "${EPOCH}" ]]; then
  if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    EPOCH="$(git -C "${REPO_ROOT}" log -1 --format=%ct)"
  else
    echo "ERROR: --source-date-epoch or SOURCE_DATE_EPOCH is required outside a git checkout." >&2
    exit 2
  fi
fi

if [[ ! "${EPOCH}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: SOURCE_DATE_EPOCH must be a non-negative integer, got '${EPOCH}'." >&2
  exit 2
fi

if [[ ! -d "${WORK_ROOT}" ]]; then
  echo "ERROR: work root '${WORK_ROOT}' does not exist." >&2
  exit 1
fi
WORK_ROOT="$(cd "${WORK_ROOT}" && pwd)"
WORK_DIR="$(mktemp -d "${WORK_ROOT}/diskrete-repro-XXXXXX")"

cleanup() {
  if [[ "${KEEP_WORKDIR}" -eq 0 && -n "${WORK_DIR:-}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

export_clean_source() {
  local dest_dir="$1"
  mkdir -p "${dest_dir}"
  if [[ "${USE_WORKING_TREE}" -eq 0 ]] && command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -C "${REPO_ROOT}" archive --format=tar HEAD | tar -xf - -C "${dest_dir}"
  else
    local copy_items=("Cargo.toml" "Cargo.lock" "crates")
    if [[ -f "${REPO_ROOT}/rust-toolchain.toml" ]]; then
      copy_items+=("rust-toolchain.toml")
    fi
    tar -C "${REPO_ROOT}" --exclude=".git" --exclude="target" -cf - "${copy_items[@]}" | tar -xf - -C "${dest_dir}"
  fi
}

build_in_checkout() {
  local src_dir="$1"
  local cargo_home_dir="${CARGO_HOME:-${HOME}/.cargo}"
  (
    cd "${src_dir}"
    export SOURCE_DATE_EPOCH="${EPOCH}"
    export CARGO_INCREMENTAL=0
    export CARGO_TARGET_DIR="${src_dir}/target"
    export LC_ALL=C
    export TZ=UTC
    export ZERO_AR_DATE=1
    export RUSTFLAGS="--remap-path-prefix=${src_dir}=/src --remap-path-prefix=${cargo_home_dir}=/cargo"
    export CFLAGS="-ffile-prefix-map=${src_dir}=/src -ffile-prefix-map=${cargo_home_dir}=/cargo"
    if [[ "${TARGET}" == "aarch64-unknown-linux-gnu" ]]; then
      export CC_aarch64_unknown_linux_gnu="${CC_aarch64_unknown_linux_gnu:-aarch64-linux-gnu-gcc}"
      export AR_aarch64_unknown_linux_gnu="${AR_aarch64_unknown_linux_gnu:-aarch64-linux-gnu-ar}"
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-aarch64-linux-gnu-gcc}"
    fi
    if [[ -n "${DISKRETE_PINNED_RELEASE_PUBKEY_HEX:-}" ]]; then
      export DISKRETE_PINNED_RELEASE_PUBKEY_HEX
    fi
    cargo build --locked --offline --release --target "${TARGET}" -p bt-app --bins
  )
}

CHECKOUT_B="${WORK_DIR}/distinct-path-beta/nested/source-tree"
BIN_DIR_A=""
BIN_DIR_B="${CHECKOUT_B}/target/${TARGET}/release"

if [[ -n "${EXISTING_BIN_DIR}" ]]; then
  if [[ ! -d "${EXISTING_BIN_DIR}" ]]; then
    echo "ERROR: --existing-bin-dir '${EXISTING_BIN_DIR}' does not exist." >&2
    exit 1
  fi
  EXISTING_BIN_DIR="$(cd "${EXISTING_BIN_DIR}" && pwd -P)"
  for bin in diskreted diskrete-ctl; do
    if [[ ! -f "${EXISTING_BIN_DIR}/${bin}" ]]; then
      echo "ERROR: expected regular binary '${EXISTING_BIN_DIR}/${bin}'." >&2
      exit 1
    fi
  done
  if [[ "${EXISTING_BIN_DIR}" == "${BIN_DIR_B}"* || "${BIN_DIR_B}" == "${EXISTING_BIN_DIR}"* ]]; then
    echo "ERROR: existing binary directory must be distinct from '${CHECKOUT_B}'." >&2
    exit 1
  fi
  BIN_DIR_A="${EXISTING_BIN_DIR}"
  echo "Reproducible build verification (reference dir vs fresh checkout, target=${TARGET}, SOURCE_DATE_EPOCH=${EPOCH})"
  echo "  Reference binaries: ${BIN_DIR_A}"
  echo "  Build B checkout:   ${CHECKOUT_B}"
  export_clean_source "${CHECKOUT_B}"
  build_in_checkout "${CHECKOUT_B}"
else
  CHECKOUT_A="${WORK_DIR}/path-alpha/src"
  BIN_DIR_A="${CHECKOUT_A}/target/${TARGET}/release"
  echo "Reproducible build verification (two isolated checkouts, target=${TARGET}, SOURCE_DATE_EPOCH=${EPOCH})"
  echo "  Build A checkout: ${CHECKOUT_A}"
  echo "  Build B checkout: ${CHECKOUT_B}"
  export_clean_source "${CHECKOUT_A}"
  build_in_checkout "${CHECKOUT_A}"
  export_clean_source "${CHECKOUT_B}"
  build_in_checkout "${CHECKOUT_B}"
fi

mismatch=0
verified_summary=""

for bin in diskreted diskrete-ctl; do
  file_a="${BIN_DIR_A}/${bin}"
  file_b="${BIN_DIR_B}/${bin}"

  if [[ ! -f "${file_a}" || ! -f "${file_b}" ]]; then
    echo "ERROR: missing output binary '${bin}' (A=${file_a}, B=${file_b})." >&2
    mismatch=1
    continue
  fi

  size_a="$(stat -c%s "${file_a}")"
  size_b="$(stat -c%s "${file_b}")"
  sha_a="$(sha256sum "${file_a}" | awk '{print $1}')"
  sha_b="$(sha256sum "${file_b}" | awk '{print $1}')"

  echo "  ${bin} [A]: ${sha_a} (${size_a} bytes) ${file_a}"
  echo "  ${bin} [B]: ${sha_b} (${size_b} bytes) ${file_b}"

  if [[ "${sha_a}" != "${sha_b}" ]] || ! cmp -s "${file_a}" "${file_b}"; then
    echo "ERROR: reproducible build mismatch for '${bin}'!" >&2
    echo "  A: ${file_a} (${size_a} bytes, sha256=${sha_a})" >&2
    echo "  B: ${file_b} (${size_b} bytes, sha256=${sha_b})" >&2
    mismatch=1
  else
    verified_summary="${verified_summary} ${bin}=${sha_a}"
  fi
done

if [[ "${mismatch}" -ne 0 ]]; then
  echo "ERROR: Linux reproducible build verification FAILED for target '${TARGET}'." >&2
  exit 1
fi

echo "REPRODUCIBLE BUILD VERIFIED (${TARGET}, SOURCE_DATE_EPOCH=${EPOCH}):${verified_summary}"
