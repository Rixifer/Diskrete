#!/usr/bin/env bash
# Reproducible 24-hour multi-target libFuzzer campaign across all 17 workspace fuzzers.
#
# Usage:
#   ./tests/fuzz/run_24h_campaign.sh                  # Full 24h run (5082s x 17 targets)
#   FUZZ_TIME_PER_TARGET=30 ./tests/fuzz/run_24h_campaign.sh  # Custom time budget per target
#
# Keeps fuzz/corpus, fuzz/artifacts, and fuzz/target clean in the working tree by
# placing all build outputs, corpora, and crash artifacts under /tmp/bt-s13-fuzz*.

set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/bt-s13-fuzz}"

TIME_PER_TARGET="${1:-${FUZZ_TIME_PER_TARGET:-5082}}"
CORPUS_ROOT="${FUZZ_CORPUS_DIR:-/tmp/bt-s13-fuzz-corpus}"
ARTIFACT_ROOT="${FUZZ_ARTIFACT_DIR:-/tmp/bt-s13-fuzz-artifacts}"

TARGETS=(
    fuzz_bencode
    fuzz_metainfo
    fuzz_magnet
    fuzz_wire
    fuzz_mse
    fuzz_utp
    fuzz_dht
    fuzz_tracker
    fuzz_api
    fuzz_rss
    fuzz_layout
    fuzz_peer_driver
    fuzz_net_parsers
    fuzz_nat_lsd
    fuzz_scanner
    fuzz_disk_parts
    fuzz_misc_parsers
)

cd "$ROOT_DIR"

echo "=== Multi-Target cargo-fuzz Campaign ==="
echo "Root:            $ROOT_DIR"
echo "CargoTargetDir:  $CARGO_TARGET_DIR"
echo "Time/Target:     ${TIME_PER_TARGET}s (targets=${#TARGETS[@]})"
echo "CorpusRoot:      $CORPUS_ROOT"
echo "ArtifactRoot:    $ARTIFACT_ROOT"
echo ""

for target in "${TARGETS[@]}"; do
    cdir="$CORPUS_ROOT/$target"
    adir="$ARTIFACT_ROOT/$target"
    mkdir -p "$cdir" "$adir"
    echo ">>> Running $target (-max_total_time=${TIME_PER_TARGET}s)..."
    cargo +nightly fuzz run "$target" "$cdir" -- \
        -max_total_time="$TIME_PER_TARGET" \
        -artifact_prefix="$adir/"
    if [ -n "$(find "$adir" -maxdepth 1 -type f -print -quit)" ]; then
        echo "ERROR: crash/oom/timeout artifact detected for $target in $adir" >&2
        exit 1
    fi
done

echo "=== ALL ${#TARGETS[@]} FUZZ TARGETS COMPLETED WITH 0 CRASHES ==="
