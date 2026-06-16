#!/usr/bin/env bash
#
# Build and run the decoder fuzz harness for a fixed duration.
#
# Usage:
#   scripts/fuzz_decoder.sh [seconds]
#
# Default is 60 seconds. Exit code 77 means libFuzzer found a crashing
# input — the offending bytes are dumped into the corpus dir for the
# operator to triage. Any other non-zero exit is a build failure.
#
# Requires clang (libFuzzer integration is clang-only).

set -euo pipefail

DURATION=${1:-60}
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BUILD_DIR="$ROOT/build-fuzz"
CORPUS_DIR="$ROOT/tests/fuzz/corpus"

mkdir -p "$CORPUS_DIR"

echo ">>> configuring fuzz build at $BUILD_DIR"
CC=clang CXX=clang++ cmake -S "$ROOT" -B "$BUILD_DIR" \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DFLOWSENTINEL_BUILD_FUZZERS=ON

echo ">>> building fuzz_decoder"
cmake --build "$BUILD_DIR" --target fuzz_decoder

echo ">>> running for ${DURATION}s with corpus $CORPUS_DIR"
"$BUILD_DIR/tests/fuzz/fuzz_decoder" \
    "$CORPUS_DIR" \
    -max_total_time="$DURATION" \
    -print_final_stats=1
