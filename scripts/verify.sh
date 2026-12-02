#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROGRAM_SO="solana_pairing_check"
SBF_SO="$ROOT/target/deploy/${PROGRAM_SO}.so"
FIXTURE_DIR="$ROOT/tests/fixtures"
FIXTURE_SO="$FIXTURE_DIR/${PROGRAM_SO}.so"
SBF_SHIMS="$ROOT/tools/sbf-shims"

cd "$ROOT"

host() {
  cargo check --features sbf-entrypoint
}

build_host() {
  cargo build --release --features sbf-entrypoint
}

build_sbf() {
  PATH="$SBF_SHIMS:$PATH" cargo build-sbf --features sbf-entrypoint
}

link_sbf_fixture() {
  mkdir -p "$FIXTURE_DIR"
  ln -sf "../../target/deploy/${PROGRAM_SO}.so" "$FIXTURE_SO"
}

svm() {
  build_sbf
  link_sbf_fixture
  cargo test --features sbf-entrypoint --test svm_mollusk -- --ignored --nocapture --skip bench_
}

# CU benchmarks live behind the cu-bench feature and their own fixture build so
# they never mix into the regular svm run.
bench() {
  PATH="$SBF_SHIMS:$PATH" cargo build-sbf --features sbf-entrypoint,cu-bench
  link_sbf_fixture
  cargo test --features sbf-entrypoint --test svm_mollusk bench_ -- --ignored --nocapture
}

verify() {
  host
  build_host
  svm
}

clean_sbf_fixture() {
  rm -f "$FIXTURE_SO"
}

case "${1:-verify}" in
  host)
    host
    ;;
  build-host)
    build_host
    ;;
  build-sbf)
    build_sbf
    ;;
  link-sbf-fixture)
    link_sbf_fixture
    ;;
  svm)
    svm
    ;;
  bench)
    bench
    ;;
  verify)
    verify
    ;;
  clean-sbf-fixture)
    clean_sbf_fixture
    ;;
  *)
    cat >&2 <<'USAGE'
Usage: ./scripts/verify.sh [host|build-host|build-sbf|link-sbf-fixture|svm|bench|verify|clean-sbf-fixture]

Default: verify

bench: builds the fixture with the cu-bench feature and runs the CU benchmarks
       (kept out of `svm`/`verify`; the next `svm` run restores the production fixture)
USAGE
    exit 2
    ;;
esac
