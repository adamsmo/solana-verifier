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
  cargo check --features bpf-entrypoint
}

build_host() {
  cargo build --release --features bpf-entrypoint
}

build_sbf() {
  PATH="$SBF_SHIMS:$PATH" cargo build-sbf --features bpf-entrypoint
}

link_sbf_fixture() {
  mkdir -p "$FIXTURE_DIR"
  ln -sf "../../target/deploy/${PROGRAM_SO}.so" "$FIXTURE_SO"
}

svm() {
  build_sbf
  link_sbf_fixture
  cargo test --features bpf-entrypoint --test svm_mollusk -- --ignored --nocapture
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
  verify)
    verify
    ;;
  clean-sbf-fixture)
    clean_sbf_fixture
    ;;
  *)
    cat >&2 <<'USAGE'
Usage: ./scripts/verify.sh [host|build-host|build-sbf|link-sbf-fixture|svm|verify|clean-sbf-fixture]

Default: verify
USAGE
    exit 2
    ;;
esac
