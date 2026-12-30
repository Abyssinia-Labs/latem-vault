#!/usr/bin/env bash
#
# scripts/ci.sh macos with the Rust that ci.yml pins, for ci-mac.yml on a Mac of ours.
#
# A newer Rust has other lints, and Homebrew moves a Mac's by itself. So the Rust and the crates
# are new ones in a temporary folder, removed again at the end, and the Mac needs none.
set -euo pipefail
cd "$(dirname "$0")/.."
rust=$(sed -n 's/^  RUST_TOOLCHAIN: "\(.*\)"$/\1/p' .github/workflows/ci.yml)

work=$(mktemp -d)
# Without the symlink in /var, which a crate's path to its own files doesn't survive.
work=$(cd "$work" && pwd -P)
trap 'rm -rf "$work"' EXIT
# In front of the Mac's own, whose cargo fmt and cargo clippy would be of another Rust.
export CARGO_HOME="$work/cargo" RUSTUP_HOME="$work/rustup" PATH="$work/cargo/bin:$PATH"
unset RUSTUP_TOOLCHAIN
scripts/get-rust.sh "$rust" --component clippy --component rustfmt

here=$(rustc --version | cut -d' ' -f2)
if [ "$here" != "$rust" ]; then
  echo "::error::this would check with Rust $here, and ci.yml pins \"$rust\"" >&2
  exit 1
fi
scripts/ci.sh macos
