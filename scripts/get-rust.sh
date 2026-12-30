#!/usr/bin/env bash
#
# Puts one exact Rust into $CARGO_HOME and $RUSTUP_HOME, on a Mac with Apple silicon, for
# build-mac.sh and ci-mac.sh: scripts/get-rust.sh VERSION [an option of rustup-init's]...
#
# Whatever Rust the Mac has itself is neither used nor changed.
set -euo pipefail
: "${1:?usage: $0 VERSION [OPTION]...}" "${CARGO_HOME:?}" "${RUSTUP_HOME:?}"
version=$1
shift

# rustup's installer, by its checksum. It gets Rust as GitHub's runners do.
rustup=1.29.4
sha256=217d1f3386b158fa54c14e234bf59b060abfb955d511e2603e94ace0467796f8
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsS --retry 3 --max-time 120 -o "$work/rustup-init" \
  "https://static.rust-lang.org/rustup/archive/$rustup/aarch64-apple-darwin/rustup-init"
echo "$sha256  $work/rustup-init" | shasum -a 256 -c -
chmod +x "$work/rustup-init"

# With -y it says "cannot install while Rust is installed" on a Mac that has one, and goes on.
"$work/rustup-init" -y -q --no-modify-path --profile minimal \
  --default-toolchain "$version" "$@"
