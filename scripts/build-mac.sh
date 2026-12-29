#!/usr/bin/env bash
#
# Builds, tests and packs a release's two Mac archives on a Mac of ours:
# scripts/build-mac.sh OUT, for release-mac.yml.
#
# This Mac does other work too, so nothing of its own goes into the build: HEAD is cloned to a
# new folder, with a new Rust and new crates (Cargo.lock has their checksums), and all of it is
# removed again. Nothing of this Mac comes out either: no path and no user name.
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "usage: $0 OUT" >&2
  exit 2
fi
mkdir -p "$1"
out=$(cd "$1" && pwd)
repo=$(cd "$(dirname "$0")/.." && pwd)
rust=$(sed -n 's/^  RUST_TOOLCHAIN: "\(.*\)"$/\1/p' "$repo/.github/workflows/release.yml")
bare=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$repo/Cargo.toml" | head -n 1)

# What is published ran on its platform first, and the Intel binary needs Rosetta for that.
if ! arch -x86_64 /usr/bin/true 2>/dev/null; then
  echo "This Mac has no Rosetta, so it can't run the Intel binary: softwareupdate --install-rosetta" >&2
  exit 1
fi

work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
trap 'rm -rf "$work"' EXIT
mkdir "$work/home"

# rustup's installer, by its checksum. It gets Rust as GitHub's runners do.
rustup=1.29.4
sha256=217d1f3386b158fa54c14e234bf59b060abfb955d511e2603e94ace0467796f8
curl -fsS --max-time 120 -o "$work/rustup-init" \
  "https://static.rust-lang.org/rustup/archive/$rustup/aarch64-apple-darwin/rustup-init"
echo "$sha256  $work/rustup-init" | shasum -a 256 -c -
chmod +x "$work/rustup-init"

git clone -q "$repo" "$work/src"
commit=$(git -C "$repo" rev-parse HEAD)
git -C "$work/src" checkout -q --detach "$commit"
cd "$work/src"

# From an empty environment: a RUSTFLAGS or a token of this Mac's is no part of a release.
clean() {
  env -i HOME="$work/home" TMPDIR="$work" LANG=en_US.UTF-8 \
    PATH="$work/cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    CARGO_HOME="$work/cargo" RUSTUP_HOME="$work/rustup" CARGO_TERM_COLOR=never \
    RUSTFLAGS="--remap-path-prefix=$work=/kist" CFLAGS="-ffile-prefix-map=$work=/kist" "$@"
}
clean "$work/rustup-init" -y -q --no-modify-path --profile minimal --default-toolchain "$rust" \
  --target aarch64-apple-darwin --target x86_64-apple-darwin
clean rustc --version

pack() {
  local target=$1 arch=$2 machine=$3 macos=$4
  local bin="target/$target/release/kist" archive="$out/kist_${bare}_darwin_$arch.tar.gz"
  # The oldest macOS it starts on: Rust's own default, said so that the C in it agrees.
  clean MACOSX_DEPLOYMENT_TARGET="$macos" cargo build --release --locked -p kist-cli --target "$target"
  lipo "$bin" -verify_arch "$machine"
  # The linker signs for Apple silicon, which runs nothing unsigned. Intel Macs don't ask for it.
  if [ "$arch" = arm64 ]; then codesign --verify --strict "$bin"; fi
  if grep -aqF -e "$work" -e "/Users/" "$bin"; then
    echo "::error::the $arch binary has a path of this Mac in it" >&2
    exit 1
  fi

  local files="$work/$arch"
  mkdir "$files"
  cp "$bin" LICENSE-APACHE LICENSE-MIT README.md "$files/"
  # Dated as the commit, so that building it again makes the same archive.
  TZ=UTC0 touch -d "$(date -u -r "$(git log -1 --format=%ct)" +%Y-%m-%dT%H:%M:%SZ)" "$files"/*
  COPYFILE_DISABLE=1 tar -czf "$archive" --options 'gzip:!timestamp' \
    --no-xattrs --uid 0 --gid 0 --uname root --gname wheel \
    -C "$files" kist LICENSE-APACHE LICENSE-MIT README.md

  # Unpacked, it runs, prints what this release is, and its help names kist.
  local unpacked="$work/unpacked-$arch" want got
  mkdir "$unpacked"
  tar -xzf "$archive" -C "$unpacked"
  want="kist $bare (${commit:0:7})"
  got=$(clean "$unpacked/kist" --version)
  if [ "$got" != "$want" ]; then
    echo "::error::the $arch binary says \"$got\", and this release is \"$want\"" >&2
    exit 1
  fi
  case "$(clean "$unpacked/kist" --help)" in
    *"Usage: kist "*) ;;
    *) echo "::error::kist --help doesn't name kist in its usage" >&2; exit 1 ;;
  esac
  echo "==> $archive: $got, for macOS $macos and later, ran on $(uname -srm)"
}
pack aarch64-apple-darwin arm64 arm64 11.0
pack x86_64-apple-darwin amd64 x86_64 10.12
