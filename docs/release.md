# Cutting a release

The pipeline is [`.github/workflows/release.yml`](../.github/workflows/release.yml). This is the part a person does.

## What a release is

```
kist_<version>_<os>_<arch>.tar.gz      the binary at the archive root, the licences and the README
kist_<version>_checksums.txt           the sha256 of each archive
kist_<version>_checksums.txt.minisig   a minisign signature over the checksums
```

`<version>` has no leading `v`; the tag does. The platforms are `darwin/arm64`, `darwin/amd64`, `linux/amd64` and `linux/arm64`. The Linux binaries are static (musl), so they run on any distribution.

The Homebrew tap's `bin/bump-kist` ([Abyssinia-Labs/homebrew-tap](https://github.com/Abyssinia-Labs/homebrew-tap)) looks for exactly these names, so changing one means changing it there in the same release. 0.9.0 is the first release under these names: until the tap's script, formula and key copy are renamed to match (OV-19), it still looks for 0.8.0's `pinkvault_` names and a `pinkvault <tag>` trusted comment, so tag 0.9.0 only after that change. The archives carry `kist` alone; the tap links 0.8's names, `pinkvault` and `pink`, to it for one release.

One signature covers all four archives: it is over the checksums file, whose lines name each archive with its version. Its trusted comment is `kist <tag>`, and the tap refuses a manifest whose comment names another release.

## The signing key

Releases are signed by key **`3AE5705FBEDAB5B2`**, generated on 2026-11-17 for Kist alone (latem's releases have their own key). Its public half is [`kist.pub`](../kist.pub) here, and a copy of it is `kist.pub` in the tap. The secret half and its password are the `MINISIGN_SECRET_KEY` and `MINISIGN_PASSWORD` secrets on this repository's `release` environment, which only a `v*` tag can use. The maintainer keeps a copy of both outside any repository.

To rotate it, on a machine you trust:

```sh
minisign -G -p kist.pub -s kist.key       # asks for a password
gh secret set MINISIGN_SECRET_KEY --env release -R Abyssinia-Labs/latem-vault < kist.key
gh secret set MINISIGN_PASSWORD --env release -R Abyssinia-Labs/latem-vault   # the password
```

Commit the new `kist.pub` here, and the same file in the tap, before the first release it signs: the `sign` job verifies against the committed key, and the tap verifies against its copy. **Never commit `kist.key`.** `.gitignore` covers `*.key`.

## Cutting one

1. On a branch, set the version in `Cargo.toml` (README, versions) and write `docs/release-notes/v<version>.md`: what changed, and what someone on the previous version has to do about it. The release fails without it.
2. Check it on a Mac with `scripts/ci.sh macos`, open the pull request, and merge it once its checks pass.
3. Tag the merge on `main` and push the tag:

   ```sh
   git switch main && git pull
   git tag -a v0.6.0 -m "v0.6.0"
   git push origin v0.6.0
   ```

Then the workflow, each job gating the next:

| Job | What it does |
|---|---|
| `version` | Refuses a tag that isn't `vMAJOR.MINOR.PATCH`, isn't the version in `Cargo.toml`, or isn't on `main` |
| `checks` | All of [`ci.yml`](../.github/workflows/ci.yml), on Linux and macOS, against the tagged tree. The Mac is [one of ours](#our-mac) when it answers |
| `our-mac` | Takes the two Mac archives from [our Mac](#our-mac), if it built them, and checks them against their sha256 |
| `build`, `build-mac` | Each other archive on a runner of its own platform, which then runs it: `--version` must print the release's version and commit, and a Linux binary must be static |
| `checksums` | The manifest, checked with `sha256sum -c` |
| `sign` | minisign over the manifest, then verifies the signature against the committed `kist.pub` |
| `publish` | `gh release create`, with the notes file and a block saying how to check a download |

The tap's `bump-kist` workflow checks for a new release hourly. It verifies the manifest against its `kist.pub` before it writes a sha256 into `Formula/kist.rb`, installs and tests the formula on macOS and Linux, and pushes it. To pick a release up at once:

```sh
gh workflow run bump-kist.yml -R Abyssinia-Labs/homebrew-tap
```

## Our Mac

GitHub's Macs can take hours to come, so a Mac of ours does their work, through latem:

- [`ci-mac.yml`](../.github/workflows/ci-mac.yml) checks what lands on `main`, and each tag. [`scripts/ci-mac.sh`](../scripts/ci-mac.sh) gets the Rust that `ci.yml` pins for it, and removes it again.
- [`release-mac.yml`](../.github/workflows/release-mac.yml) builds the two Mac archives for a tag. [`scripts/build-mac.sh`](../scripts/build-mac.sh) clones the commit to a new folder, gets Rust and the crates anew, builds, runs both binaries, and removes it all. [`scripts/mac-archives.sh`](../scripts/mac-archives.sh) hands them over as git objects, and a check on the commit names their sha256.

With no answer in ten minutes GitHub's Macs do the same. A Mac that says no stops the release. The signing key stays on GitHub: the Mac never has it.

**What that trusts.** GitHub's runners are new for every job and this Mac isn't: whoever controls it can change what is signed as a Mac release. Nothing compares its archives with another machine's, but they can be checked afterwards: `scripts/build-mac.sh` makes the same files again from the same commit, on a Mac with the same Xcode.

A Mac is set up for it once:

```sh
softwareupdate --install-rosetta          # to run the Intel binary before it is published
latem repo add Abyssinia-Labs/latem-vault --allowed-refs 'main,refs/tags/v*'
latem vars set --repo latem-vault LATEM true
```

Then turn on `ci-mac.yml` and `release-mac.yml`, and only those two, for the repository in latem. Give `--allowed-refs` as it is here: without it the machine also takes pull requests, and in a public repository those are anyone's code.

The Mac needs no Rust of its own, and one that it has is neither used nor changed. Without Rosetta, GitHub's Macs build the archives.

With more than one Mac, latem gives each job to the least busy one, so set all of them up alike. One without Rosetta could be given a build after another one was asked whether it has it.

## Rehearsing

`gh workflow run release.yml -R Abyssinia-Labs/latem-vault` runs everything up to `checksums` on `main` and publishes nothing. Start `release-mac.yml` on `main` in latem beside it, or GitHub's Macs build the Mac archives after ten minutes. Do it after changing the workflow and before the next tag.

## When it goes wrong

`publish` fails if the release already exists. To withdraw a release before anyone has installed it:

```sh
gh release delete v0.6.0 --yes -R Abyssinia-Labs/latem-vault
git push --delete origin v0.6.0
git tag -d v0.6.0
```

After anyone could have installed it, don't reuse the number: cut the next patch release.

A failed `sign` leaves the archives built and nothing published. Fix the secret and re-run the failed jobs.

## What it doesn't do

- The macOS binaries are ad-hoc signed by the linker, not with a Developer ID, and not notarized. That is enough to run from a terminal, which is how Homebrew installs them.
- The Linux binaries are tested on the runners that built them, which are Ubuntu; being static, they don't depend on its libraries.
