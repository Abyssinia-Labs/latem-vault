#!/usr/bin/env bash
#
# How the archives that a Mac of ours built (release-mac.yml) reach the job that signs them, on
# GitHub (release.yml). latem has no store of its own that both can read, and this repository is
# one: each archive becomes a git object, and a check on the commit names both, with their sha256.
#
#   scripts/mac-archives.sh send VERSION DIR   on the Mac
#   scripts/mac-archives.sh take VERSION DIR   on GitHub
#
# `take` writes to $GITHUB_OUTPUT result=ours, with the archives in DIR, or result=none when no
# Mac built them within $WAIT_SECONDS. It fails when one tried and didn't succeed, and when what
# arrives isn't what the check names.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 send|take VERSION DIR" >&2
  exit 2
fi
command=$1 version=$2 dir=$3
: "${COMMIT:?}" "${GITHUB_REPOSITORY:?}" "${GH_TOKEN:?}"
names=("kist_${version#v}_darwin_amd64.tar.gz" "kist_${version#v}_darwin_arm64.tar.gz")
check="release archives $version"

# Sends JSON from stdin, and prints the answer. curl, since a Mac may not have gh. The token goes
# in from a file: an argument is in every process listing. Judged by the status: macOS 27's curl
# says 0 for an error once --retry is given.
post() {
  local body="$tmp/body" answer="$tmp/answer" status
  cat > "$body"
  for attempt in 1 2 3 4 5; do
    status=$(curl -sS --max-time 180 -K "$tmp/token" -o "$answer" -w '%{http_code}' \
      -H 'Accept: application/vnd.github+json' -X POST --data-binary "@$body" \
      "${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY/$1") || true
    if [ "$status" = 201 ]; then
      cat "$answer"
      return
    fi
    echo "GitHub answered ${status:-nothing} to attempt $attempt" >&2
    sleep "${RETRY_SECONDS:-5}"
  done
  echo "::error::could not send $1 to GitHub" >&2
  return 1
}

send() {
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  (umask 077 && printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" > "$tmp/token")
  local list="" name sum blob
  for name in "${names[@]}"; do
    sum=$(shasum -a 256 "$dir/$name" | cut -d' ' -f1)
    base64 < "$dir/$name" | tr -d '\n' > "$tmp/content"
    blob=$(jq -n --rawfile content "$tmp/content" '{content: $content, encoding: "base64"}' |
      post git/blobs | jq -er .sha)
    echo "$name  sha256 $sum  object $blob"
    list+="$sum $blob $name"$'\n'
  done
  jq -n --arg name "$check" --arg sha "$COMMIT" --arg list "$list" --arg on "$(uname -srm)" '{
    name: $name, head_sha: $sha, status: "completed", conclusion: "success",
    output: {title: "Built and run on a Mac of ours", summary: ("On " + $on + "."), text: $list}
  }' | post check-runs > /dev/null
  echo "posted \"$check\""
}

# The newest check of this name, by the latem-ci App's id: any App may use any name.
newest() {
  gh api --method GET "repos/$GITHUB_REPOSITORY/commits/$COMMIT/check-runs" \
    -f check_name="$1" -F app_id=5520242 -f filter=all -F per_page=100 \
    --jq "[.check_runs[] | select(.app.id == 5520242)] | sort_by(.id) | last // empty | $2"
}

fetch() {
  local list name line sum blob
  list=$(newest "$check" '.output.text // ""')
  mkdir -p "$dir"
  for name in "${names[@]}"; do
    line=$(grep -E "^[0-9a-f]{64} [0-9a-f]{40} ${name//./\\.}$" <<<"$list") || {
      echo "::error::our Mac's check doesn't name $name" >&2
      return 1
    }
    read -r sum blob _ <<<"$line"
    gh api -H 'Accept: application/vnd.github.raw+json' \
      "repos/$GITHUB_REPOSITORY/git/blobs/$blob" > "$dir/$name"
    echo "$sum  $dir/$name" | shasum -a 256 -c -
  done
}

take() {
  : "${GITHUB_OUTPUT:?}"
  local deadline=$((SECONDS + ${WAIT_SECONDS:-600})) found status conclusion
  while :; do
    # latem's own check of the job says how it went. GitHub not answering is no answer yet, and
    # a build that is running is waited for past the deadline: the job's timeout ends that.
    found=$(newest "Build the Mac archives" '[.status, .conclusion // ""] | join(" ")') || found=""
    read -r status conclusion <<<"${found:-none} "
    case "$status $conclusion" in
      "completed success")
        fetch
        echo "result=ours" >> "$GITHUB_OUTPUT"
        return
        ;;
      "completed skipped") break ;;
      completed*)
        echo "::error::the build on our Mac ended $conclusion" >&2
        return 1
        ;;
    esac
    if [ "$SECONDS" -ge "$deadline" ] && [ "$status" != in_progress ]; then break; fi
    sleep "${POLL_SECONDS:-15}"
  done
  echo "::warning::No Mac of ours built $version, so GitHub's do."
  echo "result=none" >> "$GITHUB_OUTPUT"
}

case "$command" in
  send) send ;;
  take) take ;;
  *) echo "say send or take" >&2; exit 2 ;;
esac
