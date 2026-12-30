#!/usr/bin/env bash
#
# Whether a Mac of ours has checked $COMMIT (ci-mac.yml), for ci.yml.
#
# Writes to $GITHUB_OUTPUT result=passed, or result=none when no Mac did within
# $WAIT_SECONDS. Fails when one did and the check didn't pass.
set -euo pipefail
: "${COMMIT:?}" "${GITHUB_REPOSITORY:?}" "${GITHUB_OUTPUT:?}"

# The latem-ci App, by its id: any App may post a check of any name.
app=5520242
deadline=$((SECONDS + ${WAIT_SECONDS:-600}))

while :; do
  # The newest, since a re-run posts another. GitHub not answering is no answer yet. One that
  # is running is waited for past the deadline, and the job's own timeout ends that.
  found=$(gh api --method GET "repos/$GITHUB_REPOSITORY/commits/$COMMIT/check-runs" \
    -f check_name="Check on a Mac of ours" -F app_id="$app" -f filter=all -F per_page=100 \
    --jq '[.check_runs[] | select(.app.id == '"$app"')] | sort_by(.id) | last // empty
          | [.status, .conclusion // "", .html_url // ""] | join(" ")') || found=""
  read -r status conclusion url <<<"${found:-none} "
  # Skipped is a Mac that left it to GitHub's, as one without vars.LATEM does (ci-mac.yml).
  if [ "$status" = completed ] && [ "$conclusion" != skipped ]; then
    if [ "$conclusion" = success ]; then
      echo "A Mac of ours checked it: $url"
      echo "result=passed" >> "$GITHUB_OUTPUT"
      exit 0
    fi
    echo "::error::The check on our Mac ended $conclusion: $url" >&2
    exit 1
  fi
  if [ "$conclusion" = skipped ] || { [ "$SECONDS" -ge "$deadline" ] && [ "$status" != in_progress ]; }; then
    echo "::warning::No Mac of ours checked it, so GitHub's does."
    echo "result=none" >> "$GITHUB_OUTPUT"
    exit 0
  fi
  sleep "${POLL_SECONDS:-15}"
done
