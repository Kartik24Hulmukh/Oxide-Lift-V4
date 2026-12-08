#!/usr/bin/env bash
# Run a command, echo its combined output, and surface failures as a GitHub
# Actions error annotation.
#
# Workflow logs are only readable by signed-in users with repository access,
# while annotations are rendered on the job page. Emitting the failing
# command's output as an annotation makes CI failures diagnosable without
# weakening any gate: the wrapped command still runs normally and its exit
# status is preserved.
#
# Usage: scripts/ci_annotate.sh TITLE COMMAND [ARG...]

set -uo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: ci_annotate.sh TITLE COMMAND [ARG...]" >&2
  exit 2
fi

title="$1"
shift

set +e
output="$("$@" 2>&1)"
status=$?
set -e

printf '%s\n' "$output"

if [ "$status" -ne 0 ]; then
  escaped="${output//'%'/%25}"
  escaped="${escaped//$'\r'/%0D}"
  escaped="${escaped//$'\n'/%0A}"
  # GitHub truncates long annotations; keep the tail, which carries the error.
  if [ "${#escaped}" -gt 4000 ]; then
    escaped="(truncated)%0A${escaped: -4000}"
  fi
  printf '::error title=%s::%s\n' "$title" "$escaped"
fi

exit "$status"
