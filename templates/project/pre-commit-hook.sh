#!/bin/sh
# crew safeguard hook
# Blocks a commit that would add credentials, exposed infrastructure or
# insecure workflow changes. Installed by `crew init --git-hooks`.
#
# Strict mode: inline allow markers are not honoured here, because anything
# that can edit a file can also add a marker. Accept a finding deliberately
# with `crew baseline add <fingerprint> --reason ... --expires YYYY-MM-DD`.

CREW="${CREW_BIN:-$HOME/.crew/runtime/bin/crew}"

if [ ! -f "$CREW" ]; then
  echo "crew: runtime not found at $CREW - commit-time secret scan SKIPPED." >&2
  echo "crew: run /crew:init (or 'crew init --git-hooks') to install it." >&2
  exit 0
fi

PYTHON="${CREW_PYTHON:-python3}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "crew: $PYTHON not found - commit-time secret scan SKIPPED." >&2
  exit 0
fi

"$PYTHON" "$CREW" scan --staged --strict --quiet
status=$?
if [ "$status" -ne 0 ]; then
  echo "" >&2
  echo "crew: commit blocked. Remove the finding(s) above; if a value was ever real, rotate it." >&2
fi
exit "$status"
