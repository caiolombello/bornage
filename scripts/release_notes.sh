#!/bin/sh
# Print the CHANGELOG section of a version. Fails when it is missing, empty or
# has no date.
#
#   scripts/release_notes.sh v0.1.0
set -eu
cd "$(dirname "$0")/.."
version=${1#v}
notes=$(awk -v v="$version" '
	/^## / { on = ($2 == v && NF == 3 && $3 ~ /^[0-9]+-[0-9]+-[0-9]+$/); next }
	on' CHANGELOG.md)
if [ -z "$notes" ]; then
	echo "CHANGELOG.md has no section \"## $version YYYY-MM-DD\"" >&2
	exit 1
fi
printf '%s\n' "$notes"
