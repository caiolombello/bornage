#!/bin/sh
# Compare `bornage verify` with a second implementation of its rules, written
# in Blood: internal/engine/testdata/blood. Nothing of it goes into bornage.
#
#   scripts/blood_check.sh            download the compiler, 126 MB, and compare
#   scripts/blood_check.sh ARCHIVE    use an archive that is already here
#
# For Linux on x86-64. Needs Go, curl and Clang 16 or later; BLOOD_CC names
# another Clang. Everything is written to a temporary directory.
set -eu
version=0.0.22
sum=f2189452575967f00d754e8a9c67dc6a915f9d8e8110b65514dcf52547e20b7b

root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
if [ $# -gt 0 ]; then
	cp "$1" "$dir/blood.tar.gz"
else
	curl --fail --silent --show-error --location --proto '=https' --retry 3 --max-time 300 -o "$dir/blood.tar.gz" \
		"https://github.com/anomalyco/blood/releases/download/v$version/blood-$version-linux-x86_64.tar.gz"
fi
echo "$sum  $dir/blood.tar.gz" | sha256sum --check --quiet
mkdir "$dir/blood" "$dir/judge" "$dir/home"
tar xzf "$dir/blood.tar.gz" -C "$dir/blood"
cp "$root"/internal/engine/testdata/blood/*.blood "$dir/judge"

# The compiler gets no credentials to see, and builds for any x86-64 processor.
(cd "$dir/judge" && env -i PATH="$PATH" HOME="$dir/home" BLOOD_CPU=generic ${BLOOD_CC:+BLOOD_CC="$BLOOD_CC"} \
	"$dir/blood/blood" build --release -o "$dir/bornage-judge")

cd "$root"
BORNAGE_JUDGE="$dir/bornage-judge" go test ./internal/engine -run '^TestVerifyAgainstBlood$' -count=1 -v >"$dir/log" 2>&1 || {
	cat "$dir/log"
	exit 1
}
cat "$dir/log"
# A test that was renamed or skipped passes too.
grep -q '^--- PASS: TestVerifyAgainstBlood' "$dir/log" || { echo "the comparison did not run" >&2; exit 1; }
