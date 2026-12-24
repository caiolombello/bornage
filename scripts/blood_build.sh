#!/bin/sh
# Build internal/judge/judge.wasm, the second judge of `bornage verify`, from
# the Blood source next to it, and compare it with the one that is there. The
# notices of the compiler go with it, because its libraries end up inside.
#
#   scripts/blood_build.sh            compare: fails when a byte differs
#   scripts/blood_build.sh --write    put the new one there
#
# For Linux on x86-64, with curl and exactly this Clang and LLD, because
# another version writes other bytes. Ubuntu 24.04 has them: clang-18, lld-18.
# BLOOD_ARCHIVE names a compiler archive that is already here (126 MB).
set -eu
version=0.0.22
sum=f2189452575967f00d754e8a9c67dc6a915f9d8e8110b65514dcf52547e20b7b
llvm=18.1.3

dir=$(cd "$(dirname "$0")/../internal/judge" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
clang-18 --version | grep -q "clang version $llvm " || { echo "needs Clang $llvm" >&2; exit 1; }
wasm-ld-18 --version | grep -q "LLD $llvm" || { echo "needs LLD $llvm" >&2; exit 1; }
if [ -n "${BLOOD_ARCHIVE:-}" ]; then
	cp "$BLOOD_ARCHIVE" "$tmp/blood.tar.gz"
else
	curl --fail --silent --show-error --location --proto '=https' --retry 3 --max-time 300 -o "$tmp/blood.tar.gz" \
		"https://github.com/anomalyco/blood/releases/download/v$version/blood-$version-linux-x86_64.tar.gz"
fi
echo "$sum  $tmp/blood.tar.gz" | sha256sum --check --quiet
mkdir "$tmp/blood" "$tmp/judge" "$tmp/home"
tar xzf "$tmp/blood.tar.gz" -C "$tmp/blood"
cp "$dir"/*.blood "$tmp/judge"
(cd "$tmp/blood" && cat LICENSE THIRD-PARTY-NOTICES.md UNICODE-LICENSE.txt) >"$tmp/NOTICES.txt"

# The compiler gets no credentials to see, and builds for any processor.
(cd "$tmp/judge" && env -i PATH="$PATH" HOME="$tmp/home" BLOOD_CPU=generic BLOOD_CC=clang-18 BLOOD_WASM_LD=wasm-ld-18 \
	"$tmp/blood/blood" build --release --emit cdylib --target wasm32-unknown-unknown -o "$tmp/judge.wasm")
if [ "${1:-}" = --write ]; then
	install -m 644 "$tmp/judge.wasm" "$tmp/NOTICES.txt" "$dir"
	(cd "$dir" && sha256sum judge.blood package.blood judge.wasm >judge.sum)
fi
cmp "$tmp/judge.wasm" "$dir/judge.wasm"
cmp "$tmp/NOTICES.txt" "$dir/NOTICES.txt"
echo "judge.wasm is what its source gives"
