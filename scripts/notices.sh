#!/bin/sh
# Write THIRD_PARTY_NOTICES.txt from what is linked into release builds: the Go
# modules, and the libraries of Blood in the module that `verify` runs.
set -eu
cd "$(dirname "$0")/.."
out=THIRD_PARTY_NOTICES.txt
{
	echo "bornage includes the following third-party Go modules."
	for os in linux darwin; do
		GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/bornage
	done | sort -u | while read -r path version dir; do
		printf '\n================================================================\n%s %s\n================================================================\n\n' "$path" "$version"
		found=
		for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
			[ -f "$f" ] || continue
			cat "$f"
			found=1
		done
		[ -n "$found" ] || { echo "no license found for $path" >&2; exit 1; }
	done
	printf '\n================================================================\nBlood %s, in internal/judge/judge.wasm\n================================================================\n\n' "$(sed -n 's/^version=//p' scripts/blood_build.sh)"
	echo "The module holds parts of the standard library of Blood. The notices below are those of the whole compiler, so not all of them concern it."
	echo
	cat internal/judge/NOTICES.txt
} >"$out"
