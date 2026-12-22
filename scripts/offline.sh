#!/bin/sh
# Run baliza against synthetic data. Only the fake adapters are on PATH, the
# environment is empty and HOME is temporary, so nothing can reach AWS.
#
#   scripts/offline.sh                  run the demo
#   scripts/offline.sh COMMAND [ARG...] run one baliza command
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
cd "$root"
go build -trimpath -o bin/baliza ./cmd/baliza
go build -trimpath -o bin/fixtures/aws ./fixtures/adapter
ln -sf aws bin/fixtures/steampipe
install -m 600 config.example.json "$home/config.json"

baliza() {
	env -i HOME="$home" PATH="$root/bin/fixtures" BALIZA_CONFIG="$home/config.json" "$root/bin/baliza" "$@"
}
show() {
	printf '\n$ baliza'
	for arg in "$@"; do
		case $arg in *[\ \'=]*) printf ' "%s"' "$arg" ;; *) printf ' %s' "$arg" ;; esac
	done
	printf '\n'
	baliza "$@" --format table
}

if [ $# -gt 0 ]; then
	baliza "$@"
	exit
fi
show doctor --live -g sandbox
show aws -g sandbox ec2 describe-instances --count-by instance_type
show aws -t lab-east rds describe-db-instances --fields engine,publicly_accessible,storage_encrypted
show query -t lab-east "select volume_id, size from aws_ebs_volume where state = 'available' limit 3"
show trace -t lab-east sg-26709591c03e9cd19
