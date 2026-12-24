#!/bin/sh
# Run bornage against synthetic data. Only the fake adapters are on PATH, the
# environment is empty and HOME is temporary, so nothing can reach AWS.
#
#   scripts/offline.sh                  run the demo
#   scripts/offline.sh COMMAND [ARG...] run one bornage command
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
cd "$root"
go build -trimpath -o bin/bornage ./cmd/bornage
go build -trimpath -o bin/fixtures/aws ./fixtures/adapter
ln -sf aws bin/fixtures/steampipe
ln -sf aws bin/fixtures/kubectl
ln -sf aws bin/fixtures/trivy
install -m 600 config.example.json "$home/config.json"

bornage() {
	env -i HOME="$home" PATH="$root/bin/fixtures" BORNAGE_CONFIG="$home/config.json" "$root/bin/bornage" "$@"
}
show() {
	printf '\n$ bornage'
	for arg in "$@"; do
		case $arg in *[\ \'=]*) printf ' "%s"' "$arg" ;; *) printf ' %s' "$arg" ;; esac
	done
	printf '\n'
	bornage "$@" --format table
}

if [ $# -gt 0 ]; then
	bornage "$@"
	exit
fi
show doctor --live -g sandbox
show aws -g sandbox ec2 describe-instances --count-by instance_type
show aws -t lab-east rds describe-db-instances --fields engine,publicly_accessible,storage_encrypted
show query -t lab-east "select volume_id, size from aws_ebs_volume where state = 'available' limit 3"
show trace -t lab-east sg-26709591c03e9cd19
show unused -t lab-east
show exposed -t lab-east
show verify no-internet-gateway-path subnet-ad29ae06b7f5bdace -t lab-east
show expiring -t lab-east
show kube -c platform pods --count-by images
show trace -c platform deployment/shop/web
show exposed -c platform
show vulnerable -c platform --scan
show vulnerable -c platform CVE-2026-4444
show vulnerable -t lab-east
show vulnerable -t lab-east CVE-2026-4444
show outdated -t lab-east
