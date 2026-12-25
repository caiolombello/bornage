# Contributing

You need Go 1.26. Python 3.10 or later is needed for the helper scripts.

```sh
go vet ./...
go test -race ./...
scripts/offline.sh
```

Tests run against synthetic data. Never commit real account IDs, names or output, and never point the test suite at AWS.

`scripts/cli_check.py` runs the real AWS CLI against a fake AWS on 127.0.0.1. It covers throttling, lists longer than the read cap and reads in steps, and takes a minute or two. `scripts/cli_check.py exposed` runs only the cases with that word.

`scripts/kube_check.py` compares every kind with a real Kubernetes API server, field by field. It needs kubectl and [kind](https://kind.sigs.k8s.io), creates its own cluster with its own kubeconfig and deletes it. It does not touch yours. With `--reuse NAME` it keeps the cluster for the next run.

`bornage verify` judges twice, in Go and in [Blood](docs/adr/0014-two-judges.md). If you change what it decides, change `internal/judge/judge.blood` as well, from the text of [the ADR](docs/adr/0012-verify.md) and not from the Go code. Then run `scripts/blood_build.sh --write` and commit the module with its source. The script needs Linux on x86-64 with Clang and LLD 18.1.3, as in Ubuntu 24.04, and downloads a compiler of 126 MB. You do not need any of that for other changes.

## Add an operation

1. Add an entry to `internal/catalog/catalog.go`. Leave out fields that can hold secrets or free text. If AWS answers only for a parent, [declare steps](docs/adr/0004-read-in-steps.md).
2. Add a raw-shaped response to `internal/fixture/data.go`. Put `Secret` in the fields that must be dropped.
3. Run the new operation against a real account if you have one. [sandbox](sandbox/README.md) and `scripts/live_check.py` help.
4. Check it against upstream: `pip install botocore==1.45.7`, then `python3 scripts/check_upstream.py`.

A test fails when the policy completes a privilege escalation path in `internal/catalog/testdata`, or shares a new action with one. If an operation needs a sensitive permission that most readers can do without, mark it `Optional`.

A read about one thing that another answer names, such as the findings of one image, goes into `Lookups` in `internal/catalog/images.go`. Nobody can ask for it by hand.

A kind of Kubernetes object goes into `internal/catalog/kube.go` and `internal/fixture/kube.go`. Decode only the fields you use, and add the kind to `scripts/kube_check.py`. The ClusterRole follows by itself.

Explain in the pull request why each field is safe to show.

## Change dependencies or the logo

Run `scripts/notices.sh` after a dependency change and `python3 scripts/brand.py` after a logo change. CI fails if the generated files are stale.

## Refresh dates and prices

`python3 scripts/runtimes.py` reads the Lambda runtime dates from the AWS documentation. A weekly workflow fails when they change. `python3 scripts/prices.py PROFILE` reads list prices for every Region and needs a profile with `pricing:GetProducts`. Run both before a release and read the diff.

## Release

Date the section in `CHANGELOG.md` as `## 0.1.0 2026-12-22`, then push the matching `v*` tag. The workflow refuses a version without a dated section, and creates a draft release with those notes for you to review.

The archives do not depend on the machine that built them, so you can build the tag yourself and compare checksums.

After you publish it, [homebrew-tap](https://github.com/caiolombello/homebrew-tap) opens a pull request with the new version within a day. Run its Bump workflow to get it sooner.
