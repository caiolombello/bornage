# Contributing

You need Go 1.26. Python 3.10 or later is needed for the helper scripts.

```sh
go vet ./...
go test -race ./...
scripts/offline.sh
```

Tests run against synthetic data. Never commit real account IDs, names or output, and never point the test suite at AWS.

## Add an operation

1. Add an entry to `internal/catalog/catalog.go`. Leave out fields that can hold secrets or free text.
2. Add a raw-shaped response to `internal/fixture/data.go`. Put `Secret` in the fields that must be dropped.
3. Run the new operation against a real account if you have one. [sandbox](sandbox/README.md) and `scripts/live_check.py` help.
4. Check it against upstream: `pip install botocore==1.45.7`, then `python3 scripts/check_upstream.py`.

Explain in the pull request why each field is safe to show.

## Change dependencies or the logo

Run `scripts/notices.sh` after a dependency change and `python3 scripts/brand.py` after a logo change. CI fails if the generated files are stale.

## Release

Date the section in `CHANGELOG.md` as `## 0.1.0 2026-12-22`, then push the matching `v*` tag. The workflow refuses a version without a dated section, and creates a draft release with those notes for you to review.

After you publish it, update `url` and `sha256` in [homebrew-tap](https://github.com/caiolombello/homebrew-tap).
