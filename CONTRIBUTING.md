# Contributing

Thanks for helping improve the Silmaril Firewall Go SDK. This repository is
public and source-available, not permissive open source; contributions must be
compatible with the license in [LICENSE](LICENSE).

## Prerequisites

- Go 1.22 or later.
- GitHub CLI if you are publishing branches or pull requests.
- No private Silmaril API key is required for unit tests.

CI retains a lane for the declared Go 1.22 compatibility floor and tests the
two current stable Go release lines. Maintainers rotate the current-stable
lanes when a new stable Go release line becomes available, without changing
the floor lane. Intermediate Go releases remain compatible; omission from this
focused matrix does not drop language or API support.

## Development

Run the standard validation locally before opening a PR:

```sh
make check
```

The SDK intentionally has no third-party runtime dependencies. Keep the public
surface small and prefer standard-library implementations unless there is a
clear user benefit.

Use local test servers and synthetic data in tests. Do not add tenant-specific
names, customer prompts, live service endpoints, API keys, internal benchmark
fixtures, or environment-specific examples. Runnable examples belong in public
docs or package-level examples only when they are generic and safe to publish.

## Pull Request Checklist

- Update `README.md`, `CHANGELOG.md`, and package comments when behavior or
  public API changes.
- Keep exported identifiers documented and visible in `go doc`.
- Run `go mod tidy` and commit any expected module-file changes.
- Run `test -z "$(gofmt -l .)"`, `go vet ./...`, and `go test -race ./...`.
- Stage only intended files and keep unrelated local changes out of the PR.
- Use a draft PR while the change is still being validated.

## Releases

1. Update `VERSION` and `SDKVersion` in `firewall/metadata.go` together and add a `CHANGELOG.md` section headed `## vX.Y.Z`.
2. Run `make check`.
3. Merge that change to `main`.

A push to `main` runs
[`.github/workflows/release.yml`](.github/workflows/release.yml). When `origin`
does not already have the tag `v` + `VERSION`, that workflow checks formatting,
module tidiness, `go vet`, and race tests, creates and pushes the tag, warms
the public Go module proxy, and opens the GitHub release from the matching
changelog section.

If the tag already exists but its GitHub release does not, a main run for the
same `VERSION` can retry finalization after verifying the tag is on `origin/main`
and contains the matching `VERSION`. The run leaves the tag untouched and uses
the tagged commit for qualification, customer evidence, and release notes.
A completed release is skipped; any regular main qualification still uses the
triggering commit.

Pushing the tag yourself only runs the tag-verification job. That job checks
the tag against `VERSION` and runs `go test -race ./...`. It does not warm the
module proxy or create the GitHub release.
