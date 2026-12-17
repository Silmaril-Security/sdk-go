"""Require a release version increase for changes to package inputs."""

import subprocess
import sys

from semver import Version


MANIFEST = "VERSION"
PACKAGE_INPUTS = (
    "*.go",
    "firewall",
    "internal",
    "VERSION",
    "go.mod",
    "go.sum",
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    "vendor",
    ":(exclude)*_test.go",
    ":(exclude)customer",
    ":(exclude)internal/releaseplan",
    ":(exclude).github",
)


def version_at(revision):
    manifest = subprocess.check_output(
        ["git", "show", f"{revision}:{MANIFEST}"], text=True
    )
    value = manifest.strip()
    try:
        version = Version.parse(value)
    except ValueError as error:
        raise SystemExit(f"Invalid {MANIFEST} at {revision}: {value}") from error
    if version.build is not None:
        raise SystemExit(f"Invalid {MANIFEST} at {revision}: release versions cannot contain build metadata.")
    return version


def main(base, candidate):
    diff = subprocess.run(
        ["git", "diff", "--quiet", "--no-renames", base, candidate, "--", *PACKAGE_INPUTS]
    )
    if diff.returncode == 0:
        print("Package inputs are unchanged.")
        return
    if diff.returncode != 1:
        diff.check_returncode()
    version = version_at(candidate)
    if version <= version_at(base):
        raise SystemExit(f"Package inputs changed. Increase the version in {MANIFEST} in this PR.")
    # Use the same notes check that runs before release tagging.
    notes = subprocess.run(
        ["bash", "scripts/extract-release-notes.sh", f"v{version}", candidate],
        stdout=subprocess.DEVNULL,
    )
    if notes.returncode:
        raise SystemExit(notes.returncode)
    print("Package version increased and release notes are present.")


if __name__ == "__main__":
    main(*sys.argv[1:])
