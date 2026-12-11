# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Compare the crates common to ports/reimplementations/rust/Cargo.lock and the lockfile of a bindings workspace: each
crate locked by both must be locked at the same versions (and from the same source), so that a binding compiles the Rust
library with exactly the dependencies that its own tests and the interop suite ran with (ports/bindings/README.md).

Usage, from anywhere:
    python ports/bindings/scripts/compare_locked_crate_versions.py BINDINGS_CARGO_LOCK \
        [--reference REFERENCE_CARGO_LOCK]
Exit status 0 when the common crates agree, 1 otherwise, naming each differing crate.
"""

import argparse
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
REFERENCE_LOCKFILE = REPOSITORY_ROOT / "ports" / "reimplementations" / "rust" / "Cargo.lock"


def load_locked_crates(lockfile_path: Path) -> dict:
    """{crate name: set of (version, source)} of a Cargo.lock; path crates have the source None."""
    if tomllib is None:
        raise RuntimeError("Python 3.11 or later is needed (tomllib)")
    with open(lockfile_path, "rb") as lockfile:
        lockfile_data = tomllib.load(lockfile)
    crates = {}
    for package in lockfile_data.get("package", []):
        crates.setdefault(package["name"], set()).add((package["version"], package.get("source")))
    return crates


def compare_locked_crates(reference: dict, other: dict) -> list:
    """Messages naming each crate common to both lockfiles whose locked versions or sources differ."""
    differences = []
    for name in sorted(reference.keys() & other.keys()):
        if reference[name] != other[name]:
            differences.append(
                "%s: %s in the reference lockfile, %s in the other"
                % (name, _describe(reference[name]), _describe(other[name]))
            )
    return differences


def _describe(versions: set) -> str:
    return ", ".join(
        "%s (%s)" % (version, "path" if source is None else source) for version, source in sorted(versions, key=str)
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("lockfile", type=Path, help="the Cargo.lock of the bindings workspace")
    parser.add_argument("--reference", type=Path, default=REFERENCE_LOCKFILE, help="default: %(default)s")
    arguments = parser.parse_args(argv)
    reference = load_locked_crates(arguments.reference)
    other = load_locked_crates(arguments.lockfile)
    common_count = len(reference.keys() & other.keys())
    differences = compare_locked_crates(reference, other)
    if differences:
        print("error: crates locked differently from %s:" % arguments.reference, file=sys.stderr)
        for difference in differences:
            print("  " + difference, file=sys.stderr)
        return 1
    print("%d crates common to %s and %s, all locked alike" % (common_count, arguments.reference, arguments.lockfile))
    return 0


if __name__ == "__main__":
    sys.exit(main())
