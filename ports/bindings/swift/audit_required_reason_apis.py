#!/usr/bin/env python3
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
"""Audit the symbols of Apple static libraries, and the Swift sources, against Apple's required-reason API list
(OpenSpec change add-java-swift-flightbox-bindings, task 5.6), and compare the result with the categories declared by
Sources/WAFlightbox/PrivacyInfo.xcprivacy.

    python -I audit_required_reason_apis.py --nm PATH_TO_LLVM_NM LIBRARY.a [LIBRARY.a ...]

The libraries may be those of any Apple target, built on any host: only the symbol tables are read, with an
`llvm-nm` that reads the bitcode of the Rust toolchain in use (`rustup component add llvm-tools`). The symbols that
a library needs from the operating system are its undefined symbols that no member of the archive defines.

What this cannot see (the limits recorded in README.md, "Privacy manifest"): the calls that a linked system
framework makes, which Apple's own checks do not attribute to the app, the calls made through function pointers or
`dlsym`, and what Apple adds to its list later. Xcode's privacy report of an archived app is the reference, and
needs a Mac. Exit status 0 when the declared categories are exactly those found.
"""

import argparse
import plistlib
import re
import subprocess
import sys
from pathlib import Path

# The categories of "Describing use of required reason API" (developer.apple.com, read on 2026-12-08), with the
# C symbols and the Swift or Objective-C names of the APIs of each. Only symbols can be found in a library, and
# only names in Swift sources.
CATEGORIES = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": {
        "symbols": {"stat", "fstat", "lstat", "fstatat", "getattrlist", "fgetattrlist", "getattrlistat",
                    "getattrlistbulk"},
        "names": ["creationDate", "modificationDate", "fileModificationDate", "fileCreationDate",
                  "creationDateKey", "contentModificationDateKey", "contentAccessDateKey", "NSFileCreationDate",
                  "NSFileModificationDate", "NSURLContentModificationDateKey", "NSURLCreationDateKey",
                  "attributesOfItem", "attributesOfFileSystem"],
    },
    "NSPrivacyAccessedAPICategorySystemBootTime": {
        "symbols": {"mach_absolute_time"},
        "names": ["systemUptime", "mach_absolute_time"],
    },
    "NSPrivacyAccessedAPICategoryDiskSpace": {
        "symbols": {"statfs", "fstatfs", "statvfs", "fstatvfs", "getattrlist", "fgetattrlist"},
        "names": ["volumeAvailableCapacityKey", "volumeAvailableCapacityForImportantUsageKey",
                  "volumeAvailableCapacityForOpportunisticUsageKey", "volumeTotalCapacityKey",
                  "systemFreeSize", "systemSize", "NSFileSystemFreeSize", "NSFileSystemSize"],
    },
    "NSPrivacyAccessedAPICategoryActiveKeyboards": {"symbols": set(), "names": ["activeInputModes"]},
    "NSPrivacyAccessedAPICategoryUserDefaults": {"symbols": set(), "names": ["UserDefaults", "NSUserDefaults"]},
}
# getattrlist and fgetattrlist are listed under two categories: a hit is reported for both and the manifest has to
# declare the one that matches the use, which a symbol cannot tell (none is referenced by the libraries audited).

# Variants that the Apple linker names with a suffix
SUFFIX = re.compile(r"\$(INODE64|NOCANCEL|DARWIN_EXTSN)$")


def external_symbols(nm: str, library: Path) -> set[str]:
    """The undefined symbols of the archive that none of its members defines, without their leading underscore."""
    completed = subprocess.run([nm, "--extern-only", str(library)], capture_output=True, text=True, check=False)
    # llvm-nm prints "no symbols" for empty members on stderr; any other message is an error
    errors = [line for line in completed.stderr.splitlines() if line and not line.endswith("no symbols")]
    if completed.returncode != 0 or errors:
        raise SystemExit(f"error: {nm} failed on {library}: {completed.returncode} {errors[:3]}")
    defined: set[str] = set()
    undefined: set[str] = set()
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and not line.endswith(":"):
            (undefined if parts[-2] == "U" else defined).add(parts[-1])
    return {SUFFIX.sub("", name).removeprefix("_") for name in undefined - defined}


def find_symbol_hits(symbols: set[str]) -> dict[str, set[str]]:
    hits: dict[str, set[str]] = {}
    for category, description in CATEGORIES.items():
        found = symbols & description["symbols"]
        if found:
            hits[category] = found
    return hits


def find_name_hits(sources: Path) -> dict[str, set[str]]:
    hits: dict[str, set[str]] = {}
    for path in sorted(sources.rglob("*.swift")):
        text = path.read_text(encoding="utf-8")
        for category, description in CATEGORIES.items():
            for name in description["names"]:
                if re.search(rf"\b{re.escape(name)}\b", text):
                    hits.setdefault(category, set()).add(f"{path.name}:{name}")
    return hits


def declared_categories(manifest: Path) -> dict[str, list[str]]:
    data = plistlib.loads(manifest.read_bytes())
    return {entry["NSPrivacyAccessedAPIType"]: entry["NSPrivacyAccessedAPITypeReasons"]
            for entry in data.get("NSPrivacyAccessedAPITypes", [])}


def main() -> int:
    directory = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nm", required=True, help="an llvm-nm able to read the bitcode of the libraries")
    parser.add_argument("--manifest", type=Path, default=directory / "Sources/WAFlightbox/PrivacyInfo.xcprivacy")
    parser.add_argument("--sources", type=Path, default=directory / "Sources")
    parser.add_argument("libraries", nargs="+", type=Path)
    arguments = parser.parse_args()

    found: dict[str, set[str]] = {}
    for library in arguments.libraries:
        symbols = external_symbols(arguments.nm, library)
        hits = find_symbol_hits(symbols)
        print(f"{library}: {len(symbols)} system symbols; required-reason hits: "
              f"{ {category: sorted(names) for category, names in hits.items()} or 'none'}")
        for category, names in hits.items():
            found.setdefault(category, set()).update(names)
    name_hits = find_name_hits(arguments.sources)
    print(f"Swift sources: required-reason names: "
          f"{ {category: sorted(names) for category, names in name_hits.items()} or 'none'}")
    for category, names in name_hits.items():
        found.setdefault(category, set()).update(names)

    declared = declared_categories(arguments.manifest)
    print(f"{arguments.manifest.name}: declares {declared or 'nothing'}")
    undeclared = sorted(set(found) - set(declared))
    unused = sorted(set(declared) - set(found))
    if undeclared:
        print(f"FAILED: found but not declared: {undeclared}", file=sys.stderr)
    if unused:
        print(f"FAILED: declared but not found: {unused}", file=sys.stderr)
    if not undeclared and not unused:
        print("OK: the manifest declares exactly the categories found")
    return 1 if undeclared or unused else 0


if __name__ == "__main__":
    sys.exit(main())
