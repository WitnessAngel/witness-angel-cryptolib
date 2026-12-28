#!/usr/bin/env python3
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
"""Audit the symbols of Apple static libraries, and the Swift sources, against Apple's required-reason API list
(OpenSpec change add-java-swift-flightbox-bindings, task 5.6), and compare the result with the categories declared by
Sources/WAFlightbox/PrivacyInfo.xcprivacy.

    python -I audit_required_reason_apis.py --nm PATH_TO_LLVM_NM LIBRARY.a [LIBRARY.a ...]
    python -I audit_required_reason_apis.py --sources-only
    python -I audit_required_reason_apis.py --self-test

The libraries may be those of any Apple target, built on any host: only the symbol tables are read, with an
`llvm-nm` that reads the bitcode of the Rust toolchain in use (`rustup component add llvm-tools`). The symbols that
a library needs from the operating system are its undefined symbols that no member of the archive defines.

The Swift sources are searched for the Swift or Objective-C names of the APIs of each category, and for the calls of
its C functions with at least one argument, such as `lstat(path, &information)` (`stat()` with no argument being the
initializer of the C structure, not a call of the function). With --sources-only, the libraries are not read: the
script then fails only when a category found in the sources is not declared, since those of the libraries cannot be
seen. The Swift build script runs it, after --self-test, on every host (OpenSpec change
fix-swift-binding-basename-bytes-and-ffi-lockfile, design D3).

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
import tempfile
from pathlib import Path

# The categories of "Describing use of required reason API" (developer.apple.com, read on 2026-12-08), with the
# C symbols and the Swift or Objective-C names of the APIs of each. Only symbols can be found in a library; in Swift
# sources, the names are searched as words and the symbols as calls of C functions.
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
    """The `<file>:<name>` found in the Swift sources under `sources`, per category: the names of its APIs used as
    words, and its C functions called with at least one argument."""
    hits: dict[str, set[str]] = {}
    for path in sorted(sources.rglob("*.swift")):
        text = path.read_text(encoding="utf-8")
        for category, description in CATEGORIES.items():
            for name in description["names"]:
                if re.search(rf"\b{re.escape(name)}\b", text):
                    hits.setdefault(category, set()).add(f"{path.name}:{name}")
            for symbol in sorted(description["symbols"]):
                if re.search(rf"\b{re.escape(symbol)}\s*\((?!\s*\))", text):
                    hits.setdefault(category, set()).add(f"{path.name}:{symbol}")
    return hits


def compare_categories(found: dict[str, set[str]], declared: dict[str, list[str]], sources_only: bool) -> list[str]:
    """The failures of the comparison of the categories found with those declared: a category found and not
    declared, with what was found, and, unless the sources alone were searched, a category declared and not found."""
    failures = []
    undeclared = {category: sorted(names) for category, names in sorted(found.items()) if category not in declared}
    unused = sorted(set(declared) - set(found))
    if undeclared:
        failures.append(f"found but not declared: {undeclared}")
    if unused and not sources_only:
        failures.append(f"declared but not found: {unused}")
    return failures


def run_self_test() -> int:
    """Check the search of the sources and the comparison on generated Swift snippets."""
    snippets = {
        "Timestamps.swift": "var information = stat()\nlet taken = lstat(path, &information) == 0\n",
        "Defaults.swift": "let defaults = UserDefaults.standard\n",
        # A longer name, and the initializer of the C structure, are not calls of the functions
        "NotCalls.swift": "lstatSomething(path)\nvar information = stat()\nlet empty = fstat( )\n",
    }
    expected = {
        "NSPrivacyAccessedAPICategoryFileTimestamp": {"Timestamps.swift:lstat"},
        "NSPrivacyAccessedAPICategoryUserDefaults": {"Defaults.swift:UserDefaults"},
    }
    with tempfile.TemporaryDirectory() as directory:
        for name, text in snippets.items():
            (Path(directory) / name).write_text(text, encoding="utf-8")
        hits = find_name_hits(Path(directory))
    failures = []
    if hits != expected:
        failures.append(f"source search: {hits} instead of {expected}")
    declared = {"NSPrivacyAccessedAPICategoryFileTimestamp": ["C617.1"]}
    if compare_categories(hits, declared, sources_only=True) != [
        "found but not declared: {'NSPrivacyAccessedAPICategoryUserDefaults': ['Defaults.swift:UserDefaults']}"
    ]:
        failures.append("a category found in the sources and not declared is not reported")
    if compare_categories({}, declared, sources_only=True):
        failures.append("--sources-only reports a declared category not found in the sources")
    if not compare_categories({}, declared, sources_only=False):
        failures.append("a declared category not found is not reported")
    for failure in failures:
        print(f"FAILED: self-test: {failure}", file=sys.stderr)
    if not failures:
        print(f"self-test passed: {len(snippets)} snippets, {sum(map(len, expected.values()))} hits")
    return 1 if failures else 0


def declared_categories(manifest: Path) -> dict[str, list[str]]:
    data = plistlib.loads(manifest.read_bytes())
    return {entry["NSPrivacyAccessedAPIType"]: entry["NSPrivacyAccessedAPITypeReasons"]
            for entry in data.get("NSPrivacyAccessedAPITypes", [])}


def main() -> int:
    directory = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nm", help="an llvm-nm able to read the bitcode of the libraries")
    parser.add_argument("--manifest", type=Path, default=directory / "Sources/WAFlightbox/PrivacyInfo.xcprivacy")
    parser.add_argument("--sources", type=Path, default=directory / "Sources")
    parser.add_argument("--sources-only", action="store_true",
                        help="search the Swift sources alone, failing only on a category found there and not declared")
    parser.add_argument("--self-test", action="store_true", help="check the search on generated Swift snippets")
    parser.add_argument("libraries", nargs="*", type=Path)
    arguments = parser.parse_args()
    if arguments.self_test:
        return run_self_test()
    if arguments.sources_only:
        if arguments.libraries:
            parser.error("--sources-only takes no library")
    elif not arguments.nm or not arguments.libraries:
        parser.error("--nm and at least one library are needed, unless --sources-only or --self-test is given")

    found: dict[str, set[str]] = {}
    for library in arguments.libraries:
        symbols = external_symbols(arguments.nm, library)
        hits = find_symbol_hits(symbols)
        print(f"{library}: {len(symbols)} system symbols; required-reason hits: "
              f"{ {category: sorted(names) for category, names in hits.items()} or 'none'}")
        for category, names in hits.items():
            found.setdefault(category, set()).update(names)
    name_hits = find_name_hits(arguments.sources)
    print(f"Swift sources: required-reason names and C calls: "
          f"{ {category: sorted(names) for category, names in name_hits.items()} or 'none'}")
    for category, names in name_hits.items():
        found.setdefault(category, set()).update(names)

    declared = declared_categories(arguments.manifest)
    print(f"{arguments.manifest.name}: declares {declared or 'nothing'}")
    failures = compare_categories(found, declared, arguments.sources_only)
    for failure in failures:
        print(f"FAILED: {failure}", file=sys.stderr)
    if failures:
        return 1
    if arguments.sources_only:
        print("OK: the manifest declares every category found in the Swift sources (libraries not read)")
    else:
        print("OK: the manifest declares exactly the categories found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
