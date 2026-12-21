# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
The documents of the flightbox file writers of the ports (OpenSpec change generalize-flightbox-file-format), which no
build runs:

- section 11 of docs/specifications/flightbox_file_format.md gives the rules of a writer and names the writers;
- the cross-language API table of the encryptor specification has the flightbox rows, with a cell for each
  implementation, whose names exist in its sources;
- the C header of the native library of the Java and Swift bindings states the two commit points left to the language
  layers, and neither this library nor the Rust library under it opens or synchronizes a file.
"""

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.without_builds  # Documents and sources only

REPOSITORY_ROOT = Path(__file__).resolve().parents[5]
PORTS_DIR = REPOSITORY_ROOT / "ports"
FORMAT_SPECIFICATION = REPOSITORY_ROOT / "docs" / "specifications" / "flightbox_file_format.md"
ENCRYPTOR_SPECIFICATION = (
    REPOSITORY_ROOT / "docs" / "flightbox_specifications" / "flightbox_encryptor_specification.md"
)
FFI_HEADER = PORTS_DIR / "bindings" / "native_rust_ffi" / "include" / "wa_flightbox_ffi.h"

# The sources where the names of each column of the API table are defined
IMPLEMENTATION_SOURCES = {
    "C": (PORTS_DIR / "reimplementations" / "c-language" / "include", "*.h"),
    "Rust": (PORTS_DIR / "reimplementations" / "rust" / "wa_flightbox" / "src", "*.rs"),
    "Go": (PORTS_DIR / "reimplementations" / "go" / "flightbox", "*.go"),
    "TypeScript": (PORTS_DIR / "bindings" / "typescript" / "src", "*.ts"),
    "Java": (PORTS_DIR / "bindings" / "java" / "flightbox" / "src" / "main" / "java", "*.java"),
    "Swift": (PORTS_DIR / "bindings" / "swift" / "Sources", "*.swift"),
}

# The flightbox members of the API table (requirement "Flightbox entries in the cross-language API table"), with
# the implementations which have no file helper, so no cell
FLIGHTBOX_TABLE_ROWS = {
    "Create, flightbox file": (),
    "Flightbox file destination": (),
    "Is a flightbox file": (),
    "Flightbox file bytes left at finalization (last chunk and tail)": (),
    "Layout of the file helper": ("C", "Rust"),
    "Flightbox file name": ("C", "Rust"),
    "Flightbox file and temporary suffixes": (),
}

# The calls of a library which opens or synchronizes a file, outside comments
FILE_SYSTEM_CALL_PATTERN = re.compile(
    r"std::fs|File::|OpenOptions|sync_all|sync_data|\bfsync\b|\bfdatasync\b|FlushFileBuffers|\bfopen\b"
)


def _get_section(text: str, heading: str) -> str:
    start = text.index(heading)
    level = heading.split(" ", 1)[0]
    next_heading = re.compile(r"^%s \d" % re.escape(level), re.MULTILINE)
    match = next_heading.search(text, start + len(heading))
    return text[start : match.start() if match else len(text)]


def test_format_specification_gives_the_writer_profile():
    section = _get_section(FORMAT_SPECIFICATION.read_text(encoding="utf8"), "## 11. Writers of the ports")

    for subsection in ("### 11.1 The library writer", "### 11.2 The bindings", "### 11.3 The file layer"):
        assert subsection in section
    rules = {
        "commit points": "requests a commit exactly twice",
        "chunk rule": "writes at most one chunk",
        "size check": "fit in 16 MiB",
        "WA-CBOR rule": "The documents are WA-CBOR",
        "offloaded equivalence": "Equivalence with the offloaded layout",
        "naming rules": "it writes `<final>~`, created exclusively",
    }
    for rule, sentence in rules.items():
        assert sentence in section, rule
    for writer in ("C", "Rust", "Go", "TypeScript", "Java", "Swift"):
        assert re.search(r"\b%s\b" % writer, section), writer


def _get_api_table_rows() -> tuple:
    section = _get_section(
        ENCRYPTOR_SPECIFICATION.read_text(encoding="utf8"), "### 10.7 Encryptor API across languages"
    )
    lines = [line for line in section.splitlines() if line.startswith("|")]
    header = [cell.strip() for cell in lines[0].strip("|").split("|")]
    rows = {}
    for line in lines[2:]:
        # Split on the pipes outside backquotes
        cells = [cell.strip() for cell in re.split(r"\|(?=(?:[^`]*`[^`]*`)*[^`]*$)", line.strip().strip("|"))]
        rows[cells[0]] = dict(zip(header[1:], cells[1:]))
    return header[1:], rows


def _read_sources(implementation: str) -> str:
    directory, pattern = IMPLEMENTATION_SOURCES[implementation]
    return "\n".join(path.read_text(encoding="utf8") for path in sorted(directory.rglob(pattern)))


def test_api_table_has_the_flightbox_rows():
    implementations, rows = _get_api_table_rows()
    assert implementations == list(IMPLEMENTATION_SOURCES)

    for row_name, implementations_without_helper in FLIGHTBOX_TABLE_ROWS.items():
        assert row_name in rows, row_name
        for implementation in implementations:
            cell = rows[row_name][implementation]
            if implementation in implementations_without_helper:
                assert cell == "—", (row_name, implementation)
            else:
                assert cell and cell != "—", (row_name, implementation)


@pytest.mark.parametrize("implementation", list(IMPLEMENTATION_SOURCES))
def test_api_table_names_exist_in_the_sources(implementation):
    _, rows = _get_api_table_rows()
    sources = _read_sources(implementation)

    for row_name in FLIGHTBOX_TABLE_ROWS:
        for quoted in re.findall(r"`([^`]+)`", rows[row_name][implementation]):
            identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", quoted)
            if not identifiers:
                continue
            # The last name of a qualified one (`CryptainerEncryptor.createFlightboxFile`, `flightboxFile:`)
            assert re.search(r"\b%s\b" % identifiers[-1], sources), (row_name, quoted)


def test_ffi_header_states_the_commit_points():
    header = FFI_HEADER.read_text(encoding="utf8")
    declaration = header.index("int32_t wa_ffi_encryptor_create_flightbox_file(")
    documentation = header[header.rindex("\n\n", 0, declaration) : declaration]

    assert "commits nothing" in documentation
    assert "commit point 1: after writing the file head" in documentation
    assert "commit point 2: after writing the remaining file bytes" in documentation
    assert "(commit point 2)" in header[declaration:]


@pytest.mark.parametrize(
    "source_directory",
    [
        PORTS_DIR / "bindings" / "native_rust_ffi" / "wa_flightbox_ffi" / "src",
        PORTS_DIR / "reimplementations" / "rust" / "wa_flightbox" / "src",
    ],
    ids=["wa_flightbox_ffi", "wa_flightbox"],
)
def test_native_library_opens_and_synchronizes_no_file(source_directory):
    calls = []
    for path in sorted(source_directory.rglob("*.rs")):
        for line_number, line in enumerate(path.read_text(encoding="utf8").splitlines(), start=1):
            code = line.split("//", 1)[0]
            if FILE_SYSTEM_CALL_PATTERN.search(code):
                calls.append("%s:%d: %s" % (path.relative_to(REPOSITORY_ROOT), line_number, line.strip()))

    assert not calls
