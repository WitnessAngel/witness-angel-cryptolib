#!/usr/bin/env python
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Check that the public declarations of the flightbox encryptor trees use none of the names retired by the change
unify-flightbox-encryptor-apis (see the capability flightbox-encryptor-api and its cross-language API table in
docs/flightbox_specifications/flightbox_encryptor_specification.md, section 10).

    python scripts/flightbox/check_retired_api_names.py [--tree c|rust|go|typescript|java|swift|ffi ...]

The public declarations read are:
- c: the C headers under ports/reimplementations/c-language/include/;
- rust: the `pub` items of the crate wa_flightbox;
- go: the exported identifiers of the Go package flightbox (test files left out);
- typescript: the generated `.d.ts` files of ports/bindings/typescript/dist/ (build the package first);
- java: the public and protected members of the Java library and of its test support;
- swift: the `public` and `open` declarations of the WAFlightbox module;
- ffi: the generated C header of the native library wa_flightbox_ffi, wrapped by the Java and Swift bindings.

Comments are ignored. Each finding is printed as "path:line: ..." and makes the exit status 1. A tree whose
declaration files are absent makes the exit status 2.
"""

import argparse
import re
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]

# Tree name -> (language, [(directory relative to the repository root, glob)]).
TREES = {
    "c": ("c", [("ports/reimplementations/c-language/include", "**/*.h")]),
    "rust": ("rust", [("ports/reimplementations/rust/wa_flightbox/src", "**/*.rs")]),
    "go": ("go", [("ports/reimplementations/go/flightbox", "*.go")]),
    "typescript": ("typescript", [("ports/bindings/typescript/dist", "**/*.d.ts")]),
    "java": (
        "java",
        [
            ("ports/bindings/java/flightbox/src/main/java", "**/*.java"),
            ("ports/bindings/java/flightbox-test-support/src/main/java", "**/*.java"),
        ],
    ),
    "swift": ("swift", [("ports/bindings/swift/Sources/WAFlightbox", "**/*.swift")]),
    "ffi": ("c", [("ports/bindings/native_rust_ffi/include", "*.h")]),
}

ENCRYPTOR_CONTEXT = "Encryptor"
ALL_LANGUAGES = ("c", "rust", "go", "typescript", "java", "swift")


class Rule:
    """A retired name: a regular expression searched in the public declaration lines of some languages, optionally
    only inside a type whose name contains `context` (an encryptor, a finished cryptainer...)."""

    def __init__(self, languages, pattern, message, context=None, exact_context=False):
        self.languages = languages
        self.regex = re.compile(pattern)
        self.message = message
        self.context = context
        self.exact_context = exact_context

    def matches(self, language, line, enclosing_types):
        if language not in self.languages:
            return False
        if self.context is not None:
            if self.exact_context:
                if self.context not in enclosing_types:
                    return False
            elif not any(self.context in name for name in enclosing_types):
                return False
        return self.regex.search(line) is not None


RULES = [
    # The finalizing operation is finalize_cryptainer everywhere; no encryptor operation is a bare finalize or finish.
    Rule(("rust",), r"\bfn\s+(finalize|finish)\s*[<(]", "bare finalize/finish on an encryptor (finalize_cryptainer)",
         context=ENCRYPTOR_CONTEXT),
    Rule(("go",), r"^func\s+\(\s*\w*\s*\*?\w*Encryptor\w*\s*\)\s+(Finalize|Finish)\s*\(",
         "bare Finalize/Finish on an encryptor (FinalizeCryptainer)"),
    Rule(("c",), r"\bwa_(?!ffi_)\w*encryptor_(finalize|finish)\s*\(", "bare finalize/finish on an encryptor "
         "(wa_cryptainer_encryptor_finalize_cryptainer)"),
    Rule(("typescript",), r"^\s*(?:static\s+)?(finalize|finish)\s*[<(]",
         "bare finalize/finish on an encryptor (finalizeCryptainer)", context=ENCRYPTOR_CONTEXT),
    Rule(("java",), r"\b(finalize|finish)\s*\(", "bare finalize/finish on an encryptor (finalizeCryptainer)",
         context=ENCRYPTOR_CONTEXT),
    Rule(("swift",), r"\bfunc\s+(finalize|finish)\s*[<(]",
         "bare finalize/finish on an encryptor (finalizeCryptainer)", context=ENCRYPTOR_CONTEXT),
    Rule(ALL_LANGUAGES, r"\bwa_ffi_encryptor_finish\b", "wa_ffi_encryptor_finish (wa_ffi_encryptor_finalize_cryptainer)"),
    # Two creation calls select the ciphertext location.
    Rule(("rust",), r"\bfn\s+create\s*[<(]", "create as the inline Rust constructor (create_inline)",
         context="CryptainerEncryptor", exact_context=True),
    Rule(("typescript",), r"^\s*static\s+create\s*[<(]", "CryptainerEncryptor.create (createInline/createOffloaded)",
         context="CryptainerEncryptor", exact_context=True),
    Rule(ALL_LANGUAGES, r"\bciphertext_location\b", "ciphertext_location option (create_inline/create_offloaded)"),
    Rule(ALL_LANGUAGES, r"\bwa_ciphertext_location_t\b", "wa_ciphertext_location_t (create_inline/create_offloaded)"),
    Rule(ALL_LANGUAGES, r"\bpayload_ciphertext_sink\b", "payload_ciphertext_sink option (create_offloaded)"),
    Rule(("go",), r"\bPayloadSink\b", "PayloadSink option (NewOffloadedEncryptor)"),
    Rule(ALL_LANGUAGES, r"\bciphertextLocation\b", "ciphertextLocation option (createInline/createOffloaded)"),
    # Metadata is an argument.
    Rule(("typescript",), r"\bmetadataCbor\b", "metadataCbor option (CryptainerMetadata.fromWaCbor)"),
    Rule(("go",), r"^\s+Metadata\s", "Metadata option (metadata argument)", context="EncryptorOptions",
         exact_context=True),
    # Limits.
    Rule(ALL_LANGUAGES, r"\bFlightboxLimits\b", "FlightboxLimits (EncryptorLimits)"),
    Rule(ALL_LANGUAGES, r"\bkeyCipherNestingDepth\b", "keyCipherNestingDepth (maxKeyCipherNestingDepth)"),
    Rule(ALL_LANGUAGES, r"\bcborNestingDepth\b", "cborNestingDepth (maxCborNestingDepth)"),
    Rule(ALL_LANGUAGES, r"\brsaModulusMaxBits\b", "rsaModulusMaxBits (maxRsaModulusBits)"),
    Rule(ALL_LANGUAGES, r"\bDEFAULT_LIMITS\b", "DEFAULT_LIMITS (DEFAULT_ENCRYPTOR_LIMITS)"),
    Rule(("go",), r"\bLimits\b(?!\s*\()", "Limits type (EncryptorLimits)"),
    Rule(("go",), r"\bNewLimits\b", "NewLimits (NewEncryptorLimits)"),
    Rule(("go",), r"\bDefaultLimits\b", "DefaultLimits (DefaultEncryptorLimits)"),
    # Helpers.
    Rule(ALL_LANGUAGES, r"\bencryptInOneCall\b", "encryptInOneCall (encryptPayloadInOneCall)"),
    Rule(ALL_LANGUAGES, r"\bencryptFileToCryptainer\b", "encryptFileToCryptainer (encryptToFiles)"),
    Rule(ALL_LANGUAGES, r"\bnormalizedBasename\b", "normalizedBasename (normalizedCryptainerBasename)"),
    # Encryptor creation and finished cryptainers.
    Rule(("go",), r"\bNewEncryptor\b", "NewEncryptor (NewInlineEncryptor/NewOffloadedEncryptor)"),
    Rule(("go",), r"^func\s+\([^)]*\)\s+Format\s*\(", "Format() (DocumentFormat())"),
    Rule(("go",), r"^\s+Format\s", "Format option (DocumentFormat)", context="EncryptorOptions", exact_context=True),
    Rule(("rust",), r"\bfn\s+write_cryptainer\s*[<(]", "write_cryptainer on the finished cryptainer (write_to)",
         context="FinishedCryptainer", exact_context=True),
    Rule(("rust",), r"\bfn\s+encrypt_payload_chunk\s*[<(]", "encrypt_payload_chunk (encrypt_chunk)",
         context=ENCRYPTOR_CONTEXT),
    Rule(("c",), r"\bwa_cryptainer_encryptor_encrypt_payload_chunk\b",
         "wa_cryptainer_encryptor_encrypt_payload_chunk (wa_cryptainer_encryptor_encrypt_chunk)"),
    Rule(("c",), r"\bwa_cryptainer_encryptor_create\s*\(",
         "wa_cryptainer_encryptor_create (wa_cryptainer_encryptor_create_inline/_create_offloaded)"),
    Rule(("typescript",), r"^\s*(?:readonly\s+)?cryptainer\s*\??\s*:", "cryptainer field (document)",
         context="FinishedCryptainer", exact_context=True),
]

# Type openers, giving the name of the enclosing type of the declarations that follow until the matching brace.
_RUST_IMPL_REGEX = re.compile(r"\bimpl\b(?:\s*<.*?>)?\s+(?:[\w:]+(?:<.*?>)?\s+for\s+)?(?:[\w]+::)*(\w+)")
_RUST_TYPE_REGEX = re.compile(r"\b(?:struct|enum|trait|union|mod)\s+(\w+)")
_TYPE_OPENER_REGEXES = {
    "rust": [_RUST_IMPL_REGEX, _RUST_TYPE_REGEX],
    "java": [re.compile(r"\b(?:class|interface|enum|record)\s+(\w+)")],
    "swift": [re.compile(r"\b(?:class|struct|enum|extension|actor|protocol)\s+(\w+)")],
    "typescript": [re.compile(r"\b(?:class|interface|namespace)\s+(\w+)")],
    "go": [re.compile(r"^type\s+(\w+)\s+(?:struct|interface)\b")],
    "c": [],
}

_GO_EXPORTED_DECLARATION_REGEX = re.compile(
    r"^(?:func\s+(?:\([^)]*\)\s*)?[A-Z]|type\s+[A-Z]|(?:const|var)\s+[A-Z]|\t[A-Z]\w*(?:[\s,=(]|$))"
)


def _strip_strings(line):
    """Remove the contents of string literals (and of short character literals), so that braces and names in them
    are not seen."""
    line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
    line = re.sub(r"'(?:\\.|[^'\\])'", "''", line)
    return re.sub(r"`(?:\\.|[^`\\])*`", "``", line)


def iterate_code_lines(text):
    """Yield (line number, line without comments nor string contents) for each line of a C-like source."""
    in_block_comment = False
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = ""
        remainder = raw_line
        while remainder:
            if in_block_comment:
                end = remainder.find("*/")
                if end < 0:
                    remainder = ""
                    break
                remainder = remainder[end + 2:]
                in_block_comment = False
                continue
            remainder = _strip_strings(remainder)
            line_comment = remainder.find("//")
            block_comment = remainder.find("/*")
            if block_comment >= 0 and (line_comment < 0 or block_comment < line_comment):
                line += remainder[:block_comment]
                remainder = remainder[block_comment + 2:]
                in_block_comment = True
                continue
            if line_comment >= 0:
                line += remainder[:line_comment]
            else:
                line += remainder
            remainder = ""
        yield line_number, line


def _is_public_declaration(language, line, enclosing_types, in_go_block=False):
    stripped = line.strip()
    if not stripped:
        return False
    if language == "c":
        return True
    if language == "rust":
        return re.match(r"\s*pub\s", line) is not None
    if language == "go":
        # Indented exported names are struct or interface members, or members of a const or var block.
        return _GO_EXPORTED_DECLARATION_REGEX.match(line) is not None and (
            not line.startswith("\t") or bool(enclosing_types) or in_go_block
        )
    if language == "typescript":
        return re.match(r"\s*(?:private|#)", line) is None
    if language == "java":
        return re.search(r"\b(?:public|protected)\b", line) is not None
    if language == "swift":
        return re.search(r"\b(?:public|open)\b", line) is not None
    raise ValueError("unknown language %r" % language)


def find_retired_names(language, text):
    """Return the findings (line number, message, line) of one declaration file of the given language."""
    findings = []
    type_stack = []  # (type name, brace depth inside its body)
    pending_type = None
    depth = 0
    in_go_block = False
    for line_number, line in iterate_code_lines(text):
        if language == "go":
            if re.match(r"(?:const|var)\s*\($", line.rstrip()):
                in_go_block = True
            elif in_go_block and line.startswith(")"):
                in_go_block = False
        for regex in _TYPE_OPENER_REGEXES[language]:
            match = regex.search(line)
            if match:
                pending_type = match.group(1)
                break
        enclosing_types = [name for name, _ in type_stack]
        if pending_type is not None and language in ("go",) and "{" not in line:
            pending_type = None
        if _is_public_declaration(language, line, enclosing_types, in_go_block):
            for rule in RULES:
                if rule.matches(language, line, enclosing_types):
                    findings.append((line_number, rule.message, line.strip()))
        for character in line:
            if character == "{":
                depth += 1
                if pending_type is not None:
                    type_stack.append((pending_type, depth))
                    pending_type = None
            elif character == "}":
                while type_stack and type_stack[-1][1] >= depth:
                    type_stack.pop()
                depth -= 1
            elif character == ";" and pending_type is not None and language in ("rust", "typescript", "swift"):
                pending_type = None  # a declaration without a body (`struct Unit;`, `mod name;`)
    return findings


def collect_tree_files(tree, root):
    language, locations = TREES[tree]
    files = []
    for directory, pattern in locations:
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.glob(pattern)):
            if tree == "go" and path.name.endswith("_test.go"):
                continue
            files.append(path)
    return language, files


def check_trees(trees, root, output=sys.stdout):
    """Check the given trees; return the exit status (0 clean, 1 retired names found, 2 a tree has no files)."""
    status = 0
    for tree in trees:
        language, files = collect_tree_files(tree, root)
        if not files:
            hint = " (build the TypeScript package first)" if tree == "typescript" else ""
            print("%s: no declaration file found%s" % (tree, hint), file=output)
            status = max(status, 2)
            continue
        finding_count = 0
        for path in files:
            text = path.read_text(encoding="utf-8")
            for line_number, message, line in find_retired_names(language, text):
                print("%s:%d: retired name, %s: %s" % (path, line_number, message, line), file=output)
                finding_count += 1
        if finding_count:
            status = max(status, 1)
        print("%s: %d file(s) checked, %d retired name(s)" % (tree, len(files), finding_count), file=output)
    return status


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--tree", action="append", choices=sorted(TREES), help="tree to check (repeatable; all trees "
                        "by default)")
    parser.add_argument("--root", type=Path, default=REPOSITORY_ROOT, help="repository root")
    arguments = parser.parse_args(argv)
    trees = arguments.tree or list(TREES)
    return check_trees(trees, arguments.root)


if __name__ == "__main__":
    sys.exit(main())
