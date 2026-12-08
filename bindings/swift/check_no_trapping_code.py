#!/usr/bin/env python3
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Refuse the Swift constructs that trap, in the Swift sources of the library (design D13, "No traps"): force unwraps
and implicitly unwrapped optionals (a postfix `!`), `try!`, `as!`, and calls of `fatalError`, `precondition`,
`preconditionFailure`, `assert` and `assertionFailure`. Comments and string literals are blanked out first, so that
they may mention these.

Usage:
    check_no_trapping_code.py [DIRECTORY]   check every .swift file under DIRECTORY (default: Sources/ next to this
                                            script), exit status 1 when anything is found
    check_no_trapping_code.py --self-test   check that the lint refuses and accepts its sample lines
"""

import pathlib
import re
import sys

TRAPPING_CALL_PATTERN = re.compile(
    r"\b(fatalError|precondition|preconditionFailure|assert|assertionFailure)\s*\("
)
FORCED_KEYWORD_PATTERN = re.compile(r"\b(try|as)\s*!")
# A `!` right after an identifier, a closing bracket or `?`, and not starting `!=` or `!==`: a force unwrap, or an
# implicitly unwrapped optional in a type
POSTFIX_EXCLAMATION_PATTERN = re.compile(r"[\w)\]?>]!(?!=)")


def blank_comments_and_strings(source):
    """The source with the content of comments and string literals replaced by spaces, newlines kept."""
    output = []
    index = 0
    length = len(source)
    comment_depth = 0
    while index < length:
        character = source[index]
        if comment_depth:
            if source.startswith("*/", index):
                comment_depth -= 1
                output.append("  ")
                index += 2
            elif source.startswith("/*", index):
                comment_depth += 1
                output.append("  ")
                index += 2
            else:
                output.append("\n" if character == "\n" else " ")
                index += 1
        elif source.startswith("//", index):
            end = source.find("\n", index)
            end = length if end == -1 else end
            output.append(" " * (end - index))
            index = end
        elif source.startswith("/*", index):
            comment_depth = 1
            output.append("  ")
            index += 2
        elif character == '"' or (character == "#" and re.match(r'#+"', source[index:])):
            index = _skip_string_literal(source, index, output)
        else:
            output.append(character)
            index += 1
    return "".join(output)


def _skip_string_literal(source, index, output):
    """Blank the string literal starting at `index` (raw delimiters and multi-line form included)."""
    hash_count = 0
    while source[index + hash_count] == "#":
        hash_count += 1
    quote_start = index + hash_count
    multi_line = source.startswith('"""', quote_start)
    opening = '"""' if multi_line else '"'
    closing = opening + "#" * hash_count
    escape = "\\" + "#" * hash_count
    position = quote_start + len(opening)
    output.append('"')
    while position < len(source):
        if source.startswith(escape + "(", position):
            # An interpolation: its content is code, checked like the rest
            output.append(" " * len(escape) + "(")
            position = _copy_interpolation(source, position + len(escape) + 1, output)
        elif source.startswith(escape, position) and position + len(escape) < len(source):
            # An escape: its next character never ends the literal
            output.append(" " * (len(escape) + 1))
            position += len(escape) + 1
        elif source.startswith(closing, position):
            output.append('"' + " " * (len(closing) - 1))
            return position + len(closing)
        else:
            output.append("\n" if source[position] == "\n" else " ")
            position += 1
    return position


def _copy_interpolation(source, position, output):
    """Copy the code of an interpolation up to its closing parenthesis, blanking the string literals inside it."""
    depth = 1
    while position < len(source):
        character = source[position]
        if character == '"' or (character == "#" and re.match(r'#+"', source[position:])):
            position = _skip_string_literal(source, position, output)
            continue
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        output.append(character)
        position += 1
        if depth == 0:
            break
    return position


def findings_of_source(source):
    """(line number, message) of every trapping construct of a Swift source."""
    findings = []
    for line_number, line in enumerate(blank_comments_and_strings(source).split("\n"), start=1):
        for match in TRAPPING_CALL_PATTERN.finditer(line):
            findings.append((line_number, "call of %s" % match.group(1)))
        for match in FORCED_KEYWORD_PATTERN.finditer(line):
            findings.append((line_number, "%s!" % match.group(1)))
        stripped_of_forced_keywords = FORCED_KEYWORD_PATTERN.sub(" ", line)
        if POSTFIX_EXCLAMATION_PATTERN.search(stripped_of_forced_keywords):
            findings.append((line_number, "postfix ! (force unwrap or implicitly unwrapped optional)"))
    return findings


SAMPLES_REFUSED = [
    "let value = optional!",
    "let count = items.first!.count",
    "let value = dictionary[key]!",
    "let value = call()!",
    "var name: String!",
    "let data = try! load()",
    "let text = value as! String",
    'fatalError("unreachable")',
    "precondition(count > 0)",
    "preconditionFailure()",
    "assert(isOpen)",
    "assertionFailure()",
    "let value = optional?.member!",
    'let text = "count: \\(optional!)"',
    'let text = "name: \\(lookup("key")!)"',
]
SAMPLES_ACCEPTED = [
    "if value != nil { }",
    "if !isOpen { }",
    "guard !bytes.isEmpty else { return }",
    "let both = !first && !second",
    "if left !== right { }",
    'let text = "fatalError(\\"x\\") value! try!"',
    "// a comment with value! and fatalError() and try!",
    "/* a block comment with precondition(x) /* nested */ and as! */",
    'let raw = #"precondition("x")! as! y"#',
    'let lines = """\n    fatalError() x!\n    """',
    "let message = \"\\(value) done\"",
    "#if !os(Linux)",
    "let assertion = assertionCount",
    "if case .open = state, !isDelivering { }",
]


def self_test():
    failures = []
    for sample in SAMPLES_REFUSED:
        if not findings_of_source(sample):
            failures.append("not refused: %s" % sample)
    for sample in SAMPLES_ACCEPTED:
        findings = findings_of_source(sample)
        if findings:
            failures.append("refused: %r (%s)" % (sample, findings))
    for failure in failures:
        print("self-test FAILED, " + failure, file=sys.stderr)
    if failures:
        return 1
    print("self-test passed: %d samples refused, %d accepted" % (len(SAMPLES_REFUSED), len(SAMPLES_ACCEPTED)))
    return 0


def main(arguments):
    if arguments == ["--self-test"]:
        return self_test()
    if len(arguments) > 1:
        print(__doc__, file=sys.stderr)
        return 2
    directory = pathlib.Path(arguments[0]) if arguments else pathlib.Path(__file__).resolve().parent / "Sources"
    source_files = sorted(directory.rglob("*.swift"))
    if not source_files:
        print("error: no Swift source under %s" % directory, file=sys.stderr)
        return 2
    finding_count = 0
    for source_file in source_files:
        for line_number, message in findings_of_source(source_file.read_text(encoding="utf-8")):
            print("%s:%d: %s" % (source_file, line_number, message), file=sys.stderr)
            finding_count += 1
    if finding_count:
        print("%d trapping constructs found" % finding_count, file=sys.stderr)
        return 1
    print("no trapping construct in %d Swift files under %s" % (len(source_files), directory))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
