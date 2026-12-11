"""Check that `unsafe` code of the shipped crate appears only in its two edge modules (design D5).

Checked:
- no `unsafe` keyword in `wa_flightbox_ffi/src/` or `build.rs` outside `src/c_abi.rs` and `src/jni_edge.rs`, comments
  and string literals excluded;
- `#![deny(unsafe_code)]` at the crate root;
- `#[allow(unsafe_code)]` only right before the declarations of the modules `c_abi` and `jni_edge` in `src/lib.rs`,
  and nowhere else.

Test binaries under `tests/` are not shipped and may use `unsafe` (to call the C ABI, or for a recording allocator).
Exit status 0 when the placement is respected, 1 otherwise, each offending line being printed.
"""

import pathlib
import re
import sys

CRATE_DIRECTORY = pathlib.Path(__file__).resolve().parent / "wa_flightbox_ffi"
EDGE_MODULE_FILES = {"src/c_abi.rs", "src/jni_edge.rs"}
EDGE_MODULE_NAMES = {"c_abi", "jni_edge"}

UNSAFE_KEYWORD = re.compile(r"\bunsafe\b")
ALLOW_UNSAFE_CODE = re.compile(r"#\s*\[\s*allow\s*\([^)]*\bunsafe_code\b")
DENY_UNSAFE_CODE_AT_ROOT = re.compile(r"#!\s*\[\s*deny\s*\([^)]*\bunsafe_code\b")
MODULE_DECLARATION = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")


def code_without_comments_and_strings(source: str) -> list[str]:
    """The lines of `source` with comments, string literals and character literals blanked, line numbers kept."""
    index = 0
    length = len(source)
    block_comment_depth = 0
    output = []
    while index < length:
        character = source[index]
        following = source[index + 1] if index + 1 < length else ""
        if block_comment_depth:
            if character == "*" and following == "/":
                block_comment_depth -= 1
                index += 2
                continue
            if character == "/" and following == "*":
                block_comment_depth += 1
                index += 2
                continue
            output.append("\n" if character == "\n" else " ")
            index += 1
            continue
        if character == "/" and following == "/":
            while index < length and source[index] != "\n":
                index += 1
            continue
        if character == "/" and following == "*":
            block_comment_depth = 1
            index += 2
            continue
        raw_string = re.match(r'b?r(#*)"', source[index:])
        if raw_string and (index == 0 or not (source[index - 1].isalnum() or source[index - 1] == "_")):
            terminator = '"' + raw_string.group(1)
            end = source.find(terminator, index + raw_string.end())
            end = length if end < 0 else end + len(terminator)
            output.append("".join("\n" if c == "\n" else " " for c in source[index:end]))
            index = end
            continue
        if character == '"':
            index += 1
            while index < length and source[index] != '"':
                if source[index] == "\\":
                    index += 1
                output.append("\n" if index < length and source[index] == "\n" else " ")
                index += 1
            index += 1
            continue
        character_literal = re.match(r"'(\\.[^']*|[^'\\])'", source[index:])
        if character_literal:
            index += character_literal.end()
            output.append(" ")
            continue
        output.append(character)
        index += 1
    return "".join(output).split("\n")


def main() -> int:
    problems = []
    checked_files = sorted(CRATE_DIRECTORY.glob("src/**/*.rs")) + [CRATE_DIRECTORY / "build.rs"]
    for path in checked_files:
        relative_path = path.relative_to(CRATE_DIRECTORY).as_posix()
        lines = code_without_comments_and_strings(path.read_text(encoding="utf-8"))
        for line_number, line in enumerate(lines, start=1):
            if UNSAFE_KEYWORD.search(line) and relative_path not in EDGE_MODULE_FILES:
                problems.append(f"{relative_path}:{line_number}: `unsafe` outside the edge modules: {line.strip()}")
            if ALLOW_UNSAFE_CODE.search(line):
                following_lines = [following for following in lines[line_number:] if following.strip()]
                declaration = MODULE_DECLARATION.match(following_lines[0]) if following_lines else None
                if relative_path != "src/lib.rs" or not declaration or declaration.group(1) not in EDGE_MODULE_NAMES:
                    problems.append(
                        f"{relative_path}:{line_number}: `allow(unsafe_code)` not right before an edge module: "
                        f"{line.strip()}"
                    )
    crate_root = code_without_comments_and_strings((CRATE_DIRECTORY / "src" / "lib.rs").read_text(encoding="utf-8"))
    if not any(DENY_UNSAFE_CODE_AT_ROOT.search(line) for line in crate_root):
        problems.append("src/lib.rs: `#![deny(unsafe_code)]` missing at the crate root")
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} misplaced unsafe code item(s)")
        return 1
    print(f"unsafe code only in {', '.join(sorted(EDGE_MODULE_FILES))} ({len(checked_files)} files checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
