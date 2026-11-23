"""Check that the committed C header `include/wa_flightbox_ffi.h` is the one cbindgen generates from the crate.

The cbindgen command is taken from the `CBINDGEN` environment variable, else from the PATH; CI pins cbindgen 0.29.4.
Exit status: 0 when the header is fresh, 1 when it differs (a unified diff is printed), 2 when cbindgen is missing or
fails. Regenerate with:

    cbindgen --config cbindgen.toml --crate wa_flightbox_ffi --output include/wa_flightbox_ffi.h
"""

import difflib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

WORKSPACE_DIRECTORY = pathlib.Path(__file__).resolve().parent
COMMITTED_HEADER = WORKSPACE_DIRECTORY / "include" / "wa_flightbox_ffi.h"
EXPECTED_CBINDGEN_VERSION = "0.29.4"


def main() -> int:
    cbindgen = os.environ.get("CBINDGEN") or shutil.which("cbindgen")
    if not cbindgen:
        print("cbindgen not found: set CBINDGEN or put cbindgen on the PATH", file=sys.stderr)
        return 2
    version = subprocess.run([cbindgen, "--version"], capture_output=True, text=True, check=False).stdout.strip()
    if EXPECTED_CBINDGEN_VERSION not in version:
        print(f"warning: {version!r} is not cbindgen {EXPECTED_CBINDGEN_VERSION}, the output may differ", file=sys.stderr)
    with tempfile.TemporaryDirectory() as temporary_directory:
        generated_header = pathlib.Path(temporary_directory) / "wa_flightbox_ffi.h"
        completed = subprocess.run(
            [cbindgen, "--config", "cbindgen.toml", "--crate", "wa_flightbox_ffi", "--output", str(generated_header)],
            cwd=WORKSPACE_DIRECTORY,
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0 or not generated_header.exists():
            print(completed.stderr, file=sys.stderr)
            print("cbindgen failed", file=sys.stderr)
            return 2
        generated = generated_header.read_text(encoding="utf-8").splitlines(keepends=True)
    committed = COMMITTED_HEADER.read_text(encoding="utf-8").splitlines(keepends=True)
    if generated == committed:
        print(f"{COMMITTED_HEADER.name} is fresh")
        return 0
    sys.stdout.writelines(
        difflib.unified_diff(committed, generated, fromfile="committed header", tofile="generated header")
    )
    print(f"\n{COMMITTED_HEADER.name} is stale: regenerate it with cbindgen (see this script's docstring)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
