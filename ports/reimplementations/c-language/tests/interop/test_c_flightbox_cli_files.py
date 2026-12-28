# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Output file handling of the C CLI: --force replaces existing outputs only once the new ones are complete (an
existing recording is never lost on failure, a replaced payload file being put back when its cryptainer cannot be
replaced), files created by a failed run are deleted, outputs that are one of the input files are refused (whatever
the spelling of their path), files of any name are reachable, output names are in Unicode NFC, stdin is usable
once, and chunk sizes are strict decimal numbers.

Encryption failures after the outputs are created are provoked with a directory as input file, which opens but
cannot be read on POSIX systems. Outputs are written to temporary files, renamed at the end, with or without --force:
an interrupted run (killed while it waits for its input on stdin) leaves no partial output, and an output appearing
during a run is kept.
"""

import importlib.util
import os
import re
import stat
import sys
import time
import unicodedata

import pytest

from c_flightbox_interop_support import C_UNIT_TESTS_DIR, TOOL_TIMEOUT, list_data_streams, stop_process

CRYPTAINER_SUFFIXES = {"json": ".crypt.json", "cbor": ".crypt.cbor"}
PROFILE_FILENAME = "profile.cbor"
INPUT_FILENAME = "input.bin"

# "Caf\u00e9" with U+00E9 (NFC), and with "e" followed by U+0301 (NFD)
NFC_CAFE = "Caf\u00e9"
NFD_CAFE = "Cafe\u0301"
# Output basenames in NFD, and their NFC forms, which every tool and wacryptolib give to their outputs (CLI
# specification section 2.5): Latin, Vietnamese (two marks on a letter, in canonical order) and Hangul (conjoining
# jamo, composed into syllables by the algorithm of Unicode rather than by tables)
NFD_OUTPUT_BASENAMES = {
    "latin": (NFD_CAFE, NFC_CAFE),
    "vietnamese": ("Tie\u0302\u0301ng Vie\u0323\u0302t", "Ti\u1ebfng Vi\u1ec7t"),
    "hangul": ("\u1112\u1161\u11ab\u1100\u116e\u11a8\u110b\u1165", "\ud55c\uad6d\uc5b4"),
}


def _get_valid_profile_bytes():
    spec = importlib.util.spec_from_file_location(
        "generate_device_profile_samples", C_UNIT_TESTS_DIR / "generate_device_profile_samples.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    (sample,) = [
        sample for sample in module.collect_device_profile_samples() if sample["name"] == "minimal_rsa_authenticator"
    ]
    return sample["data"]


VALID_PROFILE_BYTES = _get_valid_profile_bytes()


def _prepare(work_dir, input_bytes=b"first recording " * 100):
    (work_dir / PROFILE_FILENAME).write_bytes(VALID_PROFILE_BYTES)
    (work_dir / INPUT_FILENAME).write_bytes(input_bytes)


def _list_files(work_dir):
    return sorted(path.name for path in work_dir.iterdir())


def _list_created_files(c_build, work_dir):
    """The names of the files of a directory, as the tools of a build created them. The JVM of macOS creates files
    under decomposed names (NFD), whatever the names that the Java tools give it, so these are compared in NFC."""
    file_names = _list_files(work_dir)
    if c_build.implementation == "java" and sys.platform == "darwin":
        file_names = sorted(unicodedata.normalize("NFC", name) for name in file_names)
    return file_names


def _skip_unless_normalization_forms_kept(directory):
    """Skip the running test on a file system that converts names to a normalization form (as HFS+ does)."""
    probe_dir = directory / "normalization_probe"
    try:
        probe_dir.mkdir()
        (probe_dir / NFD_CAFE).write_bytes(b"")
        (probe_dir / NFC_CAFE).write_bytes(b"")
        listed_names = os.listdir(probe_dir)
    except (OSError, UnicodeError):
        pytest.skip("File system without such names")
    for name in listed_names:
        os.remove(probe_dir / name)
    probe_dir.rmdir()
    if sorted(listed_names) != sorted([NFD_CAFE, NFC_CAFE]):
        pytest.skip("File system converting names to another normalization form")


def _get_output_names(basename, document_format):
    cryptainer_name = basename + CRYPTAINER_SUFFIXES[document_format]
    return cryptainer_name, cryptainer_name + ".payload"


def _skip_unless_c_file_handling(c_build, subject):
    """Skip the test unless the CLI of this build follows the C file handling of section 3.6 of the CLI specification
    for `subject`: C, Go and native Rust builds do (section 7 of the CLI specification)."""
    if c_build.target_architecture != "native":
        pytest.skip("WASI has no permission bits, nor read-only attribute (section 5 of the CLI specification)")
    if c_build.implementation not in ("c", "go", "rust"):
        pytest.skip("The %s CLI differs from the C CLI on %s" % (c_build.implementation, subject))


def _skip_unless_temporary_outputs(c_build):
    """Skip the test unless the CLI of this build writes the outputs of the cryptainer formats to temporary files
    without --force too (section 3.6 of the CLI specification)."""
    if c_build.implementation in ("java", "swift"):
        pytest.skip(
            "The %s CLI writes the cryptainer formats at their final paths without --force (section 7 of the CLI "
            "specification)" % c_build.implementation
        )


def _start_encryption(c_build, document_format, work_dir, log_dir, *extra_arguments):
    """Start an encryption of stdin, which waits for its input: (process, path of its stdout, path of its stderr)."""
    stdout_path, stderr_path = log_dir / "stdout.txt", log_dir / "stderr.txt"
    process = c_build.start_cli(
        "-",
        "-p",
        PROFILE_FILENAME,
        "--format",
        document_format,
        "-o",
        "out",
        *extra_arguments,
        cwd=work_dir,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
    )
    return process, stdout_path, stderr_path


def _wait_for_any_path(process, paths, timeout=60):
    """Wait until one of the paths exists (a dangling link included), or the process ends; whether a path exists."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(os.path.lexists(path) for path in paths):
            return True
        if process.poll() is not None:
            break
        time.sleep(0.02)
    return any(os.path.lexists(path) for path in paths)


def _skip_unless_drop_box_handling(c_build):
    """Skip the test unless the CLI of this build sees a directory that cannot be opened as having nothing to flush
    (section 3.6, step 7)."""
    if c_build.implementation in ("java", "swift"):
        pytest.skip(
            "The %s CLI fails to synchronize a directory that cannot be opened (section 7 of the CLI specification)"
            % c_build.implementation
        )


def _encrypt(c_build, document_format, work_dir, *extra_arguments, input_name=INPUT_FILENAME):
    return c_build.run_cli(
        input_name, "-p", PROFILE_FILENAME, "--format", document_format, "-o", "out", *extra_arguments, cwd=work_dir
    )


@pytest.mark.skipif(os.name == "nt", reason="A directory cannot be opened as a file on Windows")
def test_failed_forced_run_keeps_existing_outputs(c_build, document_format, tmp_path):
    _prepare(tmp_path)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    process = _encrypt(c_build, document_format, tmp_path)
    assert process.returncode == 0, process.stderr
    old_cryptainer = (tmp_path / cryptainer_name).read_bytes()
    old_payload = (tmp_path / payload_name).read_bytes()
    files_before = _list_files(tmp_path)

    (tmp_path / "unreadable").mkdir()
    for extra_arguments in [("--force",), ("--force", "--bundle")]:
        process = _encrypt(c_build, document_format, tmp_path, *extra_arguments, input_name="unreadable")
        stderr = process.stderr.decode(errors="replace")
        assert process.returncode == 1 and "cannot read the input file" in stderr, stderr
        assert (tmp_path / cryptainer_name).read_bytes() == old_cryptainer
        assert (tmp_path / payload_name).read_bytes() == old_payload
        assert _list_files(tmp_path) == sorted(files_before + ["unreadable"])  # No temporary file left


@pytest.mark.skipif(os.name == "nt", reason="A directory cannot be opened as a file on Windows")
def test_failed_run_deletes_created_outputs(c_build, document_format, tmp_path):
    _prepare(tmp_path)
    (tmp_path / "unreadable").mkdir()
    files_before = _list_files(tmp_path)
    for extra_arguments in [(), ("--bundle",)]:
        process = _encrypt(c_build, document_format, tmp_path, *extra_arguments, input_name="unreadable")
        assert process.returncode == 1, process.stderr
        assert _list_files(tmp_path) == files_before


def test_successful_forced_run_replaces_outputs(c_build, document_format, tmp_path):
    _prepare(tmp_path)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    assert _encrypt(c_build, document_format, tmp_path).returncode == 0
    old_payload = (tmp_path / payload_name).read_bytes()

    process = _encrypt(c_build, document_format, tmp_path)  # Without --force: refused, nothing changed
    assert process.returncode == 1 and b"already exists" in process.stderr, process.stderr
    assert (tmp_path / payload_name).read_bytes() == old_payload

    (tmp_path / INPUT_FILENAME).write_bytes(b"second recording, longer " * 300)
    process = _encrypt(c_build, document_format, tmp_path, "--force")
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode().split() == [cryptainer_name, payload_name]
    new_payload = (tmp_path / payload_name).read_bytes()
    assert new_payload != old_payload and len(new_payload) > len(old_payload)
    assert _list_files(tmp_path) == sorted([INPUT_FILENAME, PROFILE_FILENAME, cryptainer_name, payload_name])


def _prepare_previous_outputs(c_build, document_format, work_dir):
    """Outputs of a first run, then another input: (cryptainer name, payload name, their bytes, the files)."""
    _prepare(work_dir)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    process = _encrypt(c_build, document_format, work_dir)
    assert process.returncode == 0, process.stderr
    (work_dir / INPUT_FILENAME).write_bytes(b"second recording, longer " * 300)
    old_cryptainer = (work_dir / cryptainer_name).read_bytes()
    old_payload = (work_dir / payload_name).read_bytes()
    return cryptainer_name, payload_name, old_cryptainer, old_payload, _list_files(work_dir)


def test_forced_run_unable_to_replace_cryptainer_restores_payload(c_build, document_format, tmp_path):
    """The cryptainer is replaced after its payload: when it cannot be, the previous payload file is back."""
    cryptainer_name, payload_name, _old_cryptainer, old_payload, files_before = _prepare_previous_outputs(
        c_build, document_format, tmp_path
    )
    # A file cannot be renamed over a directory, on any system
    os.remove(tmp_path / cryptainer_name)
    (tmp_path / cryptainer_name).mkdir()
    (tmp_path / cryptainer_name / "kept").write_bytes(b"kept")

    # With --bundle too, what is at the path of the payload file belongs to the cryptainer being replaced
    for extra_arguments in [("--force",), ("--force", "--bundle")]:
        process = _encrypt(c_build, document_format, tmp_path, *extra_arguments)
        assert process.returncode == 1, process.stderr
        assert b"cannot replace " + cryptainer_name.encode() in process.stderr, process.stderr
        assert process.stdout == b""
        assert (tmp_path / payload_name).read_bytes() == old_payload
        assert _list_files(tmp_path / cryptainer_name) == ["kept"]
        assert _list_files(tmp_path) == files_before  # Neither temporary nor backup file left

    # Without a previous payload file, the new one does not stay next to what is not its cryptainer
    os.remove(tmp_path / payload_name)
    process = _encrypt(c_build, document_format, tmp_path, "--force")
    assert process.returncode == 1 and b"cannot replace " + cryptainer_name.encode() in process.stderr, process.stderr
    assert _list_files(tmp_path) == sorted(set(files_before) - {payload_name})


@pytest.mark.parametrize("is_forced", [False, True], ids=["new", "forced"])
def test_run_without_free_temporary_name_tells_leftovers_can_be_deleted(c_build, document_format, tmp_path, is_forced):
    """The 1000 temporary names of an output are taken (by interrupted runs): the existing outputs are kept, and the
    error tells that the leftover files can be deleted, with or without --force."""
    if is_forced:
        cryptainer_name, payload_name, old_cryptainer, old_payload, _files = _prepare_previous_outputs(
            c_build, document_format, tmp_path
        )
    else:
        _skip_unless_temporary_outputs(c_build)
        _prepare(tmp_path)
        cryptainer_name, payload_name = _get_output_names("out", document_format)
    for output_name in (cryptainer_name, payload_name):
        for number in range(1000):
            (tmp_path / ("%s.tmp-%03d" % (output_name, number))).write_bytes(b"")
    files_before = _list_files(tmp_path)

    process = _encrypt(c_build, document_format, tmp_path, *(("--force",) if is_forced else ()))
    stderr = process.stderr.decode(errors="replace")
    assert process.returncode == 1, stderr
    (output_name,) = [name for name in (cryptainer_name, payload_name) if "cannot create %s " % name in stderr]
    assert "Error: cannot create %s (temporary file)" % output_name in stderr, stderr
    if c_build.implementation in ("c", "rust", "go"):  # Java and Swift do not print the hint
        assert "  the %s.tmp-NNN files left by interrupted runs can be deleted" % output_name in stderr, stderr
    if is_forced:
        assert (tmp_path / cryptainer_name).read_bytes() == old_cryptainer
        assert (tmp_path / payload_name).read_bytes() == old_payload
    assert _list_files(tmp_path) == files_before


@pytest.mark.skipif(os.name != "nt", reason="Open files and read-only files can be replaced on POSIX systems")
@pytest.mark.parametrize("locked_output", ["cryptainer", "payload"])
@pytest.mark.parametrize("lock", ["open", "read-only"])
def test_forced_run_keeps_previous_outputs_locked_on_windows(c_build, document_format, tmp_path, locked_output, lock):
    is_read_only_checked = c_build.target_architecture == "native" and c_build.implementation in ("c", "go", "rust")
    if (locked_output, lock) == ("payload", "read-only"):
        # The Java CLI moves it aside and replaces it, then warns that it cannot delete it (section 7)
        _skip_unless_c_file_handling(c_build, "read-only payload files")
    cryptainer_name, payload_name, old_cryptainer, old_payload, files_before = _prepare_previous_outputs(
        c_build, document_format, tmp_path
    )
    locked_path = tmp_path / (cryptainer_name if locked_output == "cryptainer" else payload_name)
    if lock == "open":
        with open(locked_path, "rb"):  # Not shared for deletion: the file can be neither renamed nor replaced
            process = _encrypt(c_build, document_format, tmp_path, "--force")
    else:
        os.chmod(locked_path, stat.S_IREAD)
        process = _encrypt(c_build, document_format, tmp_path, "--force")
        os.chmod(locked_path, stat.S_IREAD | stat.S_IWRITE)
    assert process.returncode == 1 and b"cannot replace " + locked_path.name.encode() in process.stderr, process.stderr
    if lock == "read-only" and is_read_only_checked:  # Refused before anything is moved
        assert b"cannot replace %s (read-only file)" % locked_path.name.encode() in process.stderr, process.stderr
    assert (tmp_path / cryptainer_name).read_bytes() == old_cryptainer
    assert (tmp_path / payload_name).read_bytes() == old_payload
    assert _list_files(tmp_path) == files_before

    process = _encrypt(c_build, document_format, tmp_path, "--force")  # Replaceable once unlocked
    assert process.returncode == 0, process.stderr
    assert (tmp_path / cryptainer_name).read_bytes() != old_cryptainer
    assert len((tmp_path / payload_name).read_bytes()) > len(old_payload)
    assert _list_files(tmp_path) == files_before


FORCED_REPLACEMENT_ROUNDS = 100


@pytest.mark.skipif(os.name != "nt", reason="A transient hold of a fresh file by the system is seen on Windows only")
def test_forced_runs_replace_fresh_outputs_on_windows(c_build, document_format, tmp_path):
    """Outputs just written, then read, are replaced by a forced run, round after round: on Windows, the system can
    hold a fresh file for a moment (an antivirus, the indexer), which a replacing rename has to outlast
    (___REVIEW_PARITY_RUST.md RS-PAR-1: the Rust tool failed about 7% of such runs with "cannot replace")."""
    if c_build.target_architecture != "native":
        pytest.skip("Limited to the native builds, for its duration")
    _prepare(tmp_path)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    expected_files = sorted([INPUT_FILENAME, PROFILE_FILENAME, cryptainer_name, payload_name])
    failures = []
    for round_number in range(FORCED_REPLACEMENT_ROUNDS):
        for name in (cryptainer_name, payload_name):
            if os.path.lexists(tmp_path / name):
                os.remove(tmp_path / name)
        process = _encrypt(c_build, document_format, tmp_path)
        assert process.returncode == 0, process.stderr
        for name in (cryptainer_name, payload_name):
            (tmp_path / name).read_bytes()
        process = _encrypt(c_build, document_format, tmp_path, "--force")
        if process.returncode != 0:
            failures.append((round_number, process.returncode, process.stderr.decode(errors="replace").strip()))
        assert _list_files(tmp_path) == expected_files, round_number  # No .tmp-NNN or .old-NNN file left
    assert not failures, "%d of %d forced runs failed: %s" % (len(failures), FORCED_REPLACEMENT_ROUNDS, failures)


@pytest.mark.skipif(os.name == "nt", reason="No permission bits on Windows")
@pytest.mark.parametrize("permissions", [0o600, 0o640, 0o664])
def test_forced_run_keeps_permissions_of_replaced_outputs(c_build, document_format, tmp_path, permissions):
    """A private output does not become readable by others when replaced, whatever the umask."""
    _skip_unless_c_file_handling(c_build, "the permissions of replaced outputs")
    cryptainer_name, payload_name, old_cryptainer, old_payload, files_before = _prepare_previous_outputs(
        c_build, document_format, tmp_path
    )
    default_permissions = stat.S_IMODE(os.stat(tmp_path / cryptainer_name).st_mode)
    os.chmod(tmp_path / cryptainer_name, permissions)
    os.chmod(tmp_path / payload_name, permissions)

    process = _encrypt(c_build, document_format, tmp_path, "--force")
    assert process.returncode == 0, process.stderr
    assert (tmp_path / cryptainer_name).read_bytes() != old_cryptainer
    assert (tmp_path / payload_name).read_bytes() != old_payload
    assert stat.S_IMODE(os.stat(tmp_path / cryptainer_name).st_mode) == permissions
    assert stat.S_IMODE(os.stat(tmp_path / payload_name).st_mode) == permissions

    os.remove(tmp_path / payload_name)  # A file which replaces nothing has the default permissions
    process = _encrypt(c_build, document_format, tmp_path, "--force")
    assert process.returncode == 0, process.stderr
    assert stat.S_IMODE(os.stat(tmp_path / cryptainer_name).st_mode) == permissions
    assert stat.S_IMODE(os.stat(tmp_path / payload_name).st_mode) == default_permissions
    assert _list_files(tmp_path) == files_before


@pytest.mark.skipif(os.name == "nt", reason="No permission bits on Windows")
def test_forced_run_replaces_symlinked_outputs_by_regular_files(c_build, document_format, tmp_path):
    """A symbolic link at an output path is replaced, not written through, and its target's permissions are not
    copied: a link to a world-writable file gives a regular file with the default permissions."""
    _skip_unless_c_file_handling(c_build, "the permissions of replaced outputs")
    cryptainer_name, payload_name, old_cryptainer, old_payload, files_before = _prepare_previous_outputs(
        c_build, document_format, tmp_path
    )
    default_permissions = stat.S_IMODE(os.stat(tmp_path / cryptainer_name).st_mode)
    targets_dir = tmp_path / "targets"
    targets_dir.mkdir()
    for name, old_bytes in [(cryptainer_name, old_cryptainer), (payload_name, old_payload)]:
        target_path = targets_dir / name
        os.replace(tmp_path / name, target_path)
        os.chmod(target_path, 0o666)
        os.symlink(target_path, tmp_path / name)

    process = _encrypt(c_build, document_format, tmp_path, "--force")
    assert process.returncode == 0, process.stderr
    for name, old_bytes in [(cryptainer_name, old_cryptainer), (payload_name, old_payload)]:
        output_status = os.lstat(tmp_path / name)
        assert stat.S_ISREG(output_status.st_mode), name
        assert stat.S_IMODE(output_status.st_mode) == default_permissions, name
        assert (tmp_path / name).read_bytes() != old_bytes
        assert (targets_dir / name).read_bytes() == old_bytes  # The link's target is left as it was
        assert stat.S_IMODE(os.stat(targets_dir / name).st_mode) == 0o666
    assert _list_files(tmp_path) == sorted(files_before + ["targets"])


@pytest.mark.skipif(os.name == "nt", reason="No permission bits on Windows")
def test_new_outputs_have_default_permissions(c_build, document_format, tmp_path):
    """Outputs that replace nothing are created with 0644, narrowed by the umask: under the umask 000, they are 0644
    (under the usual 022, 0666 and 0644 would give the same files)."""
    _skip_unless_c_file_handling(c_build, "the default permissions of outputs")
    _prepare(tmp_path)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    previous_umask = os.umask(0)
    try:
        process = _encrypt(c_build, document_format, tmp_path)
        assert process.returncode == 0, process.stderr
        assert stat.S_IMODE(os.stat(tmp_path / cryptainer_name).st_mode) == 0o644
        assert stat.S_IMODE(os.stat(tmp_path / payload_name).st_mode) == 0o644
        os.remove(tmp_path / payload_name)
        process = _encrypt(c_build, document_format, tmp_path, "--force")
        assert process.returncode == 0, process.stderr
    finally:
        os.umask(previous_umask)
    assert stat.S_IMODE(os.stat(tmp_path / payload_name).st_mode) == 0o644
    assert stat.S_IMODE(os.stat(tmp_path / cryptainer_name).st_mode) == 0o644


@pytest.mark.parametrize("is_forced", [False, True], ids=["new", "forced"])
def test_interrupted_run_leaves_no_partial_output(c_build, document_format, tmp_path, is_forced):
    """A run killed while it encrypts (here, waiting for more of its input on stdin) leaves the final paths absent, or
    as they were with --force: only `.tmp-NNN` files are new (section 3.4, "Interrupted runs")."""
    _skip_unless_temporary_outputs(c_build)
    work_dir, log_dir = tmp_path / "work", tmp_path / "logs"
    work_dir.mkdir()
    log_dir.mkdir()
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    previous_outputs = {}
    if is_forced:
        _prepare_previous_outputs(c_build, document_format, work_dir)
        previous_outputs = {name: (work_dir / name).read_bytes() for name in (cryptainer_name, payload_name)}
    else:
        _prepare(work_dir)
    files_before = _list_files(work_dir)

    process, _stdout_path, stderr_path = _start_encryption(
        c_build, document_format, work_dir, log_dir, "--chunk-size", "4096", *(("--force",) if is_forced else ())
    )
    try:
        process.stdin.write(b"first chunk of a recording " * 400)
        process.stdin.flush()
        # The temporary payload file, or (by a tool writing at the final paths) the payload file itself
        watched_paths = [work_dir / (payload_name + ".tmp-000")]
        if not is_forced:
            watched_paths.append(work_dir / payload_name)
        is_started = _wait_for_any_path(process, watched_paths)
    finally:
        stop_process(process)
    assert is_started, stderr_path.read_bytes()

    for name in (cryptainer_name, payload_name):
        if is_forced:
            assert (work_dir / name).read_bytes() == previous_outputs[name], name
        else:
            assert not os.path.lexists(work_dir / name), name
    new_names = sorted(set(_list_files(work_dir)) - set(files_before))
    assert new_names, "no temporary file"
    for name in new_names:
        assert re.fullmatch(r"(%s|%s)\.tmp-[0-9]{3}" % (re.escape(cryptainer_name), re.escape(payload_name)), name), (
            new_names
        )


def test_output_appearing_during_the_run_is_kept(c_build, document_format, tmp_path):
    """Without --force, a cryptainer file created by another process during the run is kept: the final rename refuses
    to replace it, and the run leaves no other new file (section 3.5)."""
    _skip_unless_temporary_outputs(c_build)
    work_dir, log_dir = tmp_path / "work", tmp_path / "logs"
    work_dir.mkdir()
    log_dir.mkdir()
    _prepare(work_dir)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    files_before = _list_files(work_dir)

    process, stdout_path, stderr_path = _start_encryption(c_build, document_format, work_dir, log_dir)
    try:
        process.stdin.write(b"a recording " * 1000)
        process.stdin.flush()
        # Past the checks of existing outputs: the payload output exists, under its temporary name or not
        is_started = _wait_for_any_path(process, [work_dir / (payload_name + ".tmp-000"), work_dir / payload_name])
        if os.path.lexists(work_dir / cryptainer_name):  # A tool creating its cryptainer file early
            pytest.fail("the cryptainer file exists during the run")
        (work_dir / cryptainer_name).write_bytes(b"other")
        process.stdin.close()
        returncode = process.wait(timeout=TOOL_TIMEOUT)
    except BaseException:
        stop_process(process)
        raise
    stderr = stderr_path.read_bytes().decode(errors="replace")
    assert is_started, stderr
    assert returncode == 1, stderr
    assert "Error: %s already exists (use --force to overwrite it)" % cryptainer_name in stderr, stderr
    assert stdout_path.read_bytes() == b""
    assert (work_dir / cryptainer_name).read_bytes() == b"other"
    assert _list_files(work_dir) == sorted(files_before + [cryptainer_name])


@pytest.mark.parametrize("linked_output", ["cryptainer", "payload"])
def test_dangling_link_at_an_output_path_is_refused_at_the_rename(c_build, document_format, tmp_path, linked_output):
    """Without --force, a symbolic link to nothing is not an existing output (links are followed), so the run
    encrypts, then the final rename refuses to replace the link: "already exists", the link being left as it is."""
    _skip_unless_temporary_outputs(c_build)
    _prepare(tmp_path)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    link_name = cryptainer_name if linked_output == "cryptainer" else payload_name
    target_path = tmp_path / "no_such_target"
    try:
        os.symlink(target_path, tmp_path / link_name)
    except (OSError, NotImplementedError) as error:
        pytest.skip("Symbolic links cannot be created: %s" % error)
    link_target = os.readlink(tmp_path / link_name)  # With a "\?\" prefix on Windows
    files_before = _list_files(tmp_path)

    process = _encrypt(c_build, document_format, tmp_path)
    stderr = process.stderr.decode(errors="replace")
    assert process.returncode == 1, stderr
    assert "Error: %s already exists (use --force to overwrite it)" % link_name in stderr, stderr
    assert process.stdout == b""
    assert os.readlink(tmp_path / link_name) == link_target
    assert not os.path.lexists(target_path)
    assert _list_files(tmp_path) == files_before


@pytest.mark.parametrize("is_forced", [False, True], ids=["new", "forced"])
def test_runs_skip_dangling_links_at_sibling_names(c_build, document_format, tmp_path, is_forced):
    """Symbolic links to nothing at the `.tmp-000` names of both outputs, and at the `.old-000` name of the payload
    file, are names in use: the next numbers are taken, and the links are left as they are (section 3.6, step 1)."""
    if not is_forced:
        _skip_unless_temporary_outputs(c_build)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    if is_forced:
        _prepare_previous_outputs(c_build, document_format, tmp_path)
    else:
        _prepare(tmp_path)
    target_path = tmp_path / "no_such_target"
    link_names = [cryptainer_name + ".tmp-000", payload_name + ".tmp-000", payload_name + ".old-000"]
    try:
        for link_name in link_names:
            os.symlink(target_path, tmp_path / link_name)
    except (OSError, NotImplementedError) as error:
        pytest.skip("Symbolic links cannot be created: %s" % error)
    link_targets = {link_name: os.readlink(tmp_path / link_name) for link_name in link_names}
    files_before = _list_files(tmp_path)

    process = _encrypt(c_build, document_format, tmp_path, *(("--force",) if is_forced else ()))
    stderr = process.stderr.decode(errors="replace")
    assert process.returncode == 0, stderr
    assert process.stdout.decode().split() == [cryptainer_name, payload_name]
    for link_name in link_names:
        assert os.readlink(tmp_path / link_name) == link_targets[link_name], link_name
    assert not os.path.lexists(target_path)
    assert sorted(set(_list_files(tmp_path)) - {cryptainer_name, payload_name}) == sorted(
        set(files_before) - {cryptainer_name, payload_name}
    )
    for name in (cryptainer_name, payload_name):
        assert stat.S_ISREG(os.lstat(tmp_path / name).st_mode), name


def test_forced_run_skips_directories_at_sibling_names(c_build, tmp_path):
    """Empty directories at the `.tmp-000` names of both outputs, and at the `.old-000` name of the payload file, are
    names in use: the next numbers are taken, and the directories are left as they are, empty (section 3.6, step 1).
    On Windows, the exclusive creation over a directory fails with access denied, not with "file exists"."""
    if "cbor" not in c_build.document_formats:
        pytest.skip("The case runs with --format cbor")
    if os.name == "nt" and c_build.target_architecture == "native":
        if c_build.implementation == "c":
            pytest.skip(
                "The C CLI stops at a directory on Windows (___REVIEW_PARITY_C.md C-PAR-1, OpenSpec change "
                "fix-c-port-windows-sibling-names-and-suffix-spec)"
            )
        if c_build.implementation == "go":
            pytest.skip(
                "The Go CLI stops at a directory on Windows (___REVIEW_PARITY_RUST.md RS-PAR-2, OpenSpec change "
                "fix-go-port-windows-sibling-names-and-read-only-links)"
            )
    cryptainer_name, payload_name, old_cryptainer, old_payload, files_before = _prepare_previous_outputs(
        c_build, "cbor", tmp_path
    )
    directory_names = [cryptainer_name + ".tmp-000", payload_name + ".tmp-000", payload_name + ".old-000"]
    for directory_name in directory_names:
        (tmp_path / directory_name).mkdir()

    process = _encrypt(c_build, "cbor", tmp_path, "--force")
    stderr = process.stderr.decode(errors="replace")
    assert process.returncode == 0, stderr
    assert process.stdout.decode().split() == [cryptainer_name, payload_name]
    assert (tmp_path / cryptainer_name).read_bytes() != old_cryptainer
    assert len((tmp_path / payload_name).read_bytes()) > len(old_payload)
    for directory_name in directory_names:
        assert (tmp_path / directory_name).is_dir() and not os.listdir(tmp_path / directory_name), directory_name
    assert _list_files(tmp_path) == sorted(files_before + directory_names)  # No .tmp-001 or .old-001 left


@pytest.mark.skipif(os.name == "nt", reason="No permission bits on Windows")
@pytest.mark.parametrize("is_forced", [False, True], ids=["new", "forced"])
def test_write_only_output_directory(c_build, document_format, tmp_path, is_forced):
    """Outputs in a directory that can be written but not read (0300, a drop box) are created, the directory having
    nothing to flush since it cannot be opened (section 3.6, step 7); they decrypt once it can be read."""
    from test_c_flightbox_cryptainer_interop import decrypt_with_wacryptolib, get_profile
    from wacryptolib.cryptainer import load_cryptainer_from_filesystem

    if os.geteuid() == 0:
        pytest.skip("root can read any directory")
    _skip_unless_drop_box_handling(c_build)
    profile_name = "synthetic_all_payload_algos"
    (tmp_path / PROFILE_FILENAME).write_bytes(get_profile(profile_name)[3])
    payload = b"a recording in a drop box " * 300
    (tmp_path / INPUT_FILENAME).write_bytes(payload)
    box_dir = tmp_path / "box"
    box_dir.mkdir()
    cryptainer_name, payload_name = _get_output_names("box/out", document_format)
    arguments = [INPUT_FILENAME, "-p", PROFILE_FILENAME, "--format", document_format, "-o", "box/out"]
    if is_forced:
        process = c_build.run_cli(*arguments, cwd=tmp_path)
        assert process.returncode == 0, process.stderr
        (tmp_path / INPUT_FILENAME).write_bytes(payload * 2)
        payload *= 2
        arguments.append("--force")
    os.chmod(box_dir, 0o300)
    try:
        process = c_build.run_cli(*arguments, cwd=tmp_path)
    finally:
        os.chmod(box_dir, 0o700)
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode().splitlines() == [cryptainer_name, payload_name]
    assert _list_files(box_dir) == sorted(name.split("/")[1] for name in (cryptainer_name, payload_name))
    cryptainer = load_cryptainer_from_filesystem(tmp_path / cryptainer_name)
    decrypted_payload, error_types = decrypt_with_wacryptolib(cryptainer, profile_name, tmp_path / "keys")
    assert decrypted_payload == payload, error_types
    assert not error_types


def _skip_unless_windows_basename_check(c_build, is_flightbox, document_format):
    if c_build.target_architecture != "native" or c_build.implementation not in ("c", "go", "rust", "java"):
        pytest.skip("The %s CLI does not check the colons of output basenames (section 7)" % c_build.name)
    if is_flightbox and document_format != "cbor":
        pytest.skip("The flightbox format is run once per build, with its cbor cases")


@pytest.mark.skipif(os.name != "nt", reason="Alternate data streams exist on Windows only")
@pytest.mark.parametrize("is_flightbox", [False, True], ids=["cryptainer", "flightbox"])
@pytest.mark.parametrize("basename_case", ["ab:c", "existing:c", "drive_relative", "input_existing:c"])
def test_output_basename_naming_a_data_stream_is_refused(c_build, document_format, tmp_path, basename_case, is_flightbox):
    """On Windows, a colon in the file name of the output basename would name an NTFS alternate data stream, which
    directory listings, storages and most copies ignore: it is refused (section 3.3, step 3), also for a basename
    taken from the input file name, and for a drive-relative basename."""
    _skip_unless_windows_basename_check(c_build, is_flightbox, document_format)
    _prepare(tmp_path)
    existing_path = tmp_path / "existing"
    existing_path.write_bytes(b"an existing file")
    streams_before = list_data_streams(existing_path)
    files_before = _list_files(tmp_path)
    output_format = "flightbox" if is_flightbox else document_format
    if basename_case == "input_existing:c":
        arguments = ["existing:c", "-p", PROFILE_FILENAME, "--format", output_format]
    else:
        basename = tmp_path.drive + "clip" if basename_case == "drive_relative" else basename_case
        arguments = [INPUT_FILENAME, "-p", PROFILE_FILENAME, "--format", output_format, "-o", basename]
    process = c_build.run_cli(*arguments, cwd=tmp_path)
    assert process.returncode == 1, process.stderr
    assert b"Error: invalid output basename" in process.stderr, process.stderr
    assert process.stdout == b""
    assert _list_files(tmp_path) == files_before
    assert list_data_streams(existing_path) == streams_before == ["::$DATA"]
    assert existing_path.read_bytes() == b"an existing file"


@pytest.mark.skipif(os.name != "nt", reason="Drives exist on Windows only")
@pytest.mark.parametrize("is_flightbox", [False, True], ids=["cryptainer", "flightbox"])
def test_output_basename_with_a_drive_in_its_directory_part_is_accepted(c_build, document_format, tmp_path, is_flightbox):
    _skip_unless_windows_basename_check(c_build, is_flightbox, document_format)
    _prepare(tmp_path)
    (tmp_path / "sub").mkdir()
    output_format = "flightbox" if is_flightbox else document_format
    process = c_build.run_cli(
        INPUT_FILENAME, "-p", PROFILE_FILENAME, "--format", output_format, "-o", str(tmp_path / "sub" / "clip"),
        cwd=tmp_path,
    )
    assert process.returncode == 0, process.stderr
    expected_names = ["clip.flightbox"] if is_flightbox else list(_get_output_names("clip", document_format))
    assert _list_files(tmp_path / "sub") == sorted(expected_names)


def test_bundle_refuses_or_deletes_previous_payload_file(c_build, document_format, tmp_path):
    """A bundled cryptainer is not left next to the payload file of a previous offloaded cryptainer of that name."""
    cryptainer_name, payload_name, old_cryptainer, old_payload, files_before = _prepare_previous_outputs(
        c_build, document_format, tmp_path
    )
    os.remove(tmp_path / cryptainer_name)  # The payload file alone is refused too
    process = _encrypt(c_build, document_format, tmp_path, "--bundle")
    assert process.returncode == 1, process.stderr
    assert payload_name.encode() + b" already exists" in process.stderr, process.stderr
    assert (tmp_path / payload_name).read_bytes() == old_payload
    assert _list_files(tmp_path) == sorted(set(files_before) - {cryptainer_name})

    (tmp_path / cryptainer_name).write_bytes(old_cryptainer)
    process = _encrypt(c_build, document_format, tmp_path, "--bundle", "--force")
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode().split() == [cryptainer_name]
    assert len((tmp_path / cryptainer_name).read_bytes()) > len(old_cryptainer) + len(old_payload)
    assert _list_files(tmp_path) == sorted(set(files_before) - {payload_name})

    process = _encrypt(c_build, document_format, tmp_path, "--bundle", "--force")  # Nothing to delete: fine
    assert process.returncode == 0, process.stderr
    assert _list_files(tmp_path) == sorted(set(files_before) - {payload_name})


def test_bundle_never_deletes_an_input(c_build, document_format, tmp_path):
    _prepare(tmp_path)
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    original_input = (tmp_path / INPUT_FILENAME).read_bytes()
    os.rename(tmp_path / INPUT_FILENAME, tmp_path / payload_name)
    for extra_arguments in [("--bundle",), ("--bundle", "--force")]:
        process = _encrypt(c_build, document_format, tmp_path, *extra_arguments, input_name=payload_name)
        assert process.returncode == 1 and b"is the input file" in process.stderr, process.stderr
        assert (tmp_path / payload_name).read_bytes() == original_input
        assert _list_files(tmp_path) == sorted([PROFILE_FILENAME, payload_name])


def test_outputs_being_inputs_refused(c_build, document_format, tmp_path):
    cryptainer_name, payload_name = _get_output_names("out", document_format)
    _prepare(tmp_path)
    original_input = (tmp_path / INPUT_FILENAME).read_bytes()

    # The payload file is the input file, given with another spelling, or through a hard link
    os.rename(tmp_path / INPUT_FILENAME, tmp_path / payload_name)
    for input_name in [payload_name, "./" + payload_name]:
        process = _encrypt(c_build, document_format, tmp_path, "--force", input_name=input_name)
        assert process.returncode == 1 and b"is the input file" in process.stderr, process.stderr
        assert (tmp_path / payload_name).read_bytes() == original_input
    os.link(tmp_path / payload_name, tmp_path / "linked_input.bin")
    process = _encrypt(c_build, document_format, tmp_path, "--force", input_name="linked_input.bin")
    assert process.returncode == 1 and b"is the input file" in process.stderr, process.stderr
    assert (tmp_path / payload_name).read_bytes() == original_input

    # The cryptainer file is the profile, or the metadata file
    os.rename(tmp_path / payload_name, tmp_path / INPUT_FILENAME)
    os.rename(tmp_path / PROFILE_FILENAME, tmp_path / cryptainer_name)
    process = c_build.run_cli(
        INPUT_FILENAME, "-p", cryptainer_name, "--format", document_format, "-o", "out", "--force", cwd=tmp_path
    )
    assert process.returncode == 1 and b"is the profile" in process.stderr, process.stderr
    assert (tmp_path / cryptainer_name).read_bytes() == VALID_PROFILE_BYTES
    (tmp_path / PROFILE_FILENAME).write_bytes(VALID_PROFILE_BYTES)
    process = c_build.run_cli(
        INPUT_FILENAME, "-p", PROFILE_FILENAME, "-m", cryptainer_name, "--format", document_format, "--bundle",
        "-o", "out", "--force", cwd=tmp_path,
    )
    assert process.returncode == 1 and b"is the metadata file" in process.stderr, process.stderr
    assert (tmp_path / cryptainer_name).read_bytes() == VALID_PROFILE_BYTES
    assert _list_files(tmp_path) == sorted([INPUT_FILENAME, PROFILE_FILENAME, cryptainer_name, "linked_input.bin"])


def test_non_ascii_paths(c_build, document_format, tmp_path):
    """Every file is reachable under names outside ASCII, and outside the ANSI code page of Windows."""
    directory_name = "répertoire 日本"
    input_name = directory_name + "/enregistrement 日本 Ж.bin"
    profile_name = directory_name + "/profil é日.cbor"
    metadata_name = directory_name + "/métadonnées 本.cbor"
    cryptainer_name, payload_name = _get_output_names(directory_name + "/sortie 日本 è", document_format)
    try:
        (tmp_path / directory_name).mkdir()
        (tmp_path / input_name).write_bytes(b"first recording " * 100)
    except (OSError, UnicodeError):
        pytest.skip("File system without such names")
    (tmp_path / profile_name).write_bytes(VALID_PROFILE_BYTES)
    (tmp_path / metadata_name).write_bytes(bytes.fromhex("a1616101"))  # {"a": 1}
    arguments = [input_name, "-p", profile_name, "-m", metadata_name, "--format", document_format]
    arguments += ["-o", cryptainer_name[: -len(CRYPTAINER_SUFFIXES[document_format])]]

    process = c_build.run_cli(*arguments, cwd=tmp_path)
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode("utf-8").splitlines() == [cryptainer_name, payload_name]
    old_payload = (tmp_path / payload_name).read_bytes()
    assert (tmp_path / cryptainer_name).is_file() and old_payload

    process = c_build.run_cli(*arguments, cwd=tmp_path)  # Existing outputs are seen
    assert process.returncode == 1 and b"already exists" in process.stderr, process.stderr
    process = c_build.run_cli(payload_name, *arguments[1:], "--force", cwd=tmp_path)  # An output is the input
    assert process.returncode == 1 and b"is the input file" in process.stderr, process.stderr
    assert (tmp_path / payload_name).read_bytes() == old_payload

    (tmp_path / input_name).write_bytes(b"second recording, longer " * 300)
    process = c_build.run_cli(*arguments, "--force", cwd=tmp_path)  # And replaced
    assert process.returncode == 0, process.stderr
    assert len((tmp_path / payload_name).read_bytes()) > len(old_payload)
    file_names = _list_created_files(c_build, tmp_path / directory_name)
    assert file_names == sorted(
        name.split("/")[1] for name in [input_name, profile_name, metadata_name, cryptainer_name, payload_name]
    )


@pytest.mark.parametrize("output_option", [True, False], ids=["output-option", "input-name"])
def test_output_names_in_nfc(c_build, document_format, tmp_path, output_option):
    """The last component of the output basename (given with -o, or the input path) is converted to Unicode NFC before
    the suffixes are handled; the input is opened under its given name, and directories are kept as given."""
    directory_name = "Re\u0301pertoire"  # NFD, kept as given
    input_name = NFD_CAFE + ".bin"
    try:
        (tmp_path / directory_name).mkdir()
        (tmp_path / directory_name / input_name).write_bytes(b"first recording " * 100)
    except (OSError, UnicodeError):
        pytest.skip("File system without such names")
    if os.listdir(tmp_path) != [directory_name] or os.listdir(tmp_path / directory_name) != [input_name]:
        pytest.skip("File system converting names to another normalization form")
    (tmp_path / PROFILE_FILENAME).write_bytes(VALID_PROFILE_BYTES)
    arguments = [directory_name + "/" + input_name, "-p", PROFILE_FILENAME, "--format", document_format]
    if output_option:
        arguments += ["-o", directory_name + "/" + NFD_CAFE + ".CRYPT"]  # The suffix is stripped in any letter case
        basename = NFC_CAFE
    else:
        basename = NFC_CAFE + ".bin"
    cryptainer_name, payload_name = _get_output_names(basename, document_format)

    process = c_build.run_cli(*arguments, cwd=tmp_path)
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode("utf-8").splitlines() == [
        directory_name + "/" + cryptainer_name,
        directory_name + "/" + payload_name,
    ]
    assert sorted(os.listdir(tmp_path)) == sorted([directory_name, PROFILE_FILENAME])
    file_names = _list_created_files(c_build, tmp_path / directory_name)
    if c_build.implementation == "java" and sys.platform == "darwin":
        input_name = unicodedata.normalize("NFC", input_name)  # Listed in NFC, as the outputs
    assert file_names == sorted([input_name, cryptainer_name, payload_name])


@pytest.fixture(scope="module")
def wacryptolib_output_names(tmp_path_factory):
    """The names of the files that "wacryptolib encrypt" creates in its cryptainer storage, as bytes, for an output
    basename and a document format; computed once for every build."""
    from click.testing import CliRunner

    from wacryptolib.cli import wacryptolib_cli as cli

    output_names = {}

    def get_output_names(output_basename, document_format):
        key = (output_basename, document_format)
        if key not in output_names:
            work_dir = tmp_path_factory.mktemp("wacryptolib_encrypt")
            keystore_pool_dir = work_dir / "keystore-pool"
            cryptainer_storage_dir = work_dir / "cryptainer-storage"
            keystore_pool_dir.mkdir()
            cryptainer_storage_dir.mkdir()
            input_path = work_dir / INPUT_FILENAME
            input_path.write_bytes(b"first recording " * 100)
            result = CliRunner().invoke(
                cli,
                ["-k", str(keystore_pool_dir), "-c", str(cryptainer_storage_dir), "encrypt", str(input_path)]
                + ["-o", output_basename, "--format", document_format],
            )
            assert result.exit_code == 0, result.output
            output_names[key] = sorted(os.fsencode(name) for name in os.listdir(cryptainer_storage_dir))
        return output_names[key]

    return get_output_names


@pytest.mark.parametrize("script", sorted(NFD_OUTPUT_BASENAMES))
def test_output_names_identical_across_ports(c_build, document_format, tmp_path, wacryptolib_output_names, script):
    """An output basename in NFD (with a cryptainer suffix in capitals) gives files with the same NFC names, byte for
    byte, in every build and in "wacryptolib encrypt" (CLI specification section 2.5)."""
    nfd_basename, nfc_basename = NFD_OUTPUT_BASENAMES[script]
    assert unicodedata.normalize("NFD", nfc_basename) == nfd_basename != nfc_basename
    _skip_unless_normalization_forms_kept(tmp_path)
    _prepare(tmp_path)
    output_basename = nfd_basename + ".CRYPT"
    cryptainer_name, payload_name = _get_output_names(nfc_basename, document_format)
    expected_names = sorted(os.fsencode(name) for name in [cryptainer_name, payload_name])

    process = c_build.run_cli(
        INPUT_FILENAME, "-p", PROFILE_FILENAME, "--format", document_format, "-o", output_basename, cwd=tmp_path
    )
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode("utf-8").splitlines() == [cryptainer_name, payload_name]
    output_names = sorted(set(_list_created_files(c_build, tmp_path)) - {INPUT_FILENAME, PROFILE_FILENAME})
    assert [os.fsencode(name) for name in output_names] == expected_names
    assert wacryptolib_output_names(output_basename, document_format) == expected_names


def test_flightbox_suffix_stripped_for_the_cryptainer_formats(c_build, document_format, tmp_path):
    """A trailing .flightbox of the output basename, in any letter case, is stripped for the other formats too (CLI
    specification section 3.3): -o clip.FLIGHTBOX writes the cryptainer and payload files of clip only."""
    _prepare(tmp_path)
    cryptainer_name, payload_name = _get_output_names("clip", document_format)

    process = c_build.run_cli(
        INPUT_FILENAME, "-p", PROFILE_FILENAME, "--format", document_format, "-o", "clip.FLIGHTBOX", cwd=tmp_path
    )
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode("utf-8").splitlines() == [cryptainer_name, payload_name]
    assert _list_created_files(c_build, tmp_path) == sorted(
        [INPUT_FILENAME, PROFILE_FILENAME, cryptainer_name, payload_name]
    )


def test_stdin_usable_once(c_build, tmp_path):
    _prepare(tmp_path)
    for arguments in [("-", "-p", "-", "-o", "out"), (INPUT_FILENAME, "-p", "-", "-m", "-")]:
        process = c_build.run_cli(*arguments, cwd=tmp_path, input_bytes=VALID_PROFILE_BYTES)
        assert process.returncode == 2 and b"stdin ('-') can only be one" in process.stderr, process.stderr
    assert _list_files(tmp_path) == sorted([INPUT_FILENAME, PROFILE_FILENAME])
    # A profile from stdin
    process = c_build.run_cli(INPUT_FILENAME, "-p", "-", "--bundle", cwd=tmp_path, input_bytes=VALID_PROFILE_BYTES)
    assert process.returncode == 0, process.stderr


@pytest.mark.parametrize("chunk_size", ["-1", "+5", " 5", "5 ", "0", "0x10", "", "1073741825", "99999999999999999999999"])
def test_invalid_chunk_sizes(c_build, chunk_size, tmp_path):
    _prepare(tmp_path)
    process = c_build.run_cli(INPUT_FILENAME, "-p", PROFILE_FILENAME, "--chunk-size", chunk_size, cwd=tmp_path)
    assert process.returncode == 2 and b"invalid chunk size" in process.stderr, process.stderr
    assert _list_files(tmp_path) == sorted([INPUT_FILENAME, PROFILE_FILENAME])


@pytest.mark.parametrize("chunk_size", ["1", "007", "65536"])
def test_valid_chunk_sizes(c_build, chunk_size, tmp_path):
    _prepare(tmp_path, input_bytes=b"x" * 3000)
    process = c_build.run_cli(
        INPUT_FILENAME, "-p", PROFILE_FILENAME, "--chunk-size", chunk_size, "--bundle", cwd=tmp_path
    )
    assert process.returncode == 0, process.stderr
