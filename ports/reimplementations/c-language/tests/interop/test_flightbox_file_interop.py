# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Flightbox files of the builds (section 11.4 of docs/specifications/flightbox_file_format.md, section 6 of the
command-line specification), for the builds having WA-CBOR:

1. the `--output-flightbox` files of the driver are byte-identical across builds, for each profile, with chunk sizes
   of 1 and others that are not multiples of 16;
2. in each build, the tail of a flightbox file equals the offloaded WA-CBOR cryptainer of the same arguments, its
   chunks hold the bytes of the payload file, and the random draws are as many; the file follows the writer rules
   (label, head, chunks of definite length in their shortest form and never empty, one tail, nothing after), which
   wacryptolib's reader does not check, as it accepts any chunk header;
3. wacryptolib reads each file as FINISHED, with no finding, its head is its tail with the late fields reset, and it
   decrypts to the payload;
4. each file cut at every item boundary before its tail, saved as `<name>.flightbox~`, reads as STARTED, with no
   finding and a prefix of the ciphertext;
5. `wa_flightbox_encrypt_file_cli --format flightbox`: output names, a leftover temporary file refused without
   `--force` and replaced with it (unless read-only, on Windows), an existing flightbox file refused without
   `--force`, replaced with it and kept by a failed run, no temporary file left by a failure, only the temporary file
   left by an interrupted run, a directory that cannot be read, `--bundle` without effect, and the refusal of builds
   without WA-CBOR.

The commit points of the writers cannot be seen from outside their process: each port checks them in its own tests.
"""

import os
import stat
from collections import namedtuple

import pytest

from c_flightbox_interop_support import get_c_builds, stop_process
from test_c_flightbox_cli_files import (
    INPUT_FILENAME,
    PROFILE_FILENAME,
    _list_files,
    _prepare,
    _skip_unless_drop_box_handling,
    _wait_for_any_path,
)
from test_c_flightbox_cryptainer_interop import (
    METADATA_SAMPLES,
    PROFILE_NAMES,
    _generate_payload,
    _get_seed,
    decrypt_with_wacryptolib,
    get_profile,
)

FLIGHTBOX_SUFFIX = ".flightbox"
TEMPORARY_SUFFIX = "~"

# Parity: chunk sizes of 1 and not multiples of 16 (0: a single chunk call), over a payload spanning several AES blocks
PARITY_CHUNK_SIZES = (0, 1, 15, 17, 4093)
PARITY_PAYLOAD_SIZE = 4099

# Checks of each build: (payload size, chunk size), an empty payload included (whose AES_CBC layer still gives a
# block), with few enough item boundaries for every cut to be read
BUILD_CASES = ((0, 0), (257, 1), (4099, 15), (4099, 17), (65539, 4093))
BUILD_PROFILE_NAME = "synthetic_all_payload_algos"  # AES_CBC, AES_EAX and CHACHA20_POLY1305 layers


def _get_flightbox_builds():
    """The first build of each identity having WA-CBOR and the driver's encrypt-cryptainer (the Swift build has no
    driver subcommand)."""
    builds = {}
    for c_build in get_c_builds():
        if "cbor" in c_build.document_formats and c_build.has_subcommand("encrypt-cryptainer"):
            builds.setdefault(c_build.identity, c_build)
    return list(builds.values())


def _skip_unless_cbor(c_build):
    if "cbor" not in c_build.document_formats:
        pytest.skip("%s build: no WA-CBOR, hence no flightbox file" % c_build.name)


def _run_driver_encryption(c_build, profile_name, payload, chunk_size, seed, work_dir, metadata_kind, flightbox):
    """Run encrypt-cryptainer into a flightbox file (without --format), or into an offloaded WA-CBOR cryptainer;
    return (driver output, flightbox file bytes, or (cryptainer bytes, payload file bytes))."""
    from wacryptolib.utilities import dump_to_cbor_bytes

    work_dir.mkdir(parents=True, exist_ok=True)
    profile_path = work_dir / "profile.cbor"
    profile_path.write_bytes(get_profile(profile_name)[3])
    input_path = work_dir / "payload.bin"
    input_path.write_bytes(payload)
    arguments = [
        "encrypt-cryptainer",
        "--profile", profile_path,
        "--input", input_path,
        "--chunk-size", chunk_size,
        "--seed", seed,
    ]  # fmt: skip
    metadata = METADATA_SAMPLES[metadata_kind]
    if metadata is not None:
        metadata_path = work_dir / "metadata.cbor"
        metadata_path.write_bytes(dump_to_cbor_bytes(metadata))
        arguments += ["--metadata", metadata_path]
    if flightbox:
        flightbox_path = work_dir / ("sample" + FLIGHTBOX_SUFFIX)
        arguments += ["--output-flightbox", flightbox_path]
    else:
        cryptainer_path = work_dir / "sample.crypt.cbor"
        payload_path = work_dir / "sample.crypt.cbor.payload"
        arguments += ["--format", "cbor", "--output-cryptainer", cryptainer_path, "--output-payload", payload_path]

    output = c_build.run_driver(*arguments)
    assert output["status"] == "WA_STATUS_OK", output
    # Every driver offering encrypt-cryptainer counts its random draws (C, Rust, Go, and Java since deviation D9 of the
    # 10.3 review): without the count, the comparisons of checks 1 and 2 would pass on None == None
    assert type(output.get("random_call_count")) is int, (c_build.name, "no random_call_count", output)
    if c_build.is_c_implementation:
        assert output["leaked_block_count"] == 0, output
        assert output["unwiped_secret_release_count"] == 0, output
    if flightbox:
        return output, flightbox_path.read_bytes()
    return output, (cryptainer_path.read_bytes(), payload_path.read_bytes())


FlightboxFileItems = namedtuple("FlightboxFileItems", ["head", "chunks", "tail", "tail_offset"])


def split_flightbox_file(data) -> FlightboxFileItems:
    """Split the bytes of a flightbox file into its head, its chunks as (end offset, content) and its tail, checking
    the rules for writers (sections 1, 4 and 5.1 of the format specification)."""
    from wacryptolib.cryptainer import FLIGHTBOX_FILE_LABEL, encode_flightbox_chunk_header
    from wacryptolib.utilities.wacbor import _scan_well_formed_item

    assert data.startswith(FLIGHTBOX_FILE_LABEL), data[:16].hex()
    head_offset = len(FLIGHTBOX_FILE_LABEL)
    assert len(data) > head_offset and data[head_offset] >> 5 == 5, "no head after the label"
    offset = _scan_well_formed_item(data, head_offset)
    head = data[head_offset:offset]

    chunks = []
    while offset < len(data) and data[offset] >> 5 == 2:
        additional_info = data[offset] & 0x1F
        assert additional_info <= 27, "chunk of indefinite length at offset %d" % offset
        argument_size = 0 if additional_info < 24 else 1 << (additional_info - 24)
        header = data[offset : offset + 1 + argument_size]
        length = additional_info if additional_info < 24 else int.from_bytes(header[1:], "big")
        assert header == encode_flightbox_chunk_header(length), (
            "chunk header %s at offset %d not in its shortest form" % (header.hex(), offset)
        )
        assert length, "empty chunk at offset %d" % offset
        content_offset = offset + 1 + argument_size
        offset = content_offset + length
        assert offset <= len(data), "chunk cut at offset %d" % content_offset
        chunks.append((offset, data[content_offset:offset]))

    assert offset < len(data) and data[offset] >> 5 == 5, "no tail at offset %d" % offset
    tail_offset = offset
    assert _scan_well_formed_item(data, tail_offset) == len(data), "bytes after the tail"
    return FlightboxFileItems(head=head, chunks=chunks, tail=data[tail_offset:], tail_offset=tail_offset)


def read_flightbox_bytes(data, path):
    """Write the bytes of a flightbox file at a path, and read it with wacryptolib."""
    from wacryptolib.cryptainer import read_flightbox_file

    path.write_bytes(data)
    return read_flightbox_file(path)


# DRIVER #


@pytest.mark.parametrize("chunk_size", PARITY_CHUNK_SIZES)
@pytest.mark.parametrize("profile_name", PROFILE_NAMES)
def test_identical_flightbox_files_from_all_builds(profile_name, chunk_size, tmp_path):
    """Check 1: byte parity of the flightbox files of every build, for every profile."""
    builds = _get_flightbox_builds()
    if len(builds) < 2:
        pytest.skip("Parity needs two builds with WA-CBOR and encrypt-cryptainer (got %s)" % builds)
    payload = _generate_payload(PARITY_PAYLOAD_SIZE)
    seed = _get_seed("flightbox", profile_name, chunk_size)
    outputs = []
    for c_build in builds:
        work_dir = tmp_path / ("%s_%s" % c_build.identity)
        outputs.append(_run_driver_encryption(c_build, profile_name, payload, chunk_size, seed, work_dir, "non_ascii", True))
    for c_build, output in zip(builds[1:], outputs[1:]):
        assert output[1] == outputs[0][1], (builds[0].identity, c_build.identity)
        random_call_counts = (outputs[0][0]["random_call_count"], output[0]["random_call_count"])
        assert random_call_counts[0] == random_call_counts[1], (builds[0].identity, c_build.identity)
    # The shared file follows the writer rules, and is read without finding
    split_flightbox_file(outputs[0][1])
    content = read_flightbox_bytes(outputs[0][1], tmp_path / ("shared" + FLIGHTBOX_SUFFIX))
    assert not content.findings, content.findings


@pytest.mark.parametrize("payload_size, chunk_size", BUILD_CASES)
def test_flightbox_file_of_each_build(c_build, payload_size, chunk_size, tmp_path):
    """Checks 2 to 4: equivalence with the offloaded layout, reading and decryption by wacryptolib, and the cuts."""
    from wacryptolib.cryptainer import (
        CRYPTAINER_STATES,
        FLIGHTBOX_FILE_LABEL,
        build_flightbox_head,
        check_cryptainer_sanity,
        dump_flightbox_document,
        extract_metadata_from_cryptainer,
        load_cryptainer_from_filesystem,
    )
    from wacryptolib.utilities import load_from_cbor_bytes

    _skip_unless_cbor(c_build)
    c_build.skip_unless_subcommand("encrypt-cryptainer")
    payload = _generate_payload(payload_size)
    seed = _get_seed("flightbox", payload_size, chunk_size)
    flightbox_output, flightbox_bytes = _run_driver_encryption(
        c_build, BUILD_PROFILE_NAME, payload, chunk_size, seed, tmp_path / "flightbox", "ascii", True
    )
    offloaded_output, (cryptainer_bytes, payload_ciphertext) = _run_driver_encryption(
        c_build, BUILD_PROFILE_NAME, payload, chunk_size, seed, tmp_path / "offloaded", "ascii", False
    )

    # Check 2: the writer rules, and the equivalence with the offloaded layout
    items = split_flightbox_file(flightbox_bytes)
    assert items.tail == cryptainer_bytes
    assert b"".join(content for _end, content in items.chunks) == payload_ciphertext
    random_call_counts = (flightbox_output["random_call_count"], offloaded_output["random_call_count"])
    assert random_call_counts[0] == random_call_counts[1], (c_build.name, random_call_counts)

    # Check 3: read as FINISHED with no finding, the head being the reset tail, and decrypted to the payload
    flightbox_path = tmp_path / ("sample" + FLIGHTBOX_SUFFIX)
    content = read_flightbox_bytes(flightbox_bytes, flightbox_path)
    assert not content.findings, content.findings
    assert content.document_count == 2
    assert content.cryptainer["cryptainer_state"] == CRYPTAINER_STATES.FINISHED
    assert content.payload_ciphertext == payload_ciphertext
    assert content.cryptainer == load_from_cbor_bytes(items.tail)
    assert load_from_cbor_bytes(items.head) == build_flightbox_head(content.cryptainer)
    assert items.head == dump_flightbox_document(build_flightbox_head(content.cryptainer))
    assert extract_metadata_from_cryptainer(content.cryptainer) == METADATA_SAMPLES["ascii"]
    cryptainer = load_cryptainer_from_filesystem(flightbox_path)
    check_cryptainer_sanity(cryptainer)
    decrypted_payload, error_types = decrypt_with_wacryptolib(cryptainer, BUILD_PROFILE_NAME, tmp_path / "keys")
    assert decrypted_payload == payload, error_types
    assert not error_types

    # Check 4: cut at every item boundary before the tail, under the temporary name
    cut_path = tmp_path / ("cut" + FLIGHTBOX_SUFFIX + TEMPORARY_SUFFIX)
    boundaries = [(len(FLIGHTBOX_FILE_LABEL) + len(items.head), 0)]
    ciphertext_size = 0
    for end, chunk_content in items.chunks:
        ciphertext_size += len(chunk_content)
        boundaries.append((end, ciphertext_size))
    assert boundaries[-1][0] == items.tail_offset
    for boundary, prefix_size in boundaries:
        cut_content = read_flightbox_bytes(flightbox_bytes[:boundary], cut_path)
        assert not cut_content.findings, (boundary, cut_content.findings)
        assert cut_content.document_count == 1, boundary
        assert cut_content.cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED, boundary
        assert cut_content.payload_ciphertext == payload_ciphertext[:prefix_size], boundary


# COMMAND-LINE TOOL #


def _encrypt_flightbox(c_build, work_dir, *extra_arguments, input_name=INPUT_FILENAME, format_name="flightbox"):
    return c_build.run_cli(input_name, "-p", PROFILE_FILENAME, "--format", format_name, *extra_arguments, cwd=work_dir)


def _check_flightbox_file(path):
    """A FINISHED flightbox file, read with no finding, following the writer rules; return its ciphertext."""
    from wacryptolib.cryptainer import CRYPTAINER_STATES, read_flightbox_file

    split_flightbox_file(path.read_bytes())
    content = read_flightbox_file(path)
    assert not content.findings, content.findings
    assert content.cryptainer["cryptainer_state"] == CRYPTAINER_STATES.FINISHED
    assert content.payload_ciphertext
    return content.payload_ciphertext


def test_flightbox_format_needs_cbor(c_build, tmp_path):
    """The usage lists the flightbox format exactly in builds with WA-CBOR; the others refuse it before reading
    anything, and create no file."""
    process = c_build.run_cli("--help")
    assert process.returncode == 0, process.stderr
    (formats_line,) = [line for line in process.stdout.decode().splitlines() if line.startswith("Formats of this build:")]
    assert ("flightbox" in formats_line.split()) == ("cbor" in c_build.document_formats), formats_line
    if "cbor" in c_build.document_formats:
        return
    _prepare(tmp_path)
    files_before = _list_files(tmp_path)
    process = _encrypt_flightbox(c_build, tmp_path, "-o", "out")
    stderr = process.stderr.decode(errors="replace")
    assert process.returncode == 1 and "Error: this build does not support the flightbox format" in stderr, stderr
    assert not process.stdout
    assert _list_files(tmp_path) == files_before


@pytest.mark.parametrize(
    "format_name, extra_arguments, flightbox_name",
    [
        ("flightbox", (), INPUT_FILENAME + FLIGHTBOX_SUFFIX),
        ("FlightBox", ("-o", "clip"), "clip.flightbox"),
        ("flightbox", ("-o", "Clip.FLIGHTBOX"), "Clip.flightbox"),
        ("flightbox", ("-o", "clip.crypt.json"), "clip.flightbox"),
        ("flightbox", ("-o", "clip.crypt", "--bundle"), "clip.flightbox"),
    ],
    ids=["default", "format-case", "suffix-case", "other-suffix", "bundle"],
)
def test_flightbox_output_names(c_build, format_name, extra_arguments, flightbox_name, tmp_path):
    """The flightbox file is the single output, renamed from its temporary name, alone on stdout; --bundle has no
    effect."""
    _skip_unless_cbor(c_build)
    _prepare(tmp_path)
    files_before = _list_files(tmp_path)
    process = _encrypt_flightbox(c_build, tmp_path, *extra_arguments, format_name=format_name)
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode().splitlines() == [flightbox_name]
    assert _list_files(tmp_path) == sorted(files_before + [flightbox_name])
    _check_flightbox_file(tmp_path / flightbox_name)


def test_flightbox_leftover_temporary_file(c_build, tmp_path):
    """A leftover temporary file is refused without --force, untouched; --force replaces it; a payload file next to
    the flightbox file is neither refused nor deleted."""
    _skip_unless_cbor(c_build)
    _prepare(tmp_path)
    flightbox_name = "out" + FLIGHTBOX_SUFFIX
    temporary_path = tmp_path / (flightbox_name + TEMPORARY_SUFFIX)
    temporary_path.write_bytes(b"unfinished recording")
    neighbor_path = tmp_path / (flightbox_name + ".payload")
    neighbor_path.write_bytes(b"not a part of the flightbox file")
    files_before = _list_files(tmp_path)

    for extra_arguments in [(), ("--bundle",)]:
        process = _encrypt_flightbox(c_build, tmp_path, "-o", "out", *extra_arguments)
        stderr = process.stderr.decode(errors="replace")
        assert process.returncode == 1 and "already exists" in stderr, stderr
        assert not process.stdout
        assert temporary_path.read_bytes() == b"unfinished recording"
        assert _list_files(tmp_path) == files_before

    process = _encrypt_flightbox(c_build, tmp_path, "-o", "out", "--force", "--bundle")
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode().splitlines() == [flightbox_name]
    assert not temporary_path.exists()
    assert neighbor_path.read_bytes() == b"not a part of the flightbox file"
    _check_flightbox_file(tmp_path / flightbox_name)


def test_flightbox_existing_file(c_build, tmp_path):
    """An existing flightbox file is refused without --force, untouched, and replaced with it."""
    _skip_unless_cbor(c_build)
    _prepare(tmp_path)
    flightbox_path = tmp_path / ("out" + FLIGHTBOX_SUFFIX)
    assert _encrypt_flightbox(c_build, tmp_path, "-o", "out").returncode == 0
    old_bytes = flightbox_path.read_bytes()
    files_before = _list_files(tmp_path)

    (tmp_path / INPUT_FILENAME).write_bytes(b"second recording, longer " * 300)
    process = _encrypt_flightbox(c_build, tmp_path, "-o", "out")
    stderr = process.stderr.decode(errors="replace")
    assert process.returncode == 1 and "already exists" in stderr, stderr
    assert flightbox_path.read_bytes() == old_bytes
    assert _list_files(tmp_path) == files_before

    process = _encrypt_flightbox(c_build, tmp_path, "-o", "out", "--force")
    assert process.returncode == 0, process.stderr
    assert _list_files(tmp_path) == files_before
    new_ciphertext = _check_flightbox_file(flightbox_path)
    assert len(new_ciphertext) > len(old_bytes)


@pytest.mark.parametrize(
    "output_suffix", [FLIGHTBOX_SUFFIX, FLIGHTBOX_SUFFIX + TEMPORARY_SUFFIX], ids=["final", "temporary"]
)
def test_flightbox_dangling_link_is_an_existing_output(c_build, output_suffix, tmp_path):
    """Without --force, a symbolic link at the flightbox file or at its temporary file, even a dangling one, is an
    existing output, refused and left untouched (a flightbox output exists as a directory entry)."""
    _skip_unless_cbor(c_build)
    _prepare(tmp_path)
    output_name = "out" + output_suffix
    target_path = tmp_path / "no_such_target"
    try:
        os.symlink(target_path, tmp_path / output_name)
    except OSError as exc:  # On Windows, without Developer Mode or the privilege to create symbolic links
        pytest.skip("Cannot create a symbolic link here: %s" % exc)
    files_before = _list_files(tmp_path)

    process = _encrypt_flightbox(c_build, tmp_path, "-o", "out")
    stderr = process.stderr.decode(errors="replace")
    assert process.returncode == 1, stderr
    assert "%s already exists" % output_name in stderr and "--force" in stderr, stderr
    assert not process.stdout
    link_target = os.readlink(tmp_path / output_name)
    if os.name == "nt" and link_target.startswith("\\\\?\\"):
        link_target = link_target[4:]  # The extended-length prefix that Windows gives to absolute targets
    assert link_target == str(target_path)
    assert not target_path.exists()
    assert _list_files(tmp_path) == files_before


@pytest.mark.skipif(os.name == "nt", reason="A directory cannot be opened as a file on Windows")
def test_flightbox_failure_leaves_no_temporary_file(c_build, tmp_path):
    """A failure once the temporary file exists (an input that opens but cannot be read) deletes it, and leaves an
    existing flightbox file untouched, with or without --force."""
    _skip_unless_cbor(c_build)
    _prepare(tmp_path)
    (tmp_path / "unreadable").mkdir()
    files_before = _list_files(tmp_path)
    process = _encrypt_flightbox(c_build, tmp_path, "-o", "out", input_name="unreadable")
    assert process.returncode == 1, process.stderr
    assert not process.stdout
    assert _list_files(tmp_path) == files_before

    flightbox_path = tmp_path / ("out" + FLIGHTBOX_SUFFIX)
    assert _encrypt_flightbox(c_build, tmp_path, "-o", "out").returncode == 0
    old_bytes = flightbox_path.read_bytes()
    files_before = _list_files(tmp_path)
    process = _encrypt_flightbox(c_build, tmp_path, "-o", "out", "--force", input_name="unreadable")
    stderr = process.stderr.decode(errors="replace")
    assert process.returncode == 1 and "cannot read the input file" in stderr, stderr
    assert flightbox_path.read_bytes() == old_bytes
    assert _list_files(tmp_path) == files_before


def test_interrupted_flightbox_file_leaves_only_the_temporary_file(c_build, tmp_path):
    """A run killed while it encrypts (waiting for more of its input on stdin) leaves the temporary file, an unfinished
    recording, and no flightbox file."""
    _skip_unless_cbor(c_build)
    work_dir, log_dir = tmp_path / "work", tmp_path / "logs"
    work_dir.mkdir()
    log_dir.mkdir()
    _prepare(work_dir)
    flightbox_name = "out" + FLIGHTBOX_SUFFIX
    temporary_path = work_dir / (flightbox_name + TEMPORARY_SUFFIX)
    files_before = _list_files(work_dir)
    process = c_build.start_cli(
        "-",
        "-p",
        PROFILE_FILENAME,
        "--format",
        "flightbox",
        "-o",
        "out",
        "--chunk-size",
        "4096",
        cwd=work_dir,
        stdout_path=log_dir / "stdout.txt",
        stderr_path=log_dir / "stderr.txt",
    )
    try:
        process.stdin.write(b"first chunk of a recording " * 400)
        process.stdin.flush()
        is_started = _wait_for_any_path(process, [temporary_path])
    finally:
        stop_process(process)
    assert is_started, (log_dir / "stderr.txt").read_bytes()
    assert not os.path.lexists(work_dir / flightbox_name)
    assert _list_files(work_dir) == sorted(files_before + [temporary_path.name])


@pytest.mark.skipif(os.name != "nt", reason="The read-only attribute is a Windows one")
def test_forced_flightbox_run_keeps_a_read_only_leftover_temporary_file(c_build, tmp_path):
    """With --force, a leftover temporary file with the read-only attribute (an unfinished recording someone
    protected) is refused before it is deleted, and kept (section 3.6, "Flightbox files")."""
    _skip_unless_cbor(c_build)
    if c_build.target_architecture != "native" or c_build.implementation not in ("c", "go", "rust", "java"):
        pytest.skip("The %s CLI does not check the read-only attribute (section 7)" % c_build.name)
    _prepare(tmp_path)
    flightbox_name = "out" + FLIGHTBOX_SUFFIX
    temporary_path = tmp_path / (flightbox_name + TEMPORARY_SUFFIX)
    temporary_path.write_bytes(b"unfinished recording")
    os.chmod(temporary_path, stat.S_IREAD)
    files_before = _list_files(tmp_path)
    try:
        process = _encrypt_flightbox(c_build, tmp_path, "-o", "out", "--force")
    finally:
        os.chmod(temporary_path, stat.S_IREAD | stat.S_IWRITE)
    stderr = process.stderr.decode(errors="replace").replace("\r\n", "\n")  # The C tool's stderr is in text mode
    assert process.returncode == 1, stderr
    assert stderr == "Error: cannot replace %s (read-only file)\n" % temporary_path.name, stderr
    assert not process.stdout
    assert temporary_path.read_bytes() == b"unfinished recording"
    assert _list_files(tmp_path) == files_before


@pytest.mark.skipif(os.name == "nt", reason="No permission bits on Windows")
@pytest.mark.parametrize("is_forced", [False, True], ids=["new", "forced"])
def test_flightbox_file_in_a_write_only_directory(c_build, tmp_path, is_forced):
    """A flightbox file in a directory that can be written but not read (0300, a drop box) is created, the directory
    having nothing to flush since it cannot be opened (section 3.6, step 7); it decrypts once the directory can be
    read."""
    from wacryptolib.cryptainer import load_cryptainer_from_filesystem

    if os.geteuid() == 0:
        pytest.skip("root can read any directory")
    _skip_unless_cbor(c_build)
    _skip_unless_drop_box_handling(c_build)
    payload = _generate_payload(20011)
    (tmp_path / PROFILE_FILENAME).write_bytes(get_profile(BUILD_PROFILE_NAME)[3])
    (tmp_path / INPUT_FILENAME).write_bytes(payload)
    box_dir = tmp_path / "box"
    box_dir.mkdir()
    extra_arguments = ()
    if is_forced:
        assert _encrypt_flightbox(c_build, tmp_path, "-o", "box/out").returncode == 0
        payload = _generate_payload(30011)
        (tmp_path / INPUT_FILENAME).write_bytes(payload)
        extra_arguments = ("--force",)
    os.chmod(box_dir, 0o300)
    try:
        process = _encrypt_flightbox(c_build, tmp_path, "-o", "box/out", *extra_arguments)
    finally:
        os.chmod(box_dir, 0o700)
    assert process.returncode == 0, process.stderr
    assert process.stdout.decode().splitlines() == ["box/out" + FLIGHTBOX_SUFFIX]
    assert _list_files(box_dir) == ["out" + FLIGHTBOX_SUFFIX]
    flightbox_path = box_dir / ("out" + FLIGHTBOX_SUFFIX)
    _check_flightbox_file(flightbox_path)
    cryptainer = load_cryptainer_from_filesystem(flightbox_path)
    decrypted_payload, error_types = decrypt_with_wacryptolib(cryptainer, BUILD_PROFILE_NAME, tmp_path / "keys")
    assert decrypted_payload == payload, error_types
    assert not error_types


def test_flightbox_file_of_the_cli_decrypts(c_build, tmp_path):
    """The flightbox file of the command-line tool, made with a corpus profile, is decrypted by wacryptolib."""
    from wacryptolib.cryptainer import load_cryptainer_from_filesystem

    _skip_unless_cbor(c_build)
    payload = _generate_payload(70001)
    (tmp_path / PROFILE_FILENAME).write_bytes(get_profile(BUILD_PROFILE_NAME)[3])
    (tmp_path / INPUT_FILENAME).write_bytes(payload)
    process = _encrypt_flightbox(c_build, tmp_path, "-o", "recording", "--chunk-size", "4093")
    assert process.returncode == 0, process.stderr
    flightbox_path = tmp_path / ("recording" + FLIGHTBOX_SUFFIX)
    _check_flightbox_file(flightbox_path)
    cryptainer = load_cryptainer_from_filesystem(flightbox_path)
    decrypted_payload, error_types = decrypt_with_wacryptolib(cryptainer, BUILD_PROFILE_NAME, tmp_path / "keys")
    assert decrypted_payload == payload, error_types
    assert not error_types
