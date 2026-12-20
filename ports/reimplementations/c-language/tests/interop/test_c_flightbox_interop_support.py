# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
The support module itself, with fake drivers, without any real build: the discovery of the tools of a build
directory (batch files on Windows, the start scripts of the Java host tools), and the skipping of the tests needing a
driver subcommand that a build does not offer (the "subcommands" list of "build-info", absent meaning all) or that the
Java tools cannot pass on Windows, and the batch mode of the drivers listing the "batch" subcommand, with a fake driver
written in Python.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import c_flightbox_interop_support as support
from c_flightbox_interop_support import CLI_NAME, DRIVER_NAME, CBuild

pytestmark = pytest.mark.without_builds

LIMITED_BUILD_INFO = (
    '{"implementation": "java", "backend": "FAKE", "document_formats": ["json", "cbor"], '
    '"subcommands": ["build-info", "load-profile", "encrypt-cryptainer"], "status": "WA_STATUS_OK"}'
)


def _write_batch_launchers(build_dir, build_info):
    """Batch files printing build_info, whatever their arguments."""
    for name in (DRIVER_NAME, CLI_NAME):
        (build_dir / (name + ".bat")).write_text("@echo off\r\necho %s\r\n" % build_info, encoding="ascii")


@pytest.mark.skipif(os.name != "nt", reason="Batch files are run on Windows only")
def test_batch_launchers_are_found_on_windows(tmp_path):
    _write_batch_launchers(tmp_path, LIMITED_BUILD_INFO)
    assert sorted(path.name for path in tmp_path.iterdir()) == [CLI_NAME + ".bat", DRIVER_NAME + ".bat"]
    c_build = CBuild(tmp_path)
    assert c_build.driver_command == [str(tmp_path / (DRIVER_NAME + ".bat"))]
    assert c_build.cli_command == [str(tmp_path / (CLI_NAME + ".bat"))]
    assert (c_build.implementation, c_build.backend, c_build.document_formats) == ("java", "FAKE", ("json", "cbor"))
    assert c_build.identity == ("java", "FAKE")
    assert c_build.name == "java-fake-json+cbor"
    assert c_build.subcommands == ("build-info", "load-profile", "encrypt-cryptainer")
    # An offered subcommand runs the batch file, with an argument spelled as a path with spaces
    assert c_build.run_driver("load-profile", tmp_path / "a profile.cbor")["status"] == "WA_STATUS_OK"
    assert c_build.run_cli("--help").returncode == 0


@pytest.mark.skipif(os.name != "nt", reason="Batch files are run on Windows only")
def test_batch_launchers_come_before_posix_start_scripts_on_windows(tmp_path):
    """The installation of the Java tools holds a POSIX start script without extension beside each batch file."""
    _write_batch_launchers(tmp_path, LIMITED_BUILD_INFO)
    for name in (DRIVER_NAME, CLI_NAME):
        (tmp_path / name).write_text("#!/bin/sh\nexit 1\n", encoding="ascii")
    c_build = CBuild(tmp_path)
    assert c_build.driver_command == [str(tmp_path / (DRIVER_NAME + ".bat"))]
    assert c_build.cli_command == [str(tmp_path / (CLI_NAME + ".bat"))]


def test_missing_tools_are_reported(tmp_path):
    with pytest.raises(RuntimeError, match=DRIVER_NAME + " not found"):
        CBuild(tmp_path)


def test_builds_without_a_subcommand_do_not_prevent_the_comparison_of_the_others(monkeypatch):
    def make_build(implementation, subcommands, document_formats=("json", "cbor")):
        c_build = CBuild.__new__(CBuild)
        c_build.implementation, c_build.backend, c_build.target_architecture = implementation, "FAKE", "native"
        c_build.document_formats, c_build.subcommands = document_formats, subcommands
        return c_build

    swift_build = make_build("swift", ("build-info",))
    c_build = make_build("c", None)
    java_build = make_build("java", ("build-info", "encrypt-cryptainer"))
    json_build = make_build("rust", None, document_formats=("json",))
    monkeypatch.setattr(support, "get_c_builds", lambda: (swift_build, c_build, java_build, json_build))
    assert list(support.get_c_builds_by_identity("encrypt-cryptainer").values()) == [c_build, java_build]
    assert list(support.get_c_builds_by_identity("build-info").values()) == [swift_build, c_build, java_build]


def _make_unrun_build(tmp_path, subcommands):
    """A build whose driver cannot run: a test that reaches it fails instead of being skipped."""
    c_build = CBuild.__new__(CBuild)
    c_build.build_dir = tmp_path
    c_build.implementation = "java" if subcommands is not None else "c"
    c_build.backend = "FAKE"
    c_build.document_formats = ("json", "cbor")
    c_build.target_architecture = "native"
    c_build.subcommands = subcommands
    c_build.driver_command = [str(tmp_path / "missing_driver.exe")]
    c_build.cli_command = [str(tmp_path / "missing_cli.exe")]
    return c_build


def test_builds_listing_their_subcommands_skip_the_others(tmp_path):
    c_build = _make_unrun_build(tmp_path, ("build-info", "load-profile", "encrypt-cryptainer"))
    assert c_build.has_subcommand("encrypt-cryptainer")
    assert not c_build.has_subcommand("cbor-decode")
    for arguments in [("cbor-decode", b"\xa0"), ("hpke-seal", "x25519", "", "", "", "", ""), ("serialize", "json")]:
        with pytest.raises(pytest.skip.Exception, match="java build: no %s driver subcommand" % arguments[0]):
            c_build.run_driver(*arguments)
    with pytest.raises(pytest.skip.Exception):
        c_build.skip_unless_subcommand("wrap-key")
    c_build.skip_unless_subcommand("load-profile")
    # An offered subcommand runs the driver, missing here
    with pytest.raises(OSError):
        c_build.run_driver("load-profile", tmp_path / "profile.cbor")


def test_builds_without_a_list_offer_every_subcommand(tmp_path):
    c_build = _make_unrun_build(tmp_path, None)
    for subcommand in ("build-info", "cbor-decode", "hpke-seal", "any-future-subcommand"):
        assert c_build.has_subcommand(subcommand)
        c_build.skip_unless_subcommand(subcommand)
    with pytest.raises(OSError):
        c_build.run_driver("cbor-decode", b"\xa0")


def test_non_ascii_paths(tmp_path):
    """Named as the test of the command-line tool that the Java tools cannot pass on Windows."""
    java_build = _make_unrun_build(tmp_path, ("build-info",))
    c_build = _make_unrun_build(tmp_path, None)
    if os.name == "nt":
        with pytest.raises(pytest.skip.Exception, match="java build: the java launcher turns the arguments"):
            java_build.run_cli("--help")
    else:
        with pytest.raises(OSError):
            java_build.run_cli("--help")
    with pytest.raises(OSError):
        c_build.run_cli("--help")


# BATCH MODE #

FAKE_DRIVER_SCRIPT = r'''
"""A fake driver, with the batch mode of the Java driver: build-info, echo (its arguments, the content of the @FILE
ones, the current directory), pid, fail, sleep SECONDS, crash, and batch."""
import json
import os
import struct
import sys
import time

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "build_info.json"), encoding="utf-8") as file:
    BUILD_INFO = json.load(file)


def handle(arguments, in_batch):
    """(exit code, stdout, stderr) of a call, None for the batch mode."""
    subcommand, rest = (arguments[0], arguments[1:]) if arguments else ("", [])
    if subcommand == "build-info":
        return 0, (json.dumps(BUILD_INFO) + "\n").encode(), b""
    if subcommand == "echo":
        contents = []
        for argument in rest:
            if argument.startswith("@"):
                with open(argument[1:], "rb") as file:
                    contents.append(file.read().hex())
        output = {
            "status": "WA_STATUS_OK",
            "arguments": [argument for argument in rest if not argument.startswith("@")],
            "contents": contents,
            "cwd": os.getcwd(),
        }
        return 0, (json.dumps(output) + "\n").encode(), "a warning é\n".encode()
    if subcommand == "pid":
        return 0, json.dumps({"pid": os.getpid()}).encode(), b""
    if subcommand == "fail":
        return 1, b"", "failure message é\n".encode()
    if subcommand == "sleep":
        time.sleep(float(rest[0]))
        return 0, b"{}", b""
    if subcommand == "crash":
        if in_batch:
            sys.stderr.write("crashing\n")
            sys.stderr.flush()
            os._exit(3)
        return 3, b"", b"crashing\n"
    if subcommand == "batch" and not rest and not in_batch:
        return None
    return 2, b"", b"usage\n"


def read_exactly(stream, length):
    data = stream.read(length)
    if len(data) != length:
        raise EOFError
    return data


def serve():
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    while True:
        header = stdin.read(4)
        if not header:
            return 0
        arguments = []
        for _ in range(struct.unpack(">I", header)[0]):
            length = struct.unpack(">I", read_exactly(stdin, 4))[0]
            arguments.append(read_exactly(stdin, length).decode("utf-8"))
        exit_code, output, error = handle(arguments, True)
        stdout.write(struct.pack(">iI", exit_code, len(output)) + output + struct.pack(">I", len(error)) + error)
        stdout.flush()


result = handle(sys.argv[1:], False)
if result is None:
    sys.exit(serve())
sys.stdout.buffer.write(result[1])
sys.stderr.buffer.write(result[2])
sys.exit(result[0])
'''

FAKE_SUBCOMMANDS = ["build-info", "echo", "pid", "fail", "sleep", "crash"]


def _make_fake_build(build_dir, with_batch=True) -> CBuild:
    """A build whose driver is FAKE_DRIVER_SCRIPT, run by this Python, offering the batch mode or not."""
    build_dir.mkdir(parents=True, exist_ok=True)
    build_info = {"implementation": "java", "backend": "FAKE", "document_formats": ["json", "cbor"]}
    build_info["subcommands"] = FAKE_SUBCOMMANDS + (["batch"] if with_batch else [])
    build_info["status"] = "WA_STATUS_OK"
    (build_dir / "build_info.json").write_text(json.dumps(build_info), encoding="utf-8")
    script = build_dir / "fake_driver.py"
    script.write_text(FAKE_DRIVER_SCRIPT, encoding="utf-8")
    for name in (DRIVER_NAME, CLI_NAME):
        if os.name == "nt":
            launcher = build_dir / (name + ".bat")
            launcher.write_text('@echo off\r\n"%s" "%s" %%*\r\n' % (sys.executable, script), encoding="utf-8")
        else:
            launcher = build_dir / name
            launcher.write_text('#!/bin/sh\nexec "%s" "%s" "$@"\n' % (sys.executable, script), encoding="utf-8")
            launcher.chmod(0o755)
    return CBuild(build_dir)


@pytest.fixture
def batch_build(tmp_path, monkeypatch):
    monkeypatch.delenv(support.NO_BATCH_ENVIRONMENT_VARIABLE, raising=False)
    c_build = _make_fake_build(tmp_path / "build")
    yield c_build
    if c_build._batch_process is not None:
        c_build._batch_process.stop()


def test_batch_mode_runs_the_calls_of_a_build_in_one_process(batch_build, monkeypatch):
    assert batch_build.offers_batch_mode
    assert batch_build._batch_process is None  # build-info ran alone
    long_bytes = bytes(range(256)) * 40  # Beyond the inline budget: through a file
    calls = [
        ("echo",),
        ("echo", "a b", "", "x" * 100, b"\x00\x01\xff", long_bytes),
        ("echo", batch_build.build_dir / "a path with spaces"),
    ]
    batch_results = [batch_build.run_driver(*call) for call in calls]
    pids = {batch_build.run_driver("pid")["pid"] for _ in range(3)}
    assert len(pids) == 1
    assert batch_build._batch_process.start_count == 1
    assert batch_results[1]["arguments"] == ["a b", "", "x" * 100, "0001ff"]
    assert batch_results[1]["contents"] == [long_bytes.hex()]

    # The same results with one process per call
    monkeypatch.setenv(support.NO_BATCH_ENVIRONMENT_VARIABLE, "1")
    assert [batch_build.run_driver(*call) for call in calls] == batch_results
    assert len({batch_build.run_driver("pid")["pid"] for _ in range(2)} | pids) == 3
    assert batch_build._batch_process.start_count == 1


def test_batch_responses_are_those_of_single_runs(batch_build):
    # Arguments within the ANSI code page, which cmd.exe passes on to a single run on Windows
    command_lines = (["echo", "a", "é"], ["fail"], ["unknown"], [])
    batch_process = support.DriverBatchProcess(batch_build.driver_command)
    try:
        for arguments in command_lines:
            single = subprocess.run([*batch_build.driver_command, *arguments], capture_output=True, timeout=60)
            assert batch_process.run(arguments) == (single.returncode, single.stdout, single.stderr), arguments
        # A request may not be "batch" itself
        assert batch_process.run(["batch"]) == (2, b"", b"usage\n")
        assert batch_process.start_count == 1
    finally:
        batch_process.stop()


def test_batch_failures_are_reported_and_the_process_started_again(batch_build, monkeypatch):
    with pytest.raises(AssertionError, match="failure message"):
        batch_build.run_driver("fail")
    first_pid = batch_build.run_driver("pid")["pid"]

    with pytest.raises(RuntimeError, match=r"ended without responding to \['crash'\] \(exit code 3\): crashing"):
        batch_build.run_driver("crash")
    second_pid = batch_build.run_driver("pid")["pid"]
    assert second_pid != first_pid
    assert batch_build._batch_process.start_count == 2

    monkeypatch.setattr(support, "TOOL_TIMEOUT", 3)
    with pytest.raises(subprocess.TimeoutExpired):
        batch_build.run_driver("sleep", "60")
    assert batch_build.run_driver("pid")["pid"] not in (first_pid, second_pid)
    assert batch_build._batch_process.start_count == 3


def test_batch_process_follows_the_current_directory(batch_build, tmp_path, monkeypatch):
    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first_dir.mkdir()
    second_dir.mkdir()
    monkeypatch.chdir(first_dir)
    assert Path(batch_build.run_driver("echo")["cwd"]).resolve() == first_dir.resolve()
    assert Path(batch_build.run_driver("echo")["cwd"]).resolve() == first_dir.resolve()
    monkeypatch.chdir(second_dir)
    assert Path(batch_build.run_driver("echo")["cwd"]).resolve() == second_dir.resolve()
    assert batch_build._batch_process.start_count == 2


def test_calls_reading_the_standard_input_run_alone(batch_build):
    batch_pid = batch_build.run_driver("pid")["pid"]
    assert batch_build._uses_batch_mode(["pid"]) and not batch_build._uses_batch_mode(["echo", "-"])
    assert batch_build.run_driver("echo", "-")["arguments"] == ["-"]
    assert batch_build.run_driver("pid")["pid"] == batch_pid
    assert batch_build._batch_process.start_count == 1


def test_builds_without_the_batch_subcommand_run_one_process_per_call(tmp_path):
    c_build = _make_fake_build(tmp_path / "build", with_batch=False)
    assert not c_build.offers_batch_mode
    assert len({c_build.run_driver("pid")["pid"] for _ in range(2)}) == 2
    assert c_build._batch_process is None
    # Nor do the C, Rust and Go drivers, which list no subcommand
    assert not _make_unrun_build(tmp_path, None).offers_batch_mode
