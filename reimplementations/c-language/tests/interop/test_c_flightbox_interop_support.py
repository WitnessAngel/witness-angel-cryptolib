# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
The support module itself, with fake drivers, without any real build: the discovery of the tools of a build
directory (batch files on Windows, the start scripts of the Java host tools), and the skipping of the tests needing a
driver subcommand that a build does not offer (the "subcommands" list of "build-info", absent meaning all) or that the
Java tools cannot pass on Windows.
"""

import os

import pytest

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
