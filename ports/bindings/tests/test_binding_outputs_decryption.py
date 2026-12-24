# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Cryptainers made by a binding over the Rust flightbox library with platform randomness, decrypted by wacryptolib
(ports/bindings/README.md).

$WA_BINDING_OUTPUTS_DIR is a directory written by a binding's test run, holding a manifest.json:
    {"outputs": [{"name": ..., "profile_name": ..., "cryptainer": ..., "payload_file": ... or null,
                  "metadata_name": ... or null, "payload_sha256": ...}, ...]}
where:
- profile_name is a profile of the interop suite (ports/reimplementations/c-language/tests/interop), whose keystore pool
  holds the private keys;
- cryptainer is the path of the cryptainer file relative to the directory, named with its lowercase suffix, or of
  a flightbox file, named with ".flightbox";
- payload_file, for an offloaded cryptainer, is its payload file, the cryptainer path followed by ".payload" (null
  for a flightbox file, which holds its payload ciphertext);
- metadata_name, if any, is the key of the metadata sample of the interop suite's METADATA_SAMPLES that the
  cryptainer must hold;
- payload_sha256 is the hex SHA-256 of the payload that the cryptainer must decrypt to.

Each cryptainer must pass wacryptolib's strict validation (Python and JSON-Schema modes), carry the key ciphertext
formats of its document format, hold the expected metadata, and decrypt to the expected payload with no report
error. A flightbox file must also be read by wacryptolib with no finding, as a finished file of two documents (the
head and the tail), whose tail is a WA-CBOR offloaded cryptainer. Without the variable, the manifest tests are
skipped (unless WA_REQUIRE_ALL_STEPS=1); the check itself is then still tested on outputs of the Rust command-line
tool, flightbox files included, when its build is found.

The outputs of the Swift command-line tool (ports/bindings/swift/host_tools) named by $WA_SWIFT_ENCRYPT_FILE_CLI, if
any, are checked likewise, and its help and usage errors compared with those of the Rust tool.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
INTEROP_DIR = REPOSITORY_ROOT / "ports" / "reimplementations" / "c-language" / "tests" / "interop"
OUTPUTS_DIR_ENVIRONMENT_VARIABLE = "WA_BINDING_OUTPUTS_DIR"
RUST_CLI_ENVIRONMENT_VARIABLE = "WA_RUST_ENCRYPT_FILE_CLI"
SWIFT_CLI_ENVIRONMENT_VARIABLE = "WA_SWIFT_ENCRYPT_FILE_CLI"
CLI_NAME = "wa_flightbox_encrypt_file_cli"
CRYPTAINER_SUFFIXES = {"json": ".crypt.json", "cbor": ".crypt.cbor"}
FLIGHTBOX_FILE_SUFFIX = ".flightbox"
FLIGHTBOX_CLI_IMPLEMENTATIONS = ("rust", "swift")  # The command-line tools writing flightbox files, checked here

if str(INTEROP_DIR) not in sys.path:
    sys.path.insert(0, str(INTEROP_DIR))


def _interop():
    import test_c_flightbox_cryptainer_interop as interop

    return interop


def _get_manifest_entries(outputs_dir: Path) -> list:
    manifest = json.loads((outputs_dir / "manifest.json").read_text(encoding="utf8"))
    entries = manifest["outputs"]
    assert entries, "the manifest lists no output"
    names = [entry["name"] for entry in entries]
    assert len(set(names)) == len(names), "duplicate output names"
    return entries


def check_binding_output(outputs_dir: Path, entry: dict, work_dir: Path):
    """Every check of one output of the manifest; an AssertionError (or wacryptolib's error) when one fails."""
    from wacryptolib.cryptainer import (
        CRYPTAINER_STATES,
        OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER,
        check_cryptainer_sanity,
        extract_metadata_from_cryptainer,
        load_cryptainer_from_filesystem,
        read_flightbox_file,
    )
    from wacryptolib.utilities import detect_document_format, dump_to_json_bytes, load_from_document_bytes

    interop = _interop()
    cryptainer_path = outputs_dir / entry["cryptainer"]
    payload_file = entry.get("payload_file")
    is_flightbox_file = cryptainer_path.name.endswith(FLIGHTBOX_FILE_SUFFIX)
    if is_flightbox_file:
        document_format = "cbor"
        assert payload_file is None, entry["name"]
    else:
        document_format = detect_document_format(cryptainer_path.read_bytes())
        assert cryptainer_path.name.endswith(CRYPTAINER_SUFFIXES[document_format]), (entry["name"], cryptainer_path.name)
    if payload_file is not None:
        assert outputs_dir / payload_file == cryptainer_path.with_name(cryptainer_path.name + ".payload"), entry["name"]

    # A private copy, so that nothing of the outputs directory is modified or taken from elsewhere
    case_dir = work_dir / ("case-%s" % hashlib.sha256(entry["name"].encode("utf8")).hexdigest()[:16])
    case_dir.mkdir(parents=True)
    copied_cryptainer_path = case_dir / cryptainer_path.name
    shutil.copyfile(cryptainer_path, copied_cryptainer_path)
    if payload_file is not None:
        shutil.copyfile(outputs_dir / payload_file, case_dir / (cryptainer_path.name + ".payload"))

    if is_flightbox_file:
        content = read_flightbox_file(copied_cryptainer_path)
        assert not content.findings, (entry["name"], content.findings)
        assert content.document_count == 2, (entry["name"], content.document_count)
        raw_cryptainer = content.cryptainer  # The tail
        assert raw_cryptainer["cryptainer_state"] == CRYPTAINER_STATES.FINISHED, entry["name"]
        assert raw_cryptainer["payload_ciphertext_struct"] == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER, entry["name"]
        check_cryptainer_sanity(json.loads(dump_to_json_bytes(raw_cryptainer)), jsonschema_mode=True)
    else:
        raw_cryptainer = load_from_document_bytes(
            copied_cryptainer_path.read_bytes(), filename=copied_cryptainer_path.name
        )
        assert (raw_cryptainer["payload_ciphertext_struct"] == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER) == (
            payload_file is not None
        ), entry["name"]
        check_cryptainer_sanity(
            interop.corpus.get_raw_extjson_tree(copied_cryptainer_path, raw_cryptainer), jsonschema_mode=True
        )
    cryptainer = load_cryptainer_from_filesystem(copied_cryptainer_path)
    check_cryptainer_sanity(cryptainer)
    interop.check_key_ciphertext_formats(cryptainer, document_format)
    metadata_name = entry.get("metadata_name")
    expected_metadata = None if metadata_name is None else interop.METADATA_SAMPLES[metadata_name]
    assert extract_metadata_from_cryptainer(cryptainer) == expected_metadata, entry["name"]

    payload, error_types = interop.decrypt_with_wacryptolib(cryptainer, entry["profile_name"], case_dir)
    assert payload is not None, (entry["name"], error_types)
    assert not error_types, (entry["name"], error_types)
    assert hashlib.sha256(payload).hexdigest() == entry["payload_sha256"], entry["name"]


def _get_outputs_dir() -> Path:
    value = os.environ.get(OUTPUTS_DIR_ENVIRONMENT_VARIABLE, "").strip()
    if not value:
        message = "No binding outputs given in %s" % OUTPUTS_DIR_ENVIRONMENT_VARIABLE
        if os.environ.get("WA_REQUIRE_ALL_STEPS") == "1":
            pytest.fail(message)
        pytest.skip(message)
    return Path(value).resolve()


def test_binding_outputs_are_decrypted(tmp_path):
    outputs_dir = _get_outputs_dir()
    entries = _get_manifest_entries(outputs_dir)
    failures = []
    for entry in entries:
        try:
            check_binding_output(outputs_dir, entry, tmp_path)
        except Exception as error:  # Every output is checked, then every failure reported
            failures.append("%s: %r" % (entry["name"], error))
    assert not failures, "\n".join(failures)
    print("%d binding outputs of %s decrypted" % (len(entries), outputs_dir))


# THE CHECK ITSELF, ON OUTPUTS OF THE COMMAND-LINE TOOLS #


def _get_rust_cli_path() -> Path:
    from_environment = os.environ.get(RUST_CLI_ENVIRONMENT_VARIABLE)
    if from_environment:
        return Path(from_environment)
    debug_dir = REPOSITORY_ROOT / "ports" / "reimplementations" / "rust" / "target" / "debug"
    for candidate in (debug_dir / CLI_NAME, debug_dir / (CLI_NAME + ".exe")):
        if candidate.is_file():
            return candidate
    message = "No Rust command-line tool in %s (set %s)" % (debug_dir, RUST_CLI_ENVIRONMENT_VARIABLE)
    if os.environ.get("WA_REQUIRE_ALL_STEPS") == "1":
        pytest.fail(message)
    pytest.skip(message)


def _get_swift_cli_path() -> Path:
    # Given by the environment of the Swift bindings only: not required by the others, whatever WA_REQUIRE_ALL_STEPS
    from_environment = os.environ.get(SWIFT_CLI_ENVIRONMENT_VARIABLE)
    if not from_environment:
        pytest.skip("No Swift command-line tool given in %s" % SWIFT_CLI_ENVIRONMENT_VARIABLE)
    return Path(from_environment).resolve()


CLI_PATH_GETTERS = {"rust": _get_rust_cli_path, "swift": _get_swift_cli_path}


def _write_cli_outputs(outputs_dir: Path, implementation="rust") -> list:
    """Outputs of a command-line tool, in each format, offloaded and bundled, and as a flightbox file for the tools
    of FLIGHTBOX_CLI_IMPLEMENTATIONS, with a manifest."""
    from wacryptolib.utilities import dump_to_cbor_bytes

    interop = _interop()
    cli_path = CLI_PATH_GETTERS[implementation]()
    profile_name = "synthetic_all_payload_algos"
    profile_path = outputs_dir / "profile.cbor"
    profile_path.write_bytes(interop.get_profile(profile_name)[3])
    metadata_path = outputs_dir / "metadata.cbor"
    metadata_path.write_bytes(dump_to_cbor_bytes(interop.METADATA_SAMPLES["ascii"]))
    payload = interop.corpus.generate_sha256_counter_bytes(b"binding-outputs-check", 70001)
    input_path = outputs_dir / "payload.bin"
    input_path.write_bytes(payload)
    entries = []
    for document_format in CRYPTAINER_SUFFIXES:
        for offloaded in (True, False):
            basename = "%s_cli_%s_%s" % (implementation, document_format, "offloaded" if offloaded else "bundled")
            command = [str(cli_path), "-p", str(profile_path), "-m", str(metadata_path), "--format", document_format]
            command += ["-o", str(outputs_dir / basename), str(input_path)]
            if not offloaded:
                command.append("--bundle")
            process = subprocess.run(command, capture_output=True, timeout=600)
            assert process.returncode == 0, process.stderr.decode(errors="replace")
            cryptainer_name = basename + CRYPTAINER_SUFFIXES[document_format]
            entries.append(
                dict(
                    name=basename,
                    profile_name=profile_name,
                    cryptainer=cryptainer_name,
                    payload_file=cryptainer_name + ".payload" if offloaded else None,
                    metadata_name="ascii",
                    payload_sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
    if implementation in FLIGHTBOX_CLI_IMPLEMENTATIONS:
        basename = "%s_cli_flightbox" % implementation
        command = [str(cli_path), "-p", str(profile_path), "-m", str(metadata_path), "--format", "flightbox"]
        command += ["-o", str(outputs_dir / basename), str(input_path)]
        process = subprocess.run(command, capture_output=True, timeout=600)
        assert process.returncode == 0, process.stderr.decode(errors="replace")
        entries.append(
            dict(
                name=basename,
                profile_name=profile_name,
                cryptainer=basename + FLIGHTBOX_FILE_SUFFIX,
                payload_file=None,
                metadata_name="ascii",
                payload_sha256=hashlib.sha256(payload).hexdigest(),
            )
        )
    (outputs_dir / "manifest.json").write_text(json.dumps(dict(outputs=entries), indent=1), encoding="utf8")
    return entries


@pytest.mark.parametrize("implementation", sorted(CLI_PATH_GETTERS))
def test_check_passes_on_cli_outputs(implementation, tmp_path):
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    entries = _write_cli_outputs(outputs_dir, implementation)
    assert _get_manifest_entries(outputs_dir) == entries
    for entry in entries:
        check_binding_output(outputs_dir, entry, tmp_path / "work")


def test_check_fails_on_a_truncated_cryptainer(tmp_path):
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    entries = _write_cli_outputs(outputs_dir)
    for entry in entries:
        cryptainer_path = outputs_dir / entry["cryptainer"]
        cryptainer_path.write_bytes(cryptainer_path.read_bytes()[:-7])
        with pytest.raises(Exception):
            check_binding_output(outputs_dir, entry, tmp_path / ("work-" + entry["name"]))


def test_check_fails_on_a_wrong_payload_digest(tmp_path):
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    entry = _write_cli_outputs(outputs_dir)[0]
    entry = dict(entry, payload_sha256=hashlib.sha256(b"another payload").hexdigest())
    with pytest.raises(AssertionError):
        check_binding_output(outputs_dir, entry, tmp_path / "work")


# THE SWIFT COMMAND-LINE TOOL AGAINST THE RUST ONE #


@pytest.mark.parametrize(
    "arguments",
    [
        ["--help"],
        ["-p", "profile.cbor", "-h", "--unknown"],
        [],
        ["input.bin"],
        ["-p", "profile.cbor"],
        ["--unknown", "-p", "profile.cbor", "input.bin"],
        ["-f", "json"],
        ["input.bin", "-p"],
        ["input.bin", "--chunk-size"],
        ["-p", "profile.cbor", "--format", "yaml", "input.bin"],
        ["-p", "profile.cbor", "--chunk-size", "0", "input.bin"],
        ["-p", "profile.cbor", "--chunk-size", "", "input.bin"],
        ["-p", "profile.cbor", "input.bin", "other.bin"],
        ["-p", "-", "-o", "out", "-"],
        ["-p", "-", "-m", "-", "input.bin"],
        ["-p", "profile.cbor", "-"],
        ["-p", "profile.cbor", b"input-\xff.bin"],
        # Accepted command lines, whose files are refused
        ["-p", "missing.cbor", "input.bin"],
        ["-p", "input.bin", "input.bin"],
        ["-p", "input.bin", "-o", ".crypt", "input.bin"],
        ["-p", "input.bin", "-o", "missing/out", "input.bin"],
        # The flightbox format
        ["-p", "profile.cbor", "--format", "flightbox ", "input.bin"],
        ["-p", "input.bin", "--format", "FlightBox", "input.bin"],
        ["-p", "input.bin", "--format", "flightbox", "--bundle", "--force", "input.bin"],
        ["-p", "input.bin", "-o", ".FLIGHTBOX", "--format", "flightbox", "input.bin"],
        ["-p", "input.bin", "-o", "missing/out.flightbox", "--format", "flightbox", "input.bin"],
    ],
    ids=lambda arguments: repr(arguments)[1:-1] or "none",
)
def test_swift_cli_messages_are_those_of_the_rust_cli(arguments, tmp_path):
    # Both paths first, since a missing tool skips the test, before anything is run
    cli_paths = {implementation: CLI_PATH_GETTERS[implementation]().resolve() for implementation in ("rust", "swift")}
    if os.name == "nt" and any(isinstance(argument, bytes) for argument in arguments):
        pytest.skip("Windows command lines are Unicode: an undecodable argument cannot be passed")
    results = []
    for implementation, cli_path in cli_paths.items():
        work_dir = tmp_path / implementation
        work_dir.mkdir()
        (work_dir / "input.bin").write_bytes(b"not a profile")
        process = subprocess.run(
            [str(cli_path), *arguments], capture_output=True, cwd=work_dir, stdin=subprocess.DEVNULL, timeout=600
        )
        assert [path.name for path in work_dir.iterdir()] == ["input.bin"]
        results.append((process.returncode, process.stdout, process.stderr))
    assert results[1] == results[0]
    assert results[0][0] == (0 if {"-h", "--help"} & set(arguments) else 1 if b"Usage" not in results[0][2] else 2)
