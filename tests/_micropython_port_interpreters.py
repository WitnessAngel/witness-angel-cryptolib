# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""Helpers running parts of the MicroPython flightbox port (ports/reimplementations/micropython/) in a subprocess,
under CPython or under the MicroPython interpreter of the WA_MICROPYTHON environment variable (a command line, split
on whitespace, e.g. the path of a unix port binary), else "micropython" in PATH. Without one, MicroPython variants are
skipped, unless WA_REQUIRE_MICROPYTHON is set to a non-empty value (as in CI), which makes them fail.

The validation driver (_micropython_port_validation_driver.py) runs check cases, each having a name, a check kind, the
expected observations, and data: a data tree (dicts, lists, tuples, sets, str, bytes, bytearrays, UUIDs, ints, floats,
booleans, None) flattened into a list of tokens by encode_data_tree(), since JSON lacks most of these types and
MicroPython's recursion limit (about 100 frames on its unix port) forbids recursive decoding of deep trees. A container
appearing several times in the tree (a DAG) is written once, then referenced, so that the driver rebuilds the same
sharing, whatever the number of paths leading to it.

check_port_cryptainer() runs the conformance checks that apply to the port on the cryptainers it produces, under
either interpreter."""

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

REPOSITORY_DIR = Path(__file__).resolve().parents[1]
MICROPYTHON_DIR = REPOSITORY_DIR / "ports" / "reimplementations" / "micropython"
VALIDATION_DRIVER_PATH = Path(__file__).resolve().with_name("_micropython_port_validation_driver.py")

INTERPRETERS = ["cpython", "micropython"]


def get_micropython_command():
    command = os.environ.get("WA_MICROPYTHON")  # E.g. the path of a unix port binary
    if command:
        return command.split()
    binary = shutil.which("micropython")
    return [binary] if binary else None


def get_interpreter_command(interpreter):
    """Return the command line of this interpreter, or skip the test (fail it, if WA_REQUIRE_MICROPYTHON is set)."""
    if interpreter == "cpython":
        return [sys.executable, "-I"]
    command = get_micropython_command()
    if not command:
        message = "No MicroPython interpreter (set WA_MICROPYTHON, or put micropython in PATH)"
        if os.environ.get("WA_REQUIRE_MICROPYTHON"):  # E.g. in CI, where a missing interpreter is a setup error
            pytest.fail(message + ", while WA_REQUIRE_MICROPYTHON is set")
        pytest.skip(message)
    return command


def encode_text(text):
    """Return the UTF-8 bytes of a str: the raw bytes of a simulated MicroPython str, and lone surrogates encoded as
    such (like MicroPython's chr(0xD800) does)."""
    raw = getattr(text, "raw", None)  # See MicroPythonStr in test_micropython_port_text_validation.py
    return raw if raw is not None else text.encode("utf-8", "surrogatepass")


def encode_data_tree(tree):
    """Flatten a data tree into a JSON-serializable list of (tag, payload) tokens, in prefix order: containers have
    their item count as payload (dicts their key-value pair count), followed by their items (keys and values
    alternating). A container already written is replaced by a ("ref", index) token, its index counting the
    containers in the order they are written, from 0. Iterative, for trees deeper than the recursion limit.

    Cycles can't be encoded: a reference to a container not yet complete is refused by the driver."""
    tokens = []
    container_indexes = {}  # id() of each container written, the tree keeping them all alive
    pending_items = [tree]
    while pending_items:
        item = pending_items.pop()
        if type(item) in (list, tuple, set, dict):
            index = container_indexes.get(id(item))
            if index is not None:
                tokens += ["ref", index]
                continue
            container_indexes[id(item)] = len(container_indexes)
        if item is None:
            tokens += ["none", 0]
        elif isinstance(item, bool):
            tokens += ["bool", item]
        elif isinstance(item, int):
            tokens += ["int", str(item)]  # Of any size
        elif isinstance(item, float):
            tokens += ["float", repr(item)]  # E.g. "inf"
        elif isinstance(item, str):
            tokens += ["str", encode_text(item).hex()]
        elif type(item) in (bytes, bytearray):
            tokens += [type(item).__name__, item.hex()]
        elif isinstance(item, uuid.UUID):
            tokens += ["uuid", item.hex]
        elif type(item) in (list, tuple, set):
            tokens += [type(item).__name__, len(item)]
            pending_items.extend(reversed(list(item)))
        elif type(item) is dict:
            tokens += ["dict", len(item)]
            children = []
            for key, value in item.items():
                children += [key, value]
            pending_items.extend(reversed(children))
        else:
            raise TypeError("Can't encode %r" % (item,))
    return tokens


def make_case(name, check, expected, **data):
    """Build a check case of the validation driver, whose data is given as keyword arguments."""
    return dict(name=name, check=check, expected=expected, data=encode_data_tree(data))


def run_validation_driver(interpreter, cases, tmp_path):
    """Run the validation driver on these cases under this interpreter, and return its result dicts."""
    command = get_interpreter_command(interpreter)
    request_path, output_path = tmp_path / "request.jsonl", tmp_path / "results.jsonl"
    # One line per case, without its expectations, so that the default heap of MicroPython's unix port suffices
    request_lines = [json.dumps(dict(name=case["name"], check=case["check"], data=case["data"])) for case in cases]
    request_path.write_text("\n".join(request_lines) + "\n", encoding="utf8")
    subprocess.run(
        [*command, str(VALIDATION_DRIVER_PATH), str(MICROPYTHON_DIR), str(request_path), str(output_path)],
        check=True,
        timeout=600,
    )
    # MicroPython writes the str it holds as is, even ill-formed UTF-8 (e.g. in error messages)
    results = [json.loads(line.decode("utf8", "surrogateescape")) for line in output_path.read_bytes().splitlines()]
    assert [result["name"] for result in results] == [case["name"] for case in cases]
    return results


def check_port_cryptainer(cryptainer, keystore_pool, payload):
    """Run on a finished cryptainer of the port the checks of section 12.2 of the encryptor specification that apply to
    a port writing no file layout nor byte-exact JSON (check 2): check 1 in Python and JSON-Schema modes, check 3 (its
    key ciphertexts are all Extended JSON, the only format of the port), and the decryption of check 4 by wacryptolib,
    of the cryptainer as given and after its conversion to WA-CBOR (what "flightbox convert-format" does to an inline
    cryptainer). Threshold subsets are not tried, the test keystores giving every shard trustee the same keys."""
    from conftest import get_error_entries_besides_unauthenticated_payload
    from _compatibility_corpus import check_key_ciphertext_formats
    from wacryptolib.cryptainer import check_cryptainer_sanity, decrypt_payload_from_cryptainer
    from wacryptolib.utilities import dump_to_cbor_bytes, dump_to_json_bytes, load_from_cbor_bytes

    check_cryptainer_sanity(cryptainer)
    check_cryptainer_sanity(json.loads(dump_to_json_bytes(cryptainer)), jsonschema_mode=True)
    check_key_ciphertext_formats(cryptainer, "json")
    converted_cryptainer = load_from_cbor_bytes(dump_to_cbor_bytes(cryptainer))
    check_cryptainer_sanity(converted_cryptainer)
    for variant_name, variant in [("as produced", cryptainer), ("after conversion to WA-CBOR", converted_cryptainer)]:
        decrypted_payload, operation_report = decrypt_payload_from_cryptainer(variant, keystore_pool=keystore_pool)
        # AES_CBC-only chains are unauthenticated, the port doesn't sign
        assert not get_error_entries_besides_unauthenticated_payload(operation_report), (
            variant_name, operation_report.get_error_entries()
        )
        assert decrypted_payload == payload, variant_name


def find_mismatches(cases, results, expected_skipped_names=()):
    """Return a line for each case whose observations differ from the expected ones, and for any unexpected skip.

    An expected "message_contains" list is matched against the error message, other expected keys must be equal."""
    mismatches = []
    skipped_names = set()
    for case, result in zip(cases, results):
        if "skipped" in result:
            skipped_names.add(case["name"])
            if case["name"] not in expected_skipped_names:
                mismatches.append("%s: unexpectedly skipped (%s)" % (case["name"], result["skipped"]))
            continue
        observed = {key: result.get(key) for key in case["expected"]}
        if "message_contains" in case["expected"]:
            message = result.get("message") or ""
            observed["message_contains"] = [part for part in case["expected"]["message_contains"] if part in message]
        if observed != case["expected"]:
            mismatches.append(
                "%s: expected %s, got %s (message: %r)" % (case["name"], case["expected"], observed, result.get("message"))
            )
    for name in sorted(set(expected_skipped_names) - skipped_names):
        mismatches.append("%s: expected to be skipped, but was run" % name)
    return mismatches
