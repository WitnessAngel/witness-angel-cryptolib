# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
The committed golden parity cases (cases.json) are those that generate_golden_parity_cases.py makes now: regenerated
into a temporary directory with the native Rust test driver, and compared case by case.

The driver is $WA_RUST_TEST_DRIVER, else ports/reimplementations/rust/target/debug/wa_flightbox_test_driver; the test is
skipped when there is none, unless WA_REQUIRE_ALL_STEPS=1.
"""

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_golden_parity_cases  # noqa: E402


def _get_driver_path() -> Path:
    driver_path = generate_golden_parity_cases.get_default_driver_path()
    if not driver_path.is_file():
        message = "No native Rust test driver at %s (set %s)" % (
            driver_path,
            generate_golden_parity_cases.DRIVER_ENVIRONMENT_VARIABLE,
        )
        if os.environ.get("WA_REQUIRE_ALL_STEPS") == "1":
            pytest.fail(message)
        pytest.skip(message)
    return driver_path


def compare_cases(committed: list, regenerated: list) -> list:
    """The differences between two case lists, as readable messages naming the case and its field."""
    differences = []
    committed_by_name = {case["name"]: case for case in committed}
    regenerated_by_name = {case["name"]: case for case in regenerated}
    for name in sorted(set(committed_by_name) ^ set(regenerated_by_name)):
        differences.append("case %s: only in the %s cases" % (name, "committed" if name in committed_by_name else "regenerated"))
    for name in committed_by_name.keys() & regenerated_by_name.keys():
        for field in sorted(committed_by_name[name].keys() | regenerated_by_name[name].keys()):
            if committed_by_name[name].get(field) != regenerated_by_name[name].get(field):
                differences.append("case %s: field %s differs" % (name, field))
    if not differences and [case["name"] for case in committed] != [case["name"] for case in regenerated]:
        differences.append("the cases are in another order")
    return sorted(differences)


def test_committed_cases_are_fresh(tmp_path):
    driver_path = _get_driver_path()
    output_path = tmp_path / "cases.json"
    generate_golden_parity_cases.main(["--driver", str(driver_path), "--output", str(output_path)])
    committed_text = generate_golden_parity_cases.CASES_PATH.read_text(encoding="utf8")
    regenerated_text = output_path.read_text(encoding="utf8")
    differences = compare_cases(json.loads(committed_text), json.loads(regenerated_text))
    assert not differences, "cases.json is stale, run generate_golden_parity_cases.py:\n" + "\n".join(differences)
    assert (
        committed_text == regenerated_text
    ), "cases.json is not formatted as generate_golden_parity_cases.py writes it"


def test_comparison_names_the_changed_case():
    cases = json.loads(generate_golden_parity_cases.CASES_PATH.read_text(encoding="utf8"))
    edited = json.loads(json.dumps(cases))
    cryptainer = bytearray(generate_golden_parity_cases.base64.b64decode(edited[3]["cryptainer_base64"]))
    cryptainer[len(cryptainer) // 2] ^= 0x01
    edited[3]["cryptainer_base64"] = generate_golden_parity_cases.encode(bytes(cryptainer))
    assert compare_cases(cases, edited) == ["case %s: field cryptainer_base64 differs" % cases[3]["name"]]


def _build_metadata_tree(description):
    """The Python metadata tree of a metadata_description node, for wacryptolib's encoder."""
    import uuid

    node_type = description["type"]
    if node_type == "null":
        return None
    if node_type in ("boolean", "text"):
        return description["value"]
    if node_type == "integer":
        return int(description["value"])
    if node_type == "bytes":
        return generate_golden_parity_cases.base64.b64decode(description["base64"])
    if node_type == "uuid":
        return uuid.UUID(description["value"])
    if node_type == "array":
        return [_build_metadata_tree(item) for item in description["items"]]
    if node_type == "map":
        return {entry["key"]: _build_metadata_tree(entry["value"]) for entry in description["entries"]}
    raise AssertionError("unknown node type %r" % node_type)


def test_metadata_descriptions_encode_to_the_metadata_bytes():
    # The descriptions that the Java and Swift encoders replay give wacryptolib's bytes of the case
    from wacryptolib.utilities import dump_to_cbor_bytes

    cases = json.loads(generate_golden_parity_cases.CASES_PATH.read_text(encoding="utf8"))
    described_cases = [case for case in cases if case["metadata_description"] is not None]
    assert len(described_cases) == 24
    for case in cases:
        assert (case["metadata_description"] is None) == (case["metadata_cbor_base64"] is None), case["name"]
    for case in described_cases:
        metadata_cbor = dump_to_cbor_bytes(_build_metadata_tree(case["metadata_description"]))
        assert generate_golden_parity_cases.encode(metadata_cbor) == case["metadata_cbor_base64"], case["name"]
