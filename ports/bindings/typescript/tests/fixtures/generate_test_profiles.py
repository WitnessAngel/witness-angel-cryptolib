# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Device profiles of the TypeScript tests that no shared fixture holds, derived from the samples of
ports/reimplementations/rust/test_vectors/device_profile_samples.json and written to test_profiles.json:
- missing_second_key: minimal_rsa_authenticator with a second key cipher layer in its first payload layer, for an
  authenticator of which the profile has no public key (spec "Error location");
- throughput_aes_eax, throughput_chacha20_poly1305: minimal_rsa_authenticator with its single payload layer in
  AES_EAX or CHACHA20_POLY1305, for the throughput measurement (tests/throughput, task 7.3).

Usage, from the repository root, with wacryptolib importable (PYTHONPATH=src):
    python ports/bindings/typescript/tests/fixtures/generate_test_profiles.py [--check]
With --check, the committed file is compared with a fresh generation instead of being written.
"""

import argparse
import base64
import copy
import json
import sys
import uuid
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parent
REPOSITORY_ROOT = FIXTURES_DIR.parents[4]
SAMPLES_PATH = REPOSITORY_ROOT / "ports" / "reimplementations" / "rust" / "test_vectors" / "device_profile_samples.json"
OUTPUT_PATH = FIXTURES_DIR / "test_profiles.json"


def _get_sample_cbor(name: str) -> bytes:
    samples = json.loads(SAMPLES_PATH.read_text(encoding="utf8"))
    (sample,) = [sample for sample in samples if sample["name"] == name]
    return bytes.fromhex(sample["cbor"])


def generate() -> str:
    from wacryptolib.utilities import dump_to_cbor_bytes, load_from_cbor_bytes

    profile = load_from_cbor_bytes(_get_sample_cbor("minimal_rsa_authenticator"))
    key_cipher_layers = profile["cryptoconf"]["payload_cipher_layers"][0]["key_cipher_layers"]
    second_layer = copy.deepcopy(key_cipher_layers[0])
    assert second_layer["key_cipher_trustee"]["trustee_type"] == "authenticator", second_layer
    second_layer["key_cipher_trustee"]["keystore_uid"] = uuid.UUID(bytes=b"\x0d" * 16)
    key_cipher_layers.append(second_layer)
    profiles = {
        "missing_second_key": dict(
            cbor_base64=base64.b64encode(dump_to_cbor_bytes(profile)).decode("ascii"),
            expected_status="WA_STATUS_MISSING_PUBLIC_KEY",
            expected_location="cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]",
        )
    }
    for payload_cipher_algo in ("AES_EAX", "CHACHA20_POLY1305"):
        profile = load_from_cbor_bytes(_get_sample_cbor("minimal_rsa_authenticator"))
        (payload_cipher_layer,) = profile["cryptoconf"]["payload_cipher_layers"]
        payload_cipher_layer["payload_cipher_algo"] = payload_cipher_algo
        profiles["throughput_" + payload_cipher_algo.lower()] = dict(
            cbor_base64=base64.b64encode(dump_to_cbor_bytes(profile)).decode("ascii"),
            expected_status="WA_STATUS_OK",
            expected_location="",
        )
    return json.dumps(profiles, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare with the committed file")
    arguments = parser.parse_args(argv)
    text = generate()
    if arguments.check:
        if OUTPUT_PATH.read_text(encoding="utf8") != text:
            print("error: %s is stale, run %s" % (OUTPUT_PATH, Path(__file__).name), file=sys.stderr)
            return 1
        print("%s is fresh" % OUTPUT_PATH)
        return 0
    OUTPUT_PATH.write_text(text, encoding="utf8", newline="\n")
    print("wrote %s" % OUTPUT_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
