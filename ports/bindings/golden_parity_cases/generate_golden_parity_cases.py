# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Generate the golden parity cases of the bindings over the Rust flightbox library (ports/bindings/README.md): cryptainers
made by the native Rust test driver's "encrypt-cryptainer" with fixed seeds and clock, which every binding must
reproduce byte for byte through its own API.

The profiles are built with the helpers of the interop suite (ports/reimplementations/c-language/tests/interop): two of
the corpus (2026_cbor_key_ciphertexts 01_single_layer and 05_mixable) and four of its parity profiles, so that every
payload cipher, every asymmetric cipher, Shamir shared secrets and nested symmetric layers appear. Each runs in both
document formats, inline and offloaded, with and without metadata.

cases.json is a list of cases, each with:
- name, profile_cbor_base64;
- payload_base64, chunk_sizes (the chunk sizes a binding replays the case with, each giving the same bytes; 0 means
  the whole payload in one call);
- metadata_cbor_base64 (or null), and metadata_name, the key of the metadata sample in the interop suite's
  METADATA_SAMPLES (or null), for bindings that also give the metadata as a tree of their language;
- metadata_description (or null), the same metadata tree described in JSON for bindings with their own WA-CBOR
  encoder (added by add-java-swift-flightbox-bindings), each node being one of:
  {"type": "null"}, {"type": "boolean", "value": true}, {"type": "integer", "value": "-42"} (a decimal string, so
  that 64-bit values survive JSON parsers), {"type": "text", "value": "..."}, {"type": "bytes", "base64": "..."},
  {"type": "uuid", "value": "12345678-1234-4234-8234-123456789abc"}, {"type": "array", "items": [node, ...]},
  {"type": "map", "entries": [{"key": "...", "value": node}, ...]}, map entries in the order of the Python
  dictionary (the encoder sorts them);
- document_format ("json" or "cbor"), offloaded;
- seed, start_time (the driver's --seed and --time);
- cryptainer_base64, payload_ciphertext_base64 (empty when inline).
A binding ignores the optional fields it has no use for.

Usage, from the repository root, with wacryptolib importable (PYTHONPATH=src) and the native Rust host tools built:
    python ports/bindings/golden_parity_cases/generate_golden_parity_cases.py [--driver PATH] [--output PATH]
The driver defaults to $WA_RUST_TEST_DRIVER, else ports/reimplementations/rust/target/debug/wa_flightbox_test_driver.
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

GOLDEN_CASES_DIR = Path(__file__).resolve().parent
REPOSITORY_ROOT = GOLDEN_CASES_DIR.parents[2]
INTEROP_DIR = REPOSITORY_ROOT / "ports" / "reimplementations" / "c-language" / "tests" / "interop"
CASES_PATH = GOLDEN_CASES_DIR / "cases.json"
DRIVER_ENVIRONMENT_VARIABLE = "WA_RUST_TEST_DRIVER"
DRIVER_NAME = "wa_flightbox_test_driver"

# The default clock of the test drivers, in 1/10000 s
START_TIME = 17_672_256_000_000
CHUNK_SIZES = [0, 1, 16, 17, 4099]
PAYLOAD_LENGTH = 4133
METADATA_NAME = "ascii"
DOCUMENT_FORMATS = ("json", "cbor")

# Corpus profiles by their asset (generation directory, stem), then parity profiles of the interop suite by name
CORPUS_ASSETS = (
    ("2026_cbor_key_ciphertexts", "01_single_layer"),
    ("2026_cbor_key_ciphertexts", "05_mixable"),
)
INTEROP_PROFILE_NAMES = (
    "synthetic_all_payload_algos",
    "synthetic_nested_symmetric_layers",
    "current_05_shamir_authenticators",
    "post_quantum_07_pq_hybrid_unsigned",
)
SYMMETRIC_ALGOS = {"AES_CBC", "AES_EAX", "CHACHA20_POLY1305"}
ASYMMETRIC_ALGOS = {"RSA_OAEP", "ECIES_X25519", "ML_KEM_768"}
SHARED_SECRET_ALGO_MARKER = "[SHARED_SECRET]"


def import_interop_helpers():
    """The interop suite's profile module (which puts its own helpers and wacryptolib's corpus helpers on the path)."""
    if str(INTEROP_DIR) not in sys.path:
        sys.path.insert(0, str(INTEROP_DIR))
    import test_c_flightbox_cryptainer_interop as interop

    return interop


def get_default_driver_path() -> Path:
    from_environment = os.environ.get(DRIVER_ENVIRONMENT_VARIABLE)
    if from_environment:
        return Path(from_environment)
    debug_dir = REPOSITORY_ROOT / "ports" / "reimplementations" / "rust" / "target" / "debug"
    for candidate in (debug_dir / DRIVER_NAME, debug_dir / (DRIVER_NAME + ".exe")):
        if candidate.is_file():
            return candidate
    return debug_dir / DRIVER_NAME


def get_profile_names(interop) -> list:
    """The interop suite's names of the profiles of the cases: corpus ones from their asset, WA-CBOR serialization."""
    names = []
    for generation, stem in CORPUS_ASSETS:
        matches = [
            name
            for name, (relative_path, _must_strip_signatures) in interop.CORPUS_CRYPTOCONFS.items()
            if relative_path == "%s/%s.cryptoconf.cbor" % (generation, stem)
        ]
        assert len(matches) == 1, (generation, stem, matches)
        names.append(matches[0])
    for name in INTEROP_PROFILE_NAMES:
        assert name in interop.PROFILE_NAMES, name
        names.append(name)
    return names


def check_coverage(cryptoconfs: list):
    """Every payload cipher, every asymmetric cipher, a Shamir shared secret and nested symmetric layers appear."""
    payload_cipher_algos = set()
    key_cipher_algos = set()
    has_nested_symmetric_layer = False

    def walk(key_cipher_layers):
        nonlocal has_nested_symmetric_layer
        for layer in key_cipher_layers:
            key_cipher_algos.add(layer["key_cipher_algo"])
            if layer["key_cipher_algo"] == SHARED_SECRET_ALGO_MARKER:
                for shard in layer["key_shared_secret_shards"]:
                    walk(shard["key_cipher_layers"])
            elif "key_cipher_layers" in layer:
                has_nested_symmetric_layer |= layer["key_cipher_algo"] in SYMMETRIC_ALGOS
                walk(layer["key_cipher_layers"])

    for cryptoconf in cryptoconfs:
        for payload_cipher_layer in cryptoconf["payload_cipher_layers"]:
            payload_cipher_algos.add(payload_cipher_layer["payload_cipher_algo"])
            walk(payload_cipher_layer["key_cipher_layers"])
    assert payload_cipher_algos == SYMMETRIC_ALGOS, payload_cipher_algos
    assert ASYMMETRIC_ALGOS <= key_cipher_algos, key_cipher_algos
    assert SHARED_SECRET_ALGO_MARKER in key_cipher_algos, key_cipher_algos
    assert has_nested_symmetric_layer


def describe_metadata(tree):
    """The JSON description of a metadata tree (see metadata_description in this module's docstring)."""
    import uuid

    if tree is None:
        return {"type": "null"}
    if isinstance(tree, bool):
        return {"type": "boolean", "value": tree}
    if isinstance(tree, int):
        return {"type": "integer", "value": str(tree)}
    if isinstance(tree, str):
        return {"type": "text", "value": tree}
    if isinstance(tree, bytes):
        return {"type": "bytes", "base64": encode(tree)}
    if isinstance(tree, uuid.UUID):
        return {"type": "uuid", "value": str(tree)}
    if isinstance(tree, list):
        return {"type": "array", "items": [describe_metadata(item) for item in tree]}
    if isinstance(tree, dict):
        assert all(isinstance(key, str) for key in tree), tree
        return {"type": "map", "entries": [{"key": key, "value": describe_metadata(value)} for key, value in tree.items()]}
    raise TypeError("no description for the metadata value %r" % (tree,))


def get_seed(*items) -> int:
    return zlib.crc32(repr(items).encode("utf8")) + 1


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def run_driver(driver_path: Path, arguments: list) -> dict:
    command = [str(driver_path), *map(str, arguments)]
    process = subprocess.run(command, capture_output=True, timeout=600)
    assert process.returncode == 0, (command, process.returncode, process.stderr.decode(errors="replace"))
    output = json.loads(process.stdout)
    assert output["status"] == "WA_STATUS_OK", output
    return output


def generate_cases(driver_path: Path) -> list:
    """Every case, in a stable order."""
    from wacryptolib.utilities import dump_to_cbor_bytes

    interop = import_interop_helpers()
    profile_names = get_profile_names(interop)
    profiles = {name: interop.get_profile(name) for name in profile_names}
    check_coverage([profile[0] for profile in profiles.values()])
    payload = interop.corpus.generate_sha256_counter_bytes(b"bindings-golden-case-payload", PAYLOAD_LENGTH)
    metadata_cbor = dump_to_cbor_bytes(interop.METADATA_SAMPLES[METADATA_NAME])
    metadata_description = describe_metadata(interop.METADATA_SAMPLES[METADATA_NAME])

    cases = []
    with tempfile.TemporaryDirectory() as work_dir:
        work_dir = Path(work_dir)
        input_path = work_dir / "payload.bin"
        input_path.write_bytes(payload)
        metadata_path = work_dir / "metadata.cbor"
        metadata_path.write_bytes(metadata_cbor)
        for profile_name in profile_names:
            profile_bytes = profiles[profile_name][3]
            profile_path = work_dir / "profile.cbor"
            profile_path.write_bytes(profile_bytes)
            for document_format in DOCUMENT_FORMATS:
                for offloaded in (False, True):
                    for metadata_name in (None, METADATA_NAME):
                        seed = get_seed(profile_name, document_format, offloaded, metadata_name)
                        cryptainer_path = work_dir / ("case.crypt." + document_format)
                        payload_path = work_dir / ("case.crypt.%s.payload" % document_format)
                        for path in (cryptainer_path, payload_path):
                            path.unlink(missing_ok=True)
                        arguments = [
                            "encrypt-cryptainer",
                            "--profile", profile_path,
                            "--input", input_path,
                            "--output-cryptainer", cryptainer_path,
                            "--format", document_format,
                            "--chunk-size", 0,
                            "--seed", seed,
                            "--time", START_TIME,
                        ]  # fmt: skip
                        if offloaded:
                            arguments += ["--output-payload", payload_path]
                        if metadata_name is not None:
                            arguments += ["--metadata", metadata_path]
                        run_driver(driver_path, arguments)
                        cases.append(
                            dict(
                                name="%s/%s/%s/%s"
                                % (
                                    profile_name,
                                    document_format,
                                    "offloaded" if offloaded else "inline",
                                    metadata_name or "no_metadata",
                                ),
                                profile_cbor_base64=encode(profile_bytes),
                                payload_base64=encode(payload),
                                chunk_sizes=CHUNK_SIZES,
                                metadata_cbor_base64=None if metadata_name is None else encode(metadata_cbor),
                                metadata_name=metadata_name,
                                metadata_description=None if metadata_name is None else metadata_description,
                                document_format=document_format,
                                offloaded=offloaded,
                                seed=seed,
                                start_time=START_TIME,
                                cryptainer_base64=encode(cryptainer_path.read_bytes()),
                                payload_ciphertext_base64=encode(payload_path.read_bytes()) if offloaded else "",
                            )
                        )
    return cases


def dump_cases(cases: list) -> str:
    return json.dumps(cases, indent=1, sort_keys=False) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--driver", type=Path, default=None, help="the native Rust test driver")
    parser.add_argument("--output", type=Path, default=CASES_PATH, help="the file to write (default: cases.json)")
    arguments = parser.parse_args(argv)
    driver_path = arguments.driver or get_default_driver_path()
    if not driver_path.is_file():
        parser.error("no test driver at %s: build wa_flightbox_host_tools, or give --driver" % driver_path)
    cases = generate_cases(driver_path)
    arguments.output.write_text(dump_cases(cases), encoding="utf8", newline="\n")
    print("%d cases written to %s" % (len(cases), arguments.output))


if __name__ == "__main__":
    main()
