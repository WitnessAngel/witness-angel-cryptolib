"""
Memory profiling of the CPython encryption of a payload into cryptainers.

Reports the peak of traced Python allocations (stdlib tracemalloc, no dependency) and, if memory-profiler is installed
("pip install memory_profiler"), a line-by-line view of the scenario, or of selected library functions.

Usage:
    python scripts/profile_memory_usage.py [--payload-mib 100] [--no-offload] [--per-function]

The payload is enqueued directly into the CryptainerStorage (no tarfile aggregation, which would duplicate the payload
in memory and pollute the measure of the encryption itself). The library is never modified: --per-function wraps
some of its functions at runtime.
"""

import argparse
import io
import tempfile
import tracemalloc
from datetime import datetime, timezone

from wacryptolib.cryptainer import CryptainerStorage, LOCAL_KEYFACTORY_TRUSTEE_MARKER, DUMMY_KEYSTORE_POOL

CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo=payload_cipher_algo,
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[],
        )
        for payload_cipher_algo in ("AES_EAX", "CHACHA20_POLY1305", "AES_CBC")
    ]
)

# (module, function qualified name) wrapped by --per-function: the hot spots of an encryption
PROFILED_FUNCTIONS = [
    ("wacryptolib.cryptainer._encryptor", "CryptainerEncryptor.encrypt_data"),
    ("wacryptolib.cryptainer._encryptor", "CryptainerEncryptor._encrypt_and_hash_payload"),
    ("wacryptolib.cryptainer._encryptor", "CryptainerEncryptor._generate_cryptainer_base_and_secrets"),
]


def _get_memory_profiler_profile():
    try:
        from memory_profiler import profile
    except ImportError:
        return None
    return profile


def _wrap_functions_with_profile(profile):
    """Wrap library functions at runtime, skipping the ones which do not exist in this version."""
    import importlib

    for module_name, qualname in PROFILED_FUNCTIONS:
        owner = importlib.import_module(module_name)
        *class_names, func_name = qualname.split(".")
        for class_name in class_names:
            owner = getattr(owner, class_name, None)
        if owner is None or not hasattr(owner, func_name):
            print("Cannot profile %s.%s (not found)" % (module_name, qualname))
            continue
        setattr(owner, func_name, profile(getattr(owner, func_name), precision=4))


def run_scenario(payload_mib: int, offload: bool):
    now = datetime.now(tz=timezone.utc)

    with tempfile.TemporaryDirectory() as tmp_path:
        print(">>>>> PUTTING CRYPTAINERS IN", tmp_path)
        cryptainer_storage = CryptainerStorage(
            default_cryptoconf=CRYPTOCONF, cryptainer_dir=tmp_path, offload_payload_ciphertext=offload,
            keystore_pool=DUMMY_KEYSTORE_POOL,  # In-memory keys are enough for profiling
        )

        payload = b"abcdefghij" * (payload_mib * 1024**2 // 10)
        copy_payload = io.BytesIO(payload)  # To stress memory
        del copy_payload

        cryptainer_storage.enqueue_file_for_encryption(
            filename_base="%s_dummy_sensor.bin" % now.strftime("%Y%m%d_%H%M%S"),
            payload=payload,
            cryptainer_metadata=None,
        )
        cryptainer_storage.wait_for_idle_state()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--payload-mib", type=int, default=100)
    parser.add_argument("--no-offload", action="store_true", help="keep payload ciphertext inside the cryptainer")
    parser.add_argument("--per-function", action="store_true", help="line-by-line report of selected library functions")
    args = parser.parse_args()

    profile = _get_memory_profiler_profile()
    if args.per_function:
        if profile is None:
            parser.error("--per-function requires memory-profiler")
        _wrap_functions_with_profile(profile)

    scenario = run_scenario
    if profile is not None and not args.per_function:
        scenario = profile(run_scenario, precision=4)

    tracemalloc.start()
    scenario(payload_mib=args.payload_mib, offload=not args.no_offload)
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(">>>>> tracemalloc: current %.2f MiB, peak %.2f MiB (payload %d MiB)" % (current / 1024**2, peak / 1024**2, args.payload_mib))


if __name__ == "__main__":
    main()
