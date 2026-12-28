"""
Memory profiling of the flightbox cryptographic operations, on MicroPython and on CPython (same stages, same inputs).

    micropython profile_memory.py [payload_chunk_bytes]
    python profile_memory.py [payload_chunk_bytes]

Each stage runs after a full gc. On MicroPython it reports "used" (heap allocated by the stage, garbage included: the
gc only runs when the heap is exhausted, so this is an upper bound of the peak) and
"retained" (after a gc, i.e. the result and imported modules). On CPython, tracemalloc gives the exact "peak" and
"retained", of Python objects only (not of C backends). To find the real limit on MicroPython, shrink the heap until a
MemoryError occurs: `micropython -X heapsize=512k profile_memory.py`. Each stage runs twice: "cold" (including lazy imports) then "warm" (steady state).
Payload chunks are encrypted by a PayloadEncryptor (step 2), around a symkey drawn for each run, outside the measured
section; one-shot encrypt_bytestring() is only profiled for key wrapping (ECIES_X25519).
"""
import sys

try:
    _BASE_DIR = __file__.replace("\\", "/").rpartition("/")[0] or "."
except NameError:
    _BASE_DIR = "."
sys.path.insert(0, _BASE_DIR + "/src")
_LIB_DIR = _BASE_DIR + "/lib"
if sys.implementation.name == "micropython":
    sys.path.insert(1, _LIB_DIR)
else:
    import os, site
    _site_dirs = [os.path.normcase(os.path.abspath(path))
                  for path in site.getsitepackages() + [site.getusersitepackages()]]
    _lib_index = next((index for index, path in enumerate(sys.path)
                       if os.path.normcase(os.path.abspath(path)) in _site_dirs), len(sys.path))
    sys.path.insert(_lib_index, _LIB_DIR)

import gc
import logging
from uuid import UUID

from cryptainer.flightbox_utilities_implementation import FlightboxUtilitiesImpl, ValidatingFlightBox, AUTHENTICATOR_TRUSTEE
from cryptainer.payload_encryption import PayloadEncryptor

IS_MICROPYTHON = sys.implementation.name == "micropython"
if not IS_MICROPYTHON:
    import tracemalloc

TRUSTEE_UID = UUID("5e840838-7532-4b32-ba72-ccd17f7c923a")
KEYCHAIN_UID = UUID("acd7f9f7-849b-44af-9765-9d4913b7f8dd")
KEYCHAIN_UID_X25519 = UUID("0b0b4e47-3a6e-4d0a-9c1c-5c1d6f4a7e11")
X25519_PUBLIC_KEY = bytes([9]) + bytes(31)  # Base point: a valid public key, whose private key is irrelevant here

RSA_OAEP_LAYER = dict(
    key_cipher_algo="RSA_OAEP",
    key_cipher_trustee=dict(trustee_type=AUTHENTICATOR_TRUSTEE, keystore_uid=TRUSTEE_UID),
    keychain_uid=KEYCHAIN_UID,
)

ECIES_LAYER = dict(
    key_cipher_algo="ECIES_X25519",
    key_cipher_trustee=dict(trustee_type=AUTHENTICATOR_TRUSTEE, keystore_uid=TRUSTEE_UID),
    keychain_uid=KEYCHAIN_UID_X25519,
)

SHAMIR_LAYER = dict(  # 3 shards, 2 needed, each encrypted for the same RSA trustee
    key_cipher_algo="[SHARED_SECRET]",
    key_shared_secret_threshold=2,
    key_shared_secret_shards=[dict(key_cipher_layers=[RSA_OAEP_LAYER]) for _ in range(3)],
)


def _conf(payload_cipher_algos, key_cipher_layer):
    return dict(payload_cipher_layers=[
        dict(payload_cipher_algo=algo, key_cipher_layers=[key_cipher_layer], payload_ciphertext_signatures=[])
        for algo in payload_cipher_algos])


CRYPTOCONFS = [
    ("base+secrets CHACHA20_POLY1305 / RSA_OAEP", _conf(["CHACHA20_POLY1305"], RSA_OAEP_LAYER)),
    ("base+secrets AES_CBC+CHACHA20 / RSA_OAEP", _conf(["AES_CBC", "CHACHA20_POLY1305"], RSA_OAEP_LAYER)),
    ("base+secrets CHACHA20_POLY1305 / ECIES_X25519", _conf(["CHACHA20_POLY1305"], ECIES_LAYER)),
    ("base+secrets CHACHA20_POLY1305 / Shamir 2of3 RSA", _conf(["CHACHA20_POLY1305"], SHAMIR_LAYER)),
]

# Public key of the test authenticator (same as main.py)
n = 18550036936074777576745860692222929823309849339732419768654179699291152139495559922834976621735536311921517873134983260454935762117010713780022370715702782337501169317789855286485787891194144971453027165749472806656521816427794317257818177125547356250896811776665398428028265103962501107999670516354789549043186362295800968855400059275817415069429507150398646058973164280273097890283834820569305921523093272920020136655934918036481615681408018554452207478475696785278942743360661011323663161746160689975622147380453637216164274299383628735318891050050778834528526183812215083531500158856576001965730296948614878578467
e = 65537


def _heap_used():
    if IS_MICROPYTHON:
        gc.collect()
        return gc.mem_alloc()
    return tracemalloc.get_traced_memory()[0]


def run_stage(name, func, prepare=None):
    """Run a stage twice: the first call is "cold" (lazy imports included), the second "warm" (steady state).

    If given, prepare() is called before each run, outside the measured section, and its result is passed to func:
    e.g. to draw a fresh symkey for each run, since a symkey must encrypt only once."""
    result = None
    for run in ("cold", "warm"):
        if prepare is None:
            result = _run_once("%s [%s]" % (name, run), func)
        else:
            prepared = prepare()
            result = _run_once("%s [%s]" % (name, run), lambda: func(prepared))
        if result is None:  # MemoryError
            break
    return result


def _run_once(name, func):
    """Run func() once, and print the memory it retains and the extra heap it peaked at, in bytes."""
    gc.collect()
    if IS_MICROPYTHON:
        before = gc.mem_alloc()
        free_before = gc.mem_free()
        try:
            result = func()
        except MemoryError:
            print("%-60s MemoryError (free heap before: %d)" % (name, free_before))
            return None
        used = gc.mem_alloc() - before  # Garbage included, as gc only runs when the heap is exhausted: ~ peak
        gc.collect()
        retained = gc.mem_alloc() - before  # Only the result and imported modules are left
        print("%-60s used %8d  retained %8d" % (name, used, retained))
    else:
        tracemalloc.start()
        before = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        result = func()
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        print("%-60s retained %8d  peak %8d" % (name, current - before, peak - before))
    return result


def _payload_secrets(fbutils, cipher_algo):
    """The secrets of step 1 for a single payload cipher layer, around a fresh symkey."""
    symkey = fbutils.generate_symkey(cipher_algo)
    return dict(payload_plaintext_hash_algos=[],
                payload_cipher_layer_extracts=[dict(cipher_algo=cipher_algo, symkey=symkey, hash_algos=[])])


def _encrypt_payload(secrets, chunk):
    """Encrypt a one-chunk payload with a PayloadEncryptor, and return its ciphertext and payload MACs."""
    encryptor = PayloadEncryptor(secrets)
    ciphertext = encryptor.encrypt(chunk)
    last_bytes, payload_macs_list = encryptor.finalize()
    return ciphertext + last_bytes, payload_macs_list


def main():
    chunk_size = int(sys.argv[1]) if len(sys.argv) > 1 else 4096
    logger = logging.getLogger()
    fbutils = FlightboxUtilitiesImpl(logger=logger, keystore_data={TRUSTEE_UID: {KEYCHAIN_UID: dict(n=n, e=e), KEYCHAIN_UID_X25519: dict(x25519=X25519_PUBLIC_KEY)}})
    flightbox = ValidatingFlightBox(flightbox_utilities=fbutils)

    print("%s %s, chunk size %d bytes" % (sys.implementation.name, ".".join(str(x) for x in sys.version_info[:3]), chunk_size))
    if IS_MICROPYTHON:
        gc.collect()
        print("heap: %d allocated, %d free" % (gc.mem_alloc(), gc.mem_free()))

    chunk = bytes(range(256)) * (chunk_size // 256) + bytes(chunk_size % 256)

    # Payload chunks go through PayloadEncryptor (step 2), with secrets around a symkey drawn for each run
    for cipher_algo in ("AES_CBC", "CHACHA20_POLY1305"):
        run_stage("encrypt chunk %s" % cipher_algo, lambda secrets: _encrypt_payload(secrets, chunk),
                  prepare=lambda: _payload_secrets(fbutils, cipher_algo))

    # One-shot encryption is for key wrapping only
    run_stage("encrypt chunk ECIES_X25519",
              lambda: fbutils.encrypt_bytestring(chunk, cipher_algo="ECIES_X25519", key_dict=dict(key=X25519_PUBLIC_KEY)))

    for name, cryptoconf in CRYPTOCONFS:
        run_stage(name, lambda: flightbox.generate_cryptainer_base_and_secrets(
            cryptoconf=cryptoconf, cryptainer_metadata=dict(SOME_METADATA=1)))

    cryptainer, _secrets = flightbox.generate_cryptainer_base_and_secrets(
        cryptoconf=CRYPTOCONFS[0][1], cryptainer_metadata=None)
    run_stage("dump cryptainer to json bytes", lambda: fbutils.dump_to_json_bytes(cryptainer))


main()
