import sys

# Our own sources, and vendored dependencies (see vendor_dependencies.py, whose patches and stubs make them run on
# MicroPython), located from this script whatever the current directory and the interpreter's path options
try:
    _BASE_DIR = __file__.replace("\\", "/").rpartition("/")[0] or "."
except NameError:  # MicroPython built without __file__
    _BASE_DIR = "."
sys.path.insert(0, _BASE_DIR + "/src")
_LIB_DIR = _BASE_DIR + "/lib"
if sys.implementation.name == "micropython":
    sys.path.insert(1, _LIB_DIR)
else:
    # The stdlib takes precedence over the micropython-lib modules and stubs of lib/, but the vendored (and patched)
    # packages take precedence over installed ones, so that CPython runs the same code as MicroPython
    import os, site
    _site_dirs = [os.path.normcase(os.path.abspath(path))
                  for path in site.getsitepackages() + [site.getusersitepackages()]]
    _lib_index = next((index for index, path in enumerate(sys.path)
                       if os.path.normcase(os.path.abspath(path)) in _site_dirs), len(sys.path))
    sys.path.insert(_lib_index, _LIB_DIR)
print("SYSPATHS", sys.path)

import logging

from cryptainer.flightbox_utilities_implementation import FlightboxUtilitiesImpl, ValidatingFlightBox, AUTHENTICATOR_TRUSTEE
from cryptainer.payload_encryption import PayloadEncryptor

logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger()


from uuid import UUID

# UUID values (not strings), as required by the cryptoconf and cryptainer schemas
TRUSTEE_UID_1 = UUID("5e840838-7532-4b32-ba72-ccd17f7c923a")
KEYCHAIN_UID_1 = UUID("acd7f9f7-849b-44af-9765-9d4913b7f8dd")


# Used as fallback when no proper cryptoconf is provided
SIMPLE_CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="CHACHA20_POLY1305",  # An AEAD: AES_CBC payloads can be altered undetected
            key_cipher_layers=[
                dict(key_cipher_algo="RSA_OAEP",
                    key_cipher_trustee=dict(
                                            trustee_type=AUTHENTICATOR_TRUSTEE,
                                            keystore_uid=TRUSTEE_UID_1,
                                        ),
                     keychain_uid=KEYCHAIN_UID_1),
                # dict(
                #     key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                #     key_shared_secret_threshold=1,
                #     key_shared_secret_shards=[
                #         dict(
                #             key_cipher_layers=[
                #                 dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                #             ]
                #         ),
                #         dict(
                #             key_cipher_layers=[
                #                 dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                #             ]
                #         ),
                #     ],  # Beware, same trustee for the 2 shards, for now
                # ),
            ],
            payload_ciphertext_signatures=[],
        )
    ]
)


____public_key_pem_from_wacryptolib = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkvHRJ3KYCiNsjFGBQOJT
Rbx4W/WJ7f5N8Jn+yKW08y/9ERMkcM9imqRDVr5oYMTvKxyxVSsWj39ClhOojTGG
ZdlT6vgwtKgi7yHniUED6yxaABs60kIMF6W2CfS0RCtZY5LjVQpPhxmX3fy1g6n+
MJ0Y9PvGWVqDaBnoCFm4t17n2YKqzKLSO13HZwEnpisV14cxwSuK/0x8hjwRZkod
rFWPt+e1iCtqr+a0y5pQjZkSS1LY6BDsVz83vkoGUqsDnyQ+v4fuc3vklX9Z91Dx
dSnSbxX8IwJJ7kQEUi3O/kO7bGPTmcWbRAuYbH/6rFkMafVcgeaLBZG6h3CGR6nH
IwIDAQAB
-----END PUBLIC KEY-----"""


n = 18550036936074777576745860692222929823309849339732419768654179699291152139495559922834976621735536311921517873134983260454935762117010713780022370715702782337501169317789855286485787891194144971453027165749472806656521816427794317257818177125547356250896811776665398428028265103962501107999670516354789549043186362295800968855400059275817415069429507150398646058973164280273097890283834820569305921523093272920020136655934918036481615681408018554452207478475696785278942743360661011323663161746160689975622147380453637216164274299383628735318891050050778834528526183812215083531500158856576001965730296948614878578467
e = 65537

KEYSTORE_DATA = {
    TRUSTEE_UID_1: {
        KEYCHAIN_UID_1: dict(n=n, e=e)
    }
}

_fbutils = FlightboxUtilitiesImpl(logger=logger, keystore_data=KEYSTORE_DATA)
flightbox = ValidatingFlightBox(flightbox_utilities=_fbutils)  # Refuses ill-formed text before any random draw

cryptainer, secrets = flightbox.generate_cryptainer_base_and_secrets(
            cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=dict(SOME_METADATA=2726562425242)
        )

try:
    from pprint import pprint
except ImportError:
    def pprint(x, *args, **kwargs):
        print(x)

print("CRYPTAINER:\n")
pprint(cryptainer, width=120)
print()
# Secrets stay in memory, for payload encryption: never print them, stdout of a board being often logged
print("SECRETS: symmetric keys generated for",
      [extract["cipher_algo"] for extract in secrets["payload_cipher_layer_extracts"]])

# Step 2, payload encryption: ONE cipher context per payload cipher layer streams the whole payload (never call
# encrypt_bytestring() chunk by chunk, which would reuse the ChaCha20 nonce)
encryptor = PayloadEncryptor(secrets)
payload_ciphertext = encryptor.encrypt(b"Some sensor data, ") + encryptor.encrypt(b"chunk after chunk")
last_bytes, payload_macs_list = encryptor.finalize()
payload_ciphertext += last_bytes  # To be stored, e.g. in the payload file of the cryptainer
PayloadEncryptor.apply_payload_macs(cryptainer, payload_macs_list)
print("PAYLOAD CIPHERTEXT:", len(payload_ciphertext), "bytes, with payload MACs", payload_macs_list)
