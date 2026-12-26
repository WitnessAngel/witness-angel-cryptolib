# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Read-side utilities of the compatibility/ corpus (see compatibility/README.md), shared by the test suite and by the
generation scripts of scripts/compatibility/.

Sidecars are plain JSON files named after their asset with ".json" appended, validated by the JSON-Schemas of
compatibility/_jsonschemas/, which are resolved locally (never through the network). Since assets may be ".json" files
too (e.g. "x.crypt.json" cryptainers), a ".json" file is a sidecar if and only if its name without the final ".json"
is an existing asset of the same directory ("x.crypt.json" is the sidecar of "x.crypt" if it exists, else an asset).
"""

import base64
import hashlib
import json
from pathlib import Path, PurePosixPath

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

CORPUS_DIR = Path(__file__).resolve().parents[1] / "compatibility"
SCHEMAS_DIR = CORPUS_DIR / "_jsonschemas"
SIDECAR_SUFFIX = ".json"
SCHEMA_SUFFIX = ".schema.json"

FIXTURE_KINDS = ("plaintext", "cipherdict", "signature", "keystore_pool", "cryptoconf", "cryptainer")

# Fixture kind expected for each asset suffix (keystore pools are directories, without suffix)
ASSET_SUFFIXES_TO_KINDS = {
    ".bin": "plaintext",
    ".cipherdict": "cipherdict",
    ".signature": "signature",
    ".cryptoconf": "cryptoconf",
    ".crypt": "cryptainer",
}

# Document assets (all kinds but plaintexts) may end with the extension of their format, after their kind suffix
# (e.g. "x.cipherdict.cbor", or "x.crypt.json" like the library names cryptainers since WA-CBOR support)
DOCUMENT_FORMAT_EXTENSIONS = (".json", ".cbor")
DOCUMENT_FIXTURE_KINDS = ("cipherdict", "signature", "cryptoconf", "cryptainer")

# Flightbox files ("x.flightbox") are cryptainers in a layout of their own, without format extension
FLIGHTBOX_FILE_SUFFIX = ".flightbox"
FLIGHTBOX_DOCUMENT_FORMAT = "flightbox"  # Their "document_format" in sidecars, besides "json" and "cbor"

# Directories of the corpus which are split into generations (plaintexts are shared by all generations)
GENERATION_KIND_DIRNAMES = ("keystores", "cipherdicts", "signatures", "cryptoconfs", "cryptainers")

# Generations produced before the WA-CBOR one, frozen with their names as written, e.g. uppercase per-algorithm
# subdirectories ("AES_CBC/") and key files ("<uid>_RSA_OAEP_public_key.pem"); all other generations must have
# lowercase file and directory names only
MIXED_CASE_GENERATIONS = frozenset(
    [
        "2022_v0.9_genuine",
        "2022_v0.10_genuine",
        "2023_v0.11_genuine",
        "2024_pre_signature_rename",
        "2026_current",
        "2026_edge_cases",
        "2026_post_quantum",
    ]
)


def load_schema_registry(schemas_dir: Path = SCHEMAS_DIR) -> Registry:
    """Return a registry of all corpus schemas, keyed by their $id (which is their filename)."""
    resources = []
    for schema_path in sorted(schemas_dir.glob("*" + SCHEMA_SUFFIX)):
        schema = json.loads(schema_path.read_text(encoding="utf8"))
        assert schema["$id"] == schema_path.name, schema_path
        resources.append((schema["$id"], Resource.from_contents(schema)))
    return Registry().with_resources(resources)


def is_keystore_pool_dir(path: Path) -> bool:
    return path.is_dir() and (path / "local_keyfactory").is_dir()


def _is_hidden_or_schema(path: Path, corpus_dir: Path) -> bool:
    """True for schemas, hidden staging dirs of generators, and files INSIDE keystore pools (e.g. their own
    keystore_metadata.json files, which are not sidecars)."""
    relative_parts = path.relative_to(corpus_dir).parts
    if relative_parts[0] == SCHEMAS_DIR.name or any(part.startswith(".") for part in relative_parts):
        return True
    return any(is_keystore_pool_dir(parent) for parent in path.parents if corpus_dir in parent.parents)


def is_sidecar_path(path: Path) -> bool:
    """True for a ".json" file whose name without the final ".json" is an existing asset of the same directory."""
    return path.name.endswith(SIDECAR_SUFFIX) and get_asset_path(path).exists()


def get_fixture_kind_from_asset_name(asset_name: str):
    """Return the fixture kind of a file asset given by its name (e.g. "cryptainer" for "x.crypt", "x.crypt.json",
    "x.crypt.cbor" and "x.flightbox"), or None if this name is not the one of an asset."""
    has_format_extension = asset_name.endswith(DOCUMENT_FORMAT_EXTENSIONS)
    if has_format_extension:
        asset_name = asset_name.rsplit(".", 1)[0]
    if PurePosixPath(asset_name).suffix == FLIGHTBOX_FILE_SUFFIX:
        return None if has_format_extension else "cryptainer"  # E.g. "x.flightbox.json" can only be a sidecar
    fixture_kind = ASSET_SUFFIXES_TO_KINDS.get(PurePosixPath(asset_name).suffix)
    if has_format_extension and fixture_kind not in DOCUMENT_FIXTURE_KINDS:
        return None  # E.g. "x.bin.json", which can only be a sidecar
    return fixture_kind


def iter_sidecar_paths(corpus_dir: Path = CORPUS_DIR):
    """Yield all sidecar paths of the corpus, sorted (schemas, and hidden staging dirs of generators, excluded)."""
    for path in sorted(corpus_dir.rglob("*" + SIDECAR_SUFFIX)):
        if not _is_hidden_or_schema(path, corpus_dir) and is_sidecar_path(path):
            yield path


def iter_asset_paths(corpus_dir: Path = CORPUS_DIR):
    """Yield all paths which are assets according to their name, or keystore pool directories."""
    for path in sorted(corpus_dir.rglob("*")):
        if _is_hidden_or_schema(path, corpus_dir):
            continue
        if path.is_file():
            if not is_sidecar_path(path) and get_fixture_kind_from_asset_name(path.name):
                yield path
        elif is_keystore_pool_dir(path):
            yield path


def get_asset_path(sidecar_path: Path) -> Path:
    """Return the path of the asset described by a sidecar (file or keystore pool directory)."""
    assert sidecar_path.name.endswith(SIDECAR_SUFFIX), sidecar_path
    return sidecar_path.with_name(sidecar_path.name[: -len(SIDECAR_SUFFIX)])


def get_sidecar_path(asset_path: Path) -> Path:
    return asset_path.with_name(asset_path.name + SIDECAR_SUFFIX)


def resolve_relpath(sidecar_path: Path, relpath: str) -> Path:
    """Resolve a sidecar-relative POSIX path, which must stay inside the corpus."""
    assert not PurePosixPath(relpath).is_absolute() and "\\" not in relpath, relpath
    path = (sidecar_path.parent / relpath).resolve()
    corpus_dir = _get_corpus_dir_of(sidecar_path)
    assert corpus_dir in path.parents, (relpath, corpus_dir)
    return path


def _get_corpus_dir_of(sidecar_path: Path) -> Path:
    for parent in Path(sidecar_path).resolve().parents:
        if (parent / SCHEMAS_DIR.name).is_dir():
            return parent
    raise ValueError("Sidecar %s is not inside a compatibility corpus" % sidecar_path)


def load_sidecar(sidecar_path: Path, registry: Registry = None) -> dict:
    """Load a sidecar and validate it against the schema of its declared fixture kind.

    Its "$schema" must point (relatively) to the corpus schema of that kind, so that standard JSON tools find it too.

    Raises jsonschema.ValidationError (or ValueError) on non-conforming sidecars.
    """
    sidecar = json.loads(Path(sidecar_path).read_text(encoding="utf8"))
    if not isinstance(sidecar, dict):
        raise ValueError("Sidecar %s is not a JSON object" % sidecar_path)

    fixture_kind = sidecar.get("fixture_kind")
    if fixture_kind not in FIXTURE_KINDS:
        raise ValueError("Sidecar %s has unknown fixture kind %r" % (sidecar_path, fixture_kind))

    corpus_dir = _get_corpus_dir_of(sidecar_path)
    schema_name = fixture_kind + SCHEMA_SUFFIX
    expected_schema_path = corpus_dir / SCHEMAS_DIR.name / schema_name
    declared_schema = sidecar.get("$schema")
    if not declared_schema or (Path(sidecar_path).parent / declared_schema).resolve() != expected_schema_path:
        raise ValueError(
            "Sidecar %s must declare its schema as a relative path to %s" % (sidecar_path, expected_schema_path)
        )

    if registry is None:
        registry = load_schema_registry(corpus_dir / SCHEMAS_DIR.name)
    schema = registry.contents(schema_name)
    Draft202012Validator(schema, registry=registry).validate(sidecar)
    return sidecar


def compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def list_asset_files(asset_path: Path) -> list:
    """Return the files making up an asset: the file itself (plus an offloaded payload), or all files of a directory.

    A flightbox file holds its ciphertext, so a file named after it with ".payload" is not part of it."""
    if asset_path.is_dir():
        return sorted(p for p in asset_path.rglob("*") if p.is_file())
    files = [asset_path]
    if asset_path.name.endswith(FLIGHTBOX_FILE_SUFFIX):
        return files
    offloaded_payload_path = asset_path.with_name(asset_path.name + ".payload")
    if offloaded_payload_path.exists():
        files.append(offloaded_payload_path)
    return files


def compute_asset_sha256(sidecar_path: Path) -> dict:
    """Return the {relpath: sha256} map of the files of the asset of a sidecar (relpaths are relative to its dir)."""
    asset_path = get_asset_path(sidecar_path)
    return {
        path.relative_to(sidecar_path.parent).as_posix(): compute_file_sha256(path)
        for path in list_asset_files(asset_path)
    }


def generate_sha256_counter_bytes(seed: bytes, size: int) -> bytes:
    """Deterministic pseudo-random bytes: SHA256(seed || counter_be32) blocks, truncated to `size`."""
    blocks = []
    for counter in range((size + 31) // 32):
        blocks.append(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
    return b"".join(blocks)[:size]


def hex_to_bytes_dict(hex_dict: dict) -> dict:
    return {key: bytes.fromhex(value) for key, value in hex_dict.items()}


# PRIVATE KEY PEM PROTECTIONS (see "pem_protection" in _defs.schema.json) #

_OID_PBES2 = "1.2.840.113549.1.5.13"
_OID_PBKDF2 = "1.2.840.113549.1.5.12"
_OID_SCRYPT = "1.3.6.1.4.1.11591.4.11"
_PBKDF2_PRF_OIDS = {"1.2.840.113549.2.7": "sha1", "1.2.840.113549.2.9": "sha256"}
_AES_CBC_OIDS = {"2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.42"}
_DES3_CBC_OID = "1.2.840.113549.3.7"  # Used by wacryptolib <= 0.12 for DSA private keys


def _read_der_tlv(data: bytes, position: int = 0):
    """Return (tag, value, next_position) of the DER element at `position`."""
    tag, length = data[position], data[position + 1]
    position += 2
    if length & 0x80:
        length_size = length & 0x7F
        length = int.from_bytes(data[position : position + length_size], "big")
        position += length_size
    return tag, data[position : position + length], position + length


def _read_der_sequence_items(data: bytes) -> list:
    tag, value, _ = _read_der_tlv(data)
    assert tag == 0x30, tag
    items, position = [], 0
    while position < len(value):
        item_tag, _item_value, next_position = _read_der_tlv(value, position)
        items.append((item_tag, value[position:next_position]))
        position = next_position
    return items


def _decode_der_oid(data: bytes) -> str:
    tag, value, _ = _read_der_tlv(data)
    assert tag == 0x06, tag
    arcs, current = [], 0
    for byte in value:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(current)
            current = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(arc) for arc in [first, arcs[0] - 40 * first] + arcs[1:])


def detect_pem_protection(private_key_pem: bytes) -> str:
    """Return how a private key PEM is protected, as one of the "pem_protection" values of the corpus schemas."""
    text = private_key_pem.decode("ascii")
    if "Proc-Type: 4,ENCRYPTED" in text:
        return "legacy_encapsulated_header"
    if "-----BEGIN ENCRYPTED PRIVATE KEY-----" not in text:
        return "none"
    body = "".join(line.strip() for line in text.strip().splitlines()[1:-1])
    algorithm_identifier, _ciphertext = (item for _tag, item in _read_der_sequence_items(base64.b64decode(body)))
    pbes2_oid, pbes2_parameters = (item for _tag, item in _read_der_sequence_items(algorithm_identifier))
    if _decode_der_oid(pbes2_oid) != _OID_PBES2:
        raise ValueError("Unknown private key protection scheme %s" % _decode_der_oid(pbes2_oid))
    kdf, cipher = (item for _tag, item in _read_der_sequence_items(pbes2_parameters))
    kdf_items = [item for _tag, item in _read_der_sequence_items(kdf)]
    cipher_oid = _decode_der_oid(_read_der_sequence_items(cipher)[0][1])
    if cipher_oid in _AES_CBC_OIDS:
        cipher_name = "aes_cbc"
    elif cipher_oid == _DES3_CBC_OID:
        cipher_name = "des3_cbc"
    else:
        raise ValueError("Unknown private key protection cipher %s" % cipher_oid)
    kdf_oid = _decode_der_oid(kdf_items[0])
    if kdf_oid == _OID_SCRYPT and cipher_name == "aes_cbc":
        return "pbes2_scrypt_aes_cbc"
    if kdf_oid != _OID_PBKDF2:
        raise ValueError("Unknown private key protection KDF %s" % kdf_oid)
    prf_name = "sha1"  # Default PRF of PBKDF2
    for tag, item in _read_der_sequence_items(kdf_items[1]):
        if tag == 0x30:  # Optional prf AlgorithmIdentifier
            prf_oid = _decode_der_oid(_read_der_sequence_items(item)[0][1])
            prf_name = _PBKDF2_PRF_OIDS[prf_oid]
    return "pbes2_pbkdf2_hmac_%s_%s" % (prf_name, cipher_name)


# REQUIREMENTS OF FIXTURES VERSUS CRYPTO BACKENDS #

# What each backend can NOT do, among the "requirements" values that sidecars may declare
BACKEND_LIMITATIONS = {
    "pycryptodome": {"algorithms": set(), "pem_protections": set()},
    "fallback": {
        "algorithms": {"ML_KEM_768", "ML_DSA_65"},
        "pem_protections": {"pbes2_scrypt_aes_cbc", "pbes2_pbkdf2_hmac_sha1_des3_cbc", "legacy_encapsulated_header"},
    },
}


class FixtureSkipped(Exception):
    """Raised when the active crypto backend lacks a requirement declared by a fixture."""


def get_missing_requirements(sidecar: dict, backend_name: str) -> list:
    limitations = BACKEND_LIMITATIONS[backend_name]
    requirements = sidecar["requirements"]
    return sorted(set(requirements["algorithms"]) & limitations["algorithms"]) + sorted(
        set(requirements["pem_protections"]) & limitations["pem_protections"]
    )


def _walk_data_tree(tree):
    """Yield all dicts of a nested data tree (cryptoconf, cryptainer...)."""
    if isinstance(tree, dict):
        yield tree
        for value in tree.values():
            yield from _walk_data_tree(value)
    elif isinstance(tree, list):
        for item in tree:
            yield from _walk_data_tree(item)


def collect_structure_algorithms(tree) -> set:
    """Return the cipher, signature and key algorithms used anywhere in a cryptoconf or cryptainer tree."""
    algos = set()
    for node in _walk_data_tree(tree):
        for key in ("payload_cipher_algo", "key_cipher_algo", "payload_signature_algo"):
            value = node.get(key)
            if isinstance(value, str) and value[:1].isalpha():  # Excludes the "[SHARED_SECRET]" marker
                algos.add(value.upper())
    return algos


def collect_trustee_types(tree) -> set:
    """Return the trustee types used anywhere in a cryptoconf or cryptainer tree."""
    return {node["trustee_type"] for node in _walk_data_tree(tree) if "trustee_type" in node}


# KEYSTORE POOL ACCESS (read-only on the corpus, or on a temporary copy) #

def get_pool_keystore_dir(pool_dir: Path, keystore: str) -> Path:
    from wacryptolib.keystore import FilesystemKeystorePool

    if keystore == "local_keyfactory":
        return pool_dir / FilesystemKeystorePool.LOCAL_KEYFACTORY_DIRNAME
    return (
        pool_dir
        / FilesystemKeystorePool.FOREIGN_KEYSTORES_DIRNAME
        / (FilesystemKeystorePool.FOREIGN_KEYSTORE_PREFIX + keystore)
    )


def load_referenced_key(sidecar_path: Path, key_ref: dict, private: bool):
    """Load the key object referenced by a "key_ref" of a sidecar, without writing anything in the corpus."""
    from uuid import UUID

    from wacryptolib.keygen import load_asymmetric_key_from_pem_bytestring
    from wacryptolib.keystore import ReadonlyFilesystemKeystore

    pool_dir = resolve_relpath(sidecar_path, key_ref["keystore_pool"])
    keystore = ReadonlyFilesystemKeystore(get_pool_keystore_dir(pool_dir, key_ref["keystore"]))
    getter = keystore.get_private_key if private else keystore.get_public_key
    key_pem = getter(keychain_uid=UUID(key_ref["keychain_uid"]), key_algo=key_ref["key_algo"])
    passphrase = key_ref.get("passphrase") if private else None
    return load_asymmetric_key_from_pem_bytestring(key_pem, key_algo=key_ref["key_algo"], passphrase=passphrase)


def list_keystore_keypairs(keystore_dir: Path) -> list:
    """Return the "keypair_identifier" dicts of a filesystem keystore, as sidecars describe them."""
    from wacryptolib.keystore import ReadonlyFilesystemKeystore

    keystore = ReadonlyFilesystemKeystore(keystore_dir)
    keypairs = []
    for identifier in keystore.list_keypair_identifiers():
        keypair = dict(
            keychain_uid=str(identifier["keychain_uid"]),
            key_algo=identifier["key_algo"],
            private_key_present=identifier["private_key_present"],
        )
        if identifier["private_key_present"]:
            private_key_pem = keystore.get_private_key(
                keychain_uid=identifier["keychain_uid"], key_algo=identifier["key_algo"]
            )
            keypair["pem_protection"] = detect_pem_protection(private_key_pem)
        keypairs.append(keypair)
    return keypairs


def copy_keystore_pool_dir(sidecar_path: Path, pool_relpath: str, work_dir: Path) -> Path:
    """Return a fresh temporary copy of a pool fixture (pools may get written when used)."""
    import shutil
    import uuid

    pool_dir = resolve_relpath(sidecar_path, pool_relpath)
    assert is_keystore_pool_dir(pool_dir), pool_dir
    copy_dir = Path(work_dir) / ("pool-%s-%s" % (pool_dir.name, uuid.uuid4().hex[:8]))
    shutil.copytree(pool_dir, copy_dir)
    return copy_dir


def copy_keystore_pool(sidecar_path: Path, pool_relpath: str, work_dir: Path):
    """Return a FilesystemKeystorePool on a fresh temporary copy of a pool fixture."""
    from wacryptolib.keystore import FilesystemKeystorePool

    return FilesystemKeystorePool(copy_keystore_pool_dir(sidecar_path, pool_relpath, work_dir))


def snapshot_directory(directory: Path) -> dict:
    """Return the {relpath: sha256} map of all files of a directory tree."""
    return {
        path.relative_to(directory).as_posix(): compute_file_sha256(path)
        for path in sorted(Path(directory).rglob("*"))
        if path.is_file()
    }


def parse_passphrase_mapper(passphrase_mapper: dict) -> dict:
    """Return a fresh passphrase mapper for decryption APIs (sidecar trustee ids are those of get_trustee_id())."""
    return {trustee_id: list(passphrases) for trustee_id, passphrases in passphrase_mapper.items()}


# DOCUMENT ASSETS (Extended JSON or WA-CBOR) #

def get_declared_document_format(sidecar: dict) -> str:
    """Format of a document asset declared by its sidecar: Extended JSON unless stated otherwise."""
    return sidecar.get("document_format", "json")


def load_document_asset(sidecar_path: Path):
    """Load the document tree of a cipherdict, signature, cryptoconf or cryptainer asset (without its offloaded
    payload), whatever its format; for a flightbox file, this is its last complete document, with the offloaded
    payload marker (FlightboxFileError is raised for a file to refuse).

    Extended JSON is read strictly, like cryptainers and cryptoconfs are by the library (ExtendedJsonDecodingError is
    raised for an object holding a key twice)."""
    from wacryptolib.cryptainer import read_flightbox_file
    from wacryptolib.utilities import load_from_document_file

    asset_path = get_asset_path(sidecar_path)
    if asset_path.name.endswith(FLIGHTBOX_FILE_SUFFIX):
        return read_flightbox_file(asset_path, include_payload_ciphertext=False).cryptainer
    return load_from_document_file(asset_path, strict_json=True)


def get_raw_extjson_tree(asset_path: Path, document):
    """Return the raw Extended JSON tree of a document asset, as parsed by a plain JSON parser (e.g. for JSON-Schema
    validation): the asset itself if it is Extended JSON, else the RELAXED Extended JSON form of its tree."""
    from wacryptolib.utilities import DocumentFormat, detect_document_format, dump_to_json_bytes

    if asset_path.name.endswith(FLIGHTBOX_FILE_SUFFIX):  # Documents of flightbox files are WA-CBOR
        return json.loads(dump_to_json_bytes(document))
    raw_document = asset_path.read_bytes()
    if detect_document_format(raw_document, filename=asset_path.name) == DocumentFormat.JSON:
        return json.loads(raw_document)
    return json.loads(dump_to_json_bytes(document))


def check_document_format(sidecar_path: Path, sidecar: dict):
    """The format of a document asset, recognized like the library does, must be the one its sidecar declares;
    flightbox files are recognized by their name, since some of them are to be refused for their content."""
    from wacryptolib.cryptainer import FLIGHTBOX_FILE_FORMAT, get_cryptainer_file_format_from_filename
    from wacryptolib.utilities import detect_document_format

    asset_path = get_asset_path(sidecar_path)
    is_flightbox_file = get_cryptainer_file_format_from_filename(asset_path.name) == FLIGHTBOX_FILE_FORMAT
    if is_flightbox_file or get_declared_document_format(sidecar) == FLIGHTBOX_DOCUMENT_FORMAT:
        assert is_flightbox_file and get_declared_document_format(sidecar) == FLIGHTBOX_DOCUMENT_FORMAT, (
            "Asset %s is %sa flightbox file, unlike what its sidecar declares"
            % (asset_path, "" if is_flightbox_file else "not ")
        )
        return
    detected_format = detect_document_format(asset_path.read_bytes(), filename=asset_path.name)
    assert detected_format == get_declared_document_format(sidecar), (
        "Asset %s is in %s format, unlike what its sidecar declares" % (asset_path, detected_format)
    )


def check_equivalent_asset(sidecar_path: Path, sidecar: dict, work_dir: Path = None):
    """Check that the Extended JSON and WA-CBOR assets of a pair, which reference each other, load to equal trees,
    and that converting either one with the library reproduces the other byte for byte (offloaded payloads
    included).

    For a pair made of a flightbox file and a two-file WA-CBOR cryptainer, the conversions are written into
    temporary directories (inside `work_dir`, if given)."""
    from wacryptolib.utilities import convert_document_tree_to_bytes

    asset_path = get_asset_path(sidecar_path)
    equivalent_asset_path = resolve_relpath(sidecar_path, sidecar["equivalent_asset"])
    equivalent_sidecar_path = get_sidecar_path(equivalent_asset_path)
    equivalent_sidecar = json.loads(equivalent_sidecar_path.read_text(encoding="utf8"))
    assert equivalent_sidecar["fixture_kind"] == sidecar["fixture_kind"], equivalent_sidecar_path
    assert resolve_relpath(equivalent_sidecar_path, equivalent_sidecar["equivalent_asset"]) == asset_path.resolve(), (
        "Equivalent asset %s doesn't reference %s back" % (equivalent_asset_path, asset_path)
    )
    equivalent_format = get_declared_document_format(equivalent_sidecar)
    assert equivalent_format != get_declared_document_format(sidecar), (asset_path, equivalent_asset_path)

    if FLIGHTBOX_DOCUMENT_FORMAT in (get_declared_document_format(sidecar), equivalent_format):
        _check_equivalent_cryptainer_layouts(asset_path, equivalent_asset_path, equivalent_sidecar, work_dir=work_dir)
        return

    document = load_document_asset(sidecar_path)
    equivalent_document = load_document_asset(equivalent_sidecar_path)
    assert document == equivalent_document, "Assets %s and %s have different trees" % (
        asset_path,
        equivalent_asset_path,
    )
    assert convert_document_tree_to_bytes(document, target_format=equivalent_format) == (
        equivalent_asset_path.read_bytes()
    ), "Converting %s doesn't reproduce %s byte for byte" % (asset_path, equivalent_asset_path)

    payload_files = list_asset_files(asset_path)[1:]
    equivalent_payload_files = list_asset_files(equivalent_asset_path)[1:]
    assert [path.read_bytes() for path in payload_files] == [path.read_bytes() for path in equivalent_payload_files], (
        "Offloaded payloads of %s and %s differ" % (asset_path, equivalent_asset_path)
    )


def _check_equivalent_cryptainer_layouts(asset_path: Path, equivalent_asset_path: Path, equivalent_sidecar: dict,
                                         work_dir: Path = None):
    """Check that a flightbox file and a two-file WA-CBOR cryptainer load to equal cryptainers, and that writing
    the cryptainer of one asset in the layout of the other, with the filesystem writer of the library, reproduces
    the files of the other asset byte for byte (the convert-format command of the CLI is checked by the test suite)."""
    import tempfile

    from wacryptolib.cryptainer import dump_cryptainer_to_filesystem, load_cryptainer_from_filesystem
    from wacryptolib.utilities import dump_to_cbor_bytes

    cryptainer = load_cryptainer_from_filesystem(asset_path)
    equivalent_cryptainer = load_cryptainer_from_filesystem(equivalent_asset_path)
    assert dump_to_cbor_bytes(cryptainer) == dump_to_cbor_bytes(equivalent_cryptainer), (
        "Assets %s and %s have different cryptainers" % (asset_path, equivalent_asset_path)
    )

    with tempfile.TemporaryDirectory(dir=work_dir, prefix="equivalent-") as output_dir:
        output_path = Path(output_dir) / equivalent_asset_path.name
        dump_cryptainer_to_filesystem(
            output_path, cryptainer, offload_payload_ciphertext=equivalent_sidecar["payload_offloaded"]
        )
        expected_files = {path.name: path.read_bytes() for path in list_asset_files(equivalent_asset_path)}
        written_files = {path.name: path.read_bytes() for path in sorted(Path(output_dir).iterdir())}
        assert written_files == expected_files, "Converting %s doesn't reproduce %s byte for byte" % (
            asset_path,
            equivalent_asset_path,
        )


# BEHAVIORAL CHECKS OF FIXTURES (raising AssertionError, or another exception, on failure) #

def check_asset_integrity(sidecar_path: Path, sidecar: dict):
    actual = compute_asset_sha256(sidecar_path)
    expected = sidecar["asset_sha256"]
    assert actual == expected, "Asset files of %s differ from their recorded SHA-256 digests: %s" % (
        sidecar_path,
        sorted(set(actual.items()) ^ set(expected.items())),
    )


def check_plaintext_fixture(sidecar_path: Path, sidecar: dict, work_dir: Path):
    plaintext = get_asset_path(sidecar_path).read_bytes()
    assert len(plaintext) == sidecar["size"], (len(plaintext), sidecar["size"])
    generator = sidecar["generator"]
    assert plaintext == generate_sha256_counter_bytes(bytes.fromhex(generator["seed"]), sidecar["size"])


def check_cipherdict_fixture(sidecar_path: Path, sidecar: dict, work_dir: Path):
    from wacryptolib.cipher import CIPHER_ALGOS_REGISTRY, decrypt_bytestring, encrypt_bytestring
    from wacryptolib.exceptions import DecryptionError, DecryptionIntegrityError

    cipherdict = load_document_asset(sidecar_path)
    plaintext = resolve_relpath(sidecar_path, sidecar["plaintext"]).read_bytes()
    cipher_algo = sidecar["cipher_algo"]
    if "symkey" in sidecar:
        key_dict = hex_to_bytes_dict(sidecar["symkey"])
    else:
        key_dict = {"key": load_referenced_key(sidecar_path, sidecar["private_key"], private=True)}

    if not sidecar.get("expected_valid", True):
        # Authenticated symmetric algorithms must detect the tampering as such; with asymmetric ones (e.g. KEM + AEAD),
        # a tampered ciphertext can't be told apart from a wrong private key
        is_authenticated = CIPHER_ALGOS_REGISTRY[cipher_algo]["is_authenticated"]
        expected_exception_class = DecryptionIntegrityError if is_authenticated and "symkey" in sidecar else DecryptionError
        try:
            decrypt_bytestring(cipherdict, cipher_algo=cipher_algo, key_dict=key_dict)
        except expected_exception_class:
            pass
        else:
            raise AssertionError("Tampered cipherdict %s was not rejected" % sidecar_path)
        return

    assert decrypt_bytestring(cipherdict, cipher_algo=cipher_algo, key_dict=key_dict) == plaintext
    if sidecar["direction"] == "bidirectional":
        assert encrypt_bytestring(plaintext, cipher_algo=cipher_algo, key_dict=key_dict) == cipherdict


def check_signature_fixture(sidecar_path: Path, sidecar: dict, work_dir: Path):
    from wacryptolib.exceptions import SignatureVerificationError
    from wacryptolib.signature import verify_message_signature

    signature = load_document_asset(sidecar_path)
    if "message" in sidecar:
        message = resolve_relpath(sidecar_path, sidecar["message"]).read_bytes()
    else:
        message = bytes.fromhex(sidecar["message_hex"])
    public_key = load_referenced_key(sidecar_path, sidecar["public_key"], private=False)

    def _verify():
        verify_message_signature(
            message=message, signature_algo=sidecar["signature_algo"], signature=signature, public_key=public_key
        )

    if sidecar["expected_valid"]:
        _verify()
        return
    try:
        _verify()
    except SignatureVerificationError:
        pass
    else:
        raise AssertionError("Signature %s unexpectedly verified" % sidecar_path)


def check_keystore_pool_fixture(sidecar_path: Path, sidecar: dict, work_dir: Path):
    from uuid import UUID

    from wacryptolib.exceptions import KeyLoadingError
    from wacryptolib.keygen import load_asymmetric_key_from_pem_bytestring
    from wacryptolib.keystore import ReadonlyFilesystemKeystore

    pool_dir = get_asset_path(sidecar_path)

    def _check_keypairs(keystore_dir, expected_keypairs, passphrase):
        assert list_keystore_keypairs(keystore_dir) == expected_keypairs, keystore_dir
        keystore = ReadonlyFilesystemKeystore(keystore_dir)
        for keypair in expected_keypairs:
            keychain_uid, key_algo = UUID(keypair["keychain_uid"]), keypair["key_algo"]
            public_key_pem = keystore.get_public_key(keychain_uid=keychain_uid, key_algo=key_algo)
            load_asymmetric_key_from_pem_bytestring(public_key_pem, key_algo=key_algo)
            if not keypair["private_key_present"]:
                continue
            private_key_pem = keystore.get_private_key(keychain_uid=keychain_uid, key_algo=key_algo)
            load_asymmetric_key_from_pem_bytestring(private_key_pem, key_algo=key_algo, passphrase=passphrase)
            if passphrase is not None:
                try:
                    load_asymmetric_key_from_pem_bytestring(
                        private_key_pem, key_algo=key_algo, passphrase=passphrase + "-wrong"
                    )
                except KeyLoadingError:
                    pass
                else:
                    raise AssertionError("Private key %s/%s loaded with a wrong passphrase" % (key_algo, keychain_uid))

    _check_keypairs(get_pool_keystore_dir(pool_dir, "local_keyfactory"), sidecar["local_keyfactory"]["keypairs"], None)

    # Pool APIs are only used on a copy, since they may write into the pool
    keystore_pool = copy_keystore_pool(sidecar_path, pool_dir.name, work_dir)
    expected_uids = sorted(UUID(authenticator["keystore_uid"]) for authenticator in sidecar["authenticators"])
    assert keystore_pool.list_foreign_keystore_uids() == expected_uids
    for authenticator in sidecar["authenticators"]:
        keystore_uid = UUID(authenticator["keystore_uid"])
        metadata = keystore_pool.get_foreign_keystore_metadata(keystore_uid)  # Validates the metadata file too
        assert metadata["keystore_uid"] == keystore_uid
        assert metadata["keystore_owner"] == authenticator["keystore_owner"]
        _check_keypairs(
            get_pool_keystore_dir(pool_dir, authenticator["keystore_uid"]),
            authenticator["keypairs"],
            authenticator["passphrase"],
        )


def load_referenced_pool_sidecar(sidecar_path: Path, pool_relpath: str) -> dict:
    """Return the (raw) sidecar of a keystore pool referenced by another sidecar."""
    pool_dir = resolve_relpath(sidecar_path, pool_relpath)
    return json.loads(get_sidecar_path(pool_dir).read_text(encoding="utf8"))


def get_pool_keypair_identifiers(pool_sidecar: dict) -> set:
    """Return the (trustee_id, keychain_uid, key_algo) triplets of all keypairs that a pool sidecar declares."""
    identifiers = {
        ("local_keyfactory", keypair["keychain_uid"], keypair["key_algo"])
        for keypair in pool_sidecar["local_keyfactory"]["keypairs"]
    }
    for authenticator in pool_sidecar["authenticators"]:
        identifiers.update(
            ("authenticator@" + authenticator["keystore_uid"], keypair["keychain_uid"], keypair["key_algo"])
            for keypair in authenticator["keypairs"]
        )
    return identifiers


def check_cryptoconf_fixture(sidecar_path: Path, sidecar: dict, work_dir: Path):
    import copy
    from uuid import UUID

    from wacryptolib.cryptainer import check_cryptoconf_sanity, decrypt_payload_from_cryptainer
    from wacryptolib.cryptainer import encrypt_payload_into_cryptainer
    from wacryptolib.exceptions import SchemaValidationError
    from wacryptolib.keystore import FilesystemKeystorePool
    from wacryptolib.utilities import WaCborDecodingError

    asset_path = get_asset_path(sidecar_path)

    if "expected_decoding_error" in sidecar:
        # Invalid WA-CBOR documents must be rejected by the strict decoder, whatever the cryptoconf they carry
        try:
            load_document_asset(sidecar_path)
        except WaCborDecodingError:
            return
        raise AssertionError("Invalid WA-CBOR document %s was decoded" % sidecar_path)

    cryptoconf = load_document_asset(sidecar_path)

    if not sidecar["expected_valid"]:
        # Only the python mode is required to reject them, since e.g. a threshold above the shard count can't be
        # expressed in JSON-Schema
        try:
            check_cryptoconf_sanity(cryptoconf)
        except SchemaValidationError:
            return
        raise AssertionError("Invalid cryptoconf %s was accepted" % sidecar_path)

    check_cryptoconf_sanity(cryptoconf)
    check_cryptoconf_sanity(get_raw_extjson_tree(asset_path, cryptoconf), jsonschema_mode=True)

    # Encryption must use the keys of the pool, and never autogenerate missing ones (which would hide unloadable old
    # keys). Cryptoconfs of old releases may lack a keychain_uid, which was then given at encryption time, so the local
    # keychains of the pool are tried in turn
    if "keychain_uid" in cryptoconf:
        candidate_keychain_uids = [None]
    else:
        pool_sidecar = load_referenced_pool_sidecar(sidecar_path, sidecar["keystore_pool"])
        candidate_keychain_uids = sorted(
            {keypair["keychain_uid"] for keypair in pool_sidecar["local_keyfactory"]["keypairs"]}
        )
    payload = b"Compatibility round-trip payload of " + sidecar_path.name.encode("utf8")
    for keychain_uid in candidate_keychain_uids:
        pool_dir = copy_keystore_pool_dir(sidecar_path, sidecar["keystore_pool"], work_dir)
        pool_snapshot = snapshot_directory(pool_dir)
        keystore_pool = FilesystemKeystorePool(pool_dir)
        effective_cryptoconf = copy.deepcopy(cryptoconf)
        if keychain_uid is not None:
            effective_cryptoconf["keychain_uid"] = UUID(keychain_uid)
        cryptainer = encrypt_payload_into_cryptainer(
            payload=payload,
            cryptoconf=effective_cryptoconf,
            cryptainer_metadata={"round_trip": True},
            keystore_pool=keystore_pool,
        )
        if snapshot_directory(pool_dir) == pool_snapshot:
            break
    else:
        raise AssertionError("Encryption with cryptoconf %s autogenerated keys missing from its pool" % sidecar_path)

    result, operation_report = decrypt_payload_from_cryptainer(
        cryptainer,
        keystore_pool=keystore_pool,
        passphrase_mapper=parse_passphrase_mapper(sidecar["passphrase_mapper"]),
    )
    error_entries = check_and_strip_unauthenticated_payload_entry(
        cryptainer, operation_report, has_verified_signature=bool(count_cryptainer_signatures(cryptainer))
    )
    assert not error_entries, operation_report.format_entries()
    assert result == payload
    assert snapshot_directory(pool_dir) == pool_snapshot, "Decryption modified the keystore pool"


def get_cryptainer_plaintext(sidecar_path: Path, sidecar: dict) -> bytes:
    if "plaintext" in sidecar:
        return resolve_relpath(sidecar_path, sidecar["plaintext"]).read_bytes()
    return bytes.fromhex(sidecar["plaintext_hex"])


def count_cryptainer_signatures(cryptainer: dict) -> int:
    """Count the plaintext and ciphertext signatures of a cryptainer, whatever the field naming of its generation."""
    signature_count = len(cryptainer.get("payload_plaintext_signatures") or ())
    for payload_cipher_layer in cryptainer["payload_cipher_layers"]:
        signature_count += len(
            payload_cipher_layer.get("payload_ciphertext_signatures")
            or payload_cipher_layer.get("payload_signatures")  # Before its renaming in 2024
            or ()
        )
    return signature_count


# Key decryption errors of shards whose trustee is not unlocked by a scenario: which shards the decryptor tries before
# reaching a Shamir threshold is an implementation detail, so they are tolerated, but not required, in successes
TRUSTEE_DEPENDENT_ERROR_TYPES = {"ASYMMETRIC_DECRYPTION_ERROR"}


def run_cryptainer_decryption_scenario(cryptainer_path: Path, keystore_pool, scenario: dict, return_report=False):
    """Decrypt a freshly loaded cryptainer, and return (payload or None, sorted list of the distinct error types of
    the decryption report, count of the signature verifications performed), plus the report if `return_report`.

    As in applications, the loading and the decryption share one operation report, which starts with the findings
    of the loading of a flightbox file (entries of type FLIGHTBOX_FILE_ERROR)."""
    from unittest import mock

    import wacryptolib.cryptainer._decryptor as decryptor_module
    from wacryptolib.cryptainer import OperationReport, decrypt_payload_from_cryptainer
    from wacryptolib.cryptainer import load_cryptainer_from_filesystem

    operation_report = OperationReport()
    cryptainer = load_cryptainer_from_filesystem(cryptainer_path, operation_report=operation_report)
    verified_signature_count = 0

    def _verify_message_signature(**kwargs):
        nonlocal verified_signature_count
        result = original_verify_message_signature(**kwargs)  # Raises on failure
        verified_signature_count += 1
        return result

    original_verify_message_signature = decryptor_module.verify_message_signature
    with mock.patch.object(
        decryptor_module, "verify_message_signature", side_effect=_verify_message_signature
    ) as verify_message_signature_spy:
        payload, returned_operation_report = decrypt_payload_from_cryptainer(
            cryptainer,
            keystore_pool=keystore_pool,
            passphrase_mapper=parse_passphrase_mapper(scenario["passphrase_mapper"]),
            operation_report=operation_report,
        )
    assert returned_operation_report is operation_report
    error_entries = operation_report.get_error_entries()
    if payload is not None:
        error_entries = check_and_strip_unauthenticated_payload_entry(
            cryptainer, operation_report, has_verified_signature=bool(verified_signature_count)
        )
    error_types = sorted({entry["entry_type"] for entry in error_entries})
    result = (payload, error_types, verify_message_signature_spy.call_count)
    return result + (operation_report,) if return_report else result


def check_and_strip_unauthenticated_payload_entry(cryptainer, operation_report, has_verified_signature: bool) -> list:
    """Check that the decryption report of a decrypted payload warns that it is unauthenticated if and only if no
    layer is AEAD and no signature was verified (e.g. old AES_CBC-only and unsigned cryptainers), and return the
    other error entries."""
    from wacryptolib.cipher import AUTHENTICATED_CIPHER_ALGOS
    from wacryptolib.cryptainer import UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE

    is_authenticated = has_verified_signature or any(
        layer["payload_cipher_algo"] in AUTHENTICATED_CIPHER_ALGOS for layer in cryptainer["payload_cipher_layers"]
    )
    error_entries = operation_report.get_error_entries()
    other_error_entries = [
        entry for entry in error_entries if entry["entry_message"] != UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE
    ]
    assert len(error_entries) - len(other_error_entries) == (0 if is_authenticated else 1), (
        operation_report.format_entries()
    )
    return other_error_entries


def _check_cryptainer_analysis(asset_path: Path, pool_sidecar: dict):
    """Check the APIs which only need the light cryptainer (without payload), e.g. to prepare revelation requests."""
    from wacryptolib.cryptainer import check_cryptainer_sanity, gather_decryptable_symkeys
    from wacryptolib.cryptainer import gather_trustee_dependencies, get_cryptoconf_summary
    from wacryptolib.cryptainer import load_cryptainer_from_filesystem

    light_cryptainer = load_cryptainer_from_filesystem(asset_path, include_payload_ciphertext=False)
    check_cryptainer_sanity(light_cryptainer, require_inline_payload=False)
    assert get_cryptoconf_summary(light_cryptainer)

    pool_keypair_identifiers = get_pool_keypair_identifiers(pool_sidecar)

    def _check_keypair_is_in_pool(trustee_id, keychain_uid, key_algo):
        keypair_identifier = (trustee_id, str(keychain_uid), key_algo)
        assert keypair_identifier in pool_keypair_identifiers, "Keypair %s is not in the pool" % (keypair_identifier,)

    trustee_dependencies = gather_trustee_dependencies([light_cryptainer])
    for dependencies in trustee_dependencies.values():  # "encryption" and "signature" dependencies
        for trustee_id, (_trustee_conf, keypair_identifiers) in dependencies.items():
            for keypair_identifier in keypair_identifiers:
                _check_keypair_is_in_pool(trustee_id, keypair_identifier["keychain_uid"], keypair_identifier["key_algo"])

    decryptable_symkeys = gather_decryptable_symkeys([(asset_path.name, light_cryptainer)])
    assert decryptable_symkeys and set(decryptable_symkeys) <= set(trustee_dependencies["encryption"])
    for trustee_id, (_trustee_conf, symkey_decryption_requests) in decryptable_symkeys.items():
        for request in symkey_decryption_requests:
            assert request["symkey_decryption_request_data"]
            _check_keypair_is_in_pool(trustee_id, request["keychain_uid"], request["key_algo"])


def _iter_key_ciphertext_holders(tree):
    """Yield the payload cipher layers and symmetric key cipher layers of a cryptainer, i.e. the holders of a
    "key_ciphertext" (and of its potential "key_ciphertext_format")."""
    if isinstance(tree, dict):
        if "key_ciphertext" in tree:
            yield tree
        for value in tree.values():
            yield from _iter_key_ciphertext_holders(value)
    elif isinstance(tree, list):
        for value in tree:
            yield from _iter_key_ciphertext_holders(value)


def check_key_ciphertext_formats(cryptainer: dict, declared_key_ciphertext_format: str):
    """Check that the key ciphertexts of a cryptainer have the declared format(s), each outermost cipherdict
    being parsed in the format stated by its sibling field (WA-CBOR ones with load_from_cbor_bytes(), Extended JSON
    ones strictly)."""
    from wacryptolib.utilities import load_from_cbor_bytes
    from wacryptolib.utilities.document_utils import _load_from_strict_json_bytes

    loaders = {"json": _load_from_strict_json_bytes, "cbor": load_from_cbor_bytes}
    key_ciphertext_formats = set()
    for holder in _iter_key_ciphertext_holders(cryptainer["payload_cipher_layers"]):
        key_ciphertext_format = holder.get("key_ciphertext_format", "json")
        key_ciphertext_formats.add(key_ciphertext_format)
        assert isinstance(loaders[key_ciphertext_format](holder["key_ciphertext"]), dict)
    expected_formats = {"mixed": {"json", "cbor"}}.get(declared_key_ciphertext_format, {declared_key_ciphertext_format})
    assert key_ciphertext_formats == expected_formats, (key_ciphertext_formats, declared_key_ciphertext_format)


def is_cryptainer_expected_valid(sidecar: dict) -> bool:
    """Whether a cryptainer fixture must pass the cryptainer validation of the library: all of them, but flightbox
    files expected to be refused, to be unfinished, or to be loaded with an error finding."""
    return (
        "expected_rejection" not in sidecar
        and sidecar.get("expected_state", "FINISHED") == "FINISHED"
        and not any(finding["criticity"] == "ERROR" for finding in sidecar.get("expected_load_findings", ()))
    )


def check_flightbox_findings(findings, expected_findings: list, location):
    """Check the findings of the reading of a flightbox file against the "expected_load_findings" of its sidecar:
    same number, same order, and each with its criticity, its offset and its message fragment."""
    actual_findings = [(finding.criticity, finding.offset, finding.message) for finding in findings]
    assert len(actual_findings) == len(expected_findings), ("Unexpected findings of %s" % location, actual_findings)
    for (criticity, offset, message), expected in zip(actual_findings, expected_findings):
        assert (criticity, offset) == (expected["criticity"], expected["offset"]) and expected["message"] in message, (
            "Unexpected finding of %s" % location,
            (criticity, offset, message),
            expected,
        )


def check_flightbox_report_entries(operation_report, expected_findings: list, location):
    """Check that an operation report starts with one FLIGHTBOX_FILE_ERROR entry per expected finding of a flightbox
    file (with its criticity, offset and message fragment), and has no other entry of this type."""
    from wacryptolib.cryptainer import DecryptionErrorType

    entries = operation_report.get_all_entries()
    flightbox_entries = [entry for entry in entries if entry["entry_type"] == DecryptionErrorType.FLIGHTBOX_FILE_ERROR]
    assert entries[: len(flightbox_entries)] == flightbox_entries, "Late flightbox file entries for %s" % (location,)
    assert len(flightbox_entries) == len(expected_findings), (
        "Unexpected flightbox file entries for %s" % (location,),
        [entry["entry_message"] for entry in flightbox_entries],
    )
    for entry, expected in zip(flightbox_entries, expected_findings):
        assert entry["entry_criticity"] == expected["criticity"], (location, entry, expected)
        assert ", at offset %d: " % expected["offset"] in entry["entry_message"], (location, entry, expected)
        assert expected["message"] in entry["entry_message"], (location, entry, expected)


def check_flightbox_file_loading(sidecar_path: Path, sidecar: dict) -> bool:
    """Check how a flightbox file fixture loads, with and without its ciphertext: refused with the expected error,
    or read in the expected state, with the expected ciphertext size and findings, which the standard loader adds
    to an operation report. Return False for a refused file, which has nothing else to check."""
    from wacryptolib.cryptainer import CRYPTAINER_STATES, OperationReport, load_cryptainer_from_filesystem
    from wacryptolib.cryptainer import read_flightbox_file
    from wacryptolib.exceptions import FlightboxFileError
    from wacryptolib.utilities import dump_to_cbor_bytes

    asset_path = get_asset_path(sidecar_path)

    if "expected_rejection" in sidecar:
        for include_payload_ciphertext in (True, False):
            try:
                load_cryptainer_from_filesystem(asset_path, include_payload_ciphertext=include_payload_ciphertext)
            except FlightboxFileError as exc:
                assert sidecar["expected_rejection"] in str(exc), (asset_path, str(exc))
            else:
                raise AssertionError("Flightbox file %s was not refused" % asset_path)
        return False

    expected_findings = sidecar.get("expected_load_findings", [])
    content = read_flightbox_file(asset_path)
    check_flightbox_findings(content.findings, expected_findings, asset_path)
    assert content.cryptainer["cryptainer_state"] == sidecar.get("expected_state", CRYPTAINER_STATES.FINISHED)
    assert len(content.payload_ciphertext) == content.ciphertext_size
    if "expected_ciphertext_size" in sidecar:
        assert content.ciphertext_size == sidecar["expected_ciphertext_size"], (asset_path, content.ciphertext_size)

    # Reading without the ciphertext (e.g. to analyse a cryptainer) gives the same document and findings
    light_content = read_flightbox_file(asset_path, include_payload_ciphertext=False)
    assert light_content.findings == content.findings, asset_path
    assert dump_to_cbor_bytes(light_content.cryptainer) == dump_to_cbor_bytes(content.cryptainer), asset_path
    assert light_content.payload_ciphertext is None and light_content.ciphertext_size == content.ciphertext_size

    # The standard loader, as used by applications, gives the same cryptainer and adds the findings to a report
    operation_report = OperationReport()
    cryptainer = load_cryptainer_from_filesystem(asset_path, operation_report=operation_report)
    check_flightbox_report_entries(operation_report, expected_findings, asset_path)
    assert cryptainer["payload_ciphertext_struct"]["ciphertext_value"] == content.payload_ciphertext
    return True


def check_cryptainer_fixture(sidecar_path: Path, sidecar: dict, work_dir: Path):
    import shutil

    from wacryptolib.cryptainer import CRYPTAINER_STATES, ReadonlyCryptainerStorage, check_cryptainer_sanity
    from wacryptolib.cryptainer import decrypt_payload_from_cryptainer, extract_metadata_from_cryptainer
    from wacryptolib.cryptainer import load_cryptainer_from_filesystem
    from wacryptolib.exceptions import SchemaValidationError, ValidationError
    from wacryptolib.utilities import convert_to_extjson

    asset_path = get_asset_path(sidecar_path)
    if "extjson_flavor" in sidecar:  # Only for Extended JSON assets
        is_canonical = b'"$uuid"' not in asset_path.read_bytes()  # CANONICAL UUIDs are "$binary" of subtype 04 instead
        assert is_canonical == (sidecar["extjson_flavor"] == "canonical"), "Unexpected extended JSON flavor"
    assert asset_path.with_name(asset_path.name + ".payload").exists() == sidecar["payload_offloaded"]

    if get_declared_document_format(sidecar) == FLIGHTBOX_DOCUMENT_FORMAT:
        if not check_flightbox_file_loading(sidecar_path, sidecar):
            return  # Refused as expected, so there is nothing to decrypt
    expected_load_findings = sidecar.get("expected_load_findings", [])
    has_error_finding = any(finding["criticity"] == "ERROR" for finding in expected_load_findings)

    # Only finished cryptainers, loaded without error finding, must pass the validation
    is_expected_valid = is_cryptainer_expected_valid(sidecar)
    cryptainer = load_cryptainer_from_filesystem(asset_path)
    if is_expected_valid:
        check_cryptainer_sanity(
            get_raw_extjson_tree(asset_path, load_document_asset(sidecar_path)), jsonschema_mode=True
        )
        check_cryptainer_sanity(cryptainer)
    if "cryptainer_metadata" in sidecar:  # Recorded in relaxed Extended JSON form
        assert convert_to_extjson(extract_metadata_from_cryptainer(cryptainer)) == sidecar["cryptainer_metadata"]
    check_key_ciphertext_formats(cryptainer, sidecar.get("key_ciphertext_format", "json"))
    expected_signature_count = count_cryptainer_signatures(cryptainer)

    pool_sidecar = load_referenced_pool_sidecar(sidecar_path, sidecar["keystore_pool"])
    if is_expected_valid:
        _check_cryptainer_analysis(asset_path, pool_sidecar)

    plaintext = get_cryptainer_plaintext(sidecar_path, sidecar)

    if cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED:
        # E.g. an interrupted recording, which the decryptor refuses, since its payload MACs are missing
        try:
            decrypt_payload_from_cryptainer(
                cryptainer, keystore_pool=copy_keystore_pool(sidecar_path, sidecar["keystore_pool"], work_dir)
            )
        except SchemaValidationError:
            pass
        else:
            raise AssertionError("Unfinished cryptainer %s was decrypted" % asset_path)

    for scenario in sidecar.get("decryption_scenarios", []):
        # Each scenario gets fresh copies, so that no state (e.g. cached keys) leaks between scenarios
        keystore_pool = copy_keystore_pool(sidecar_path, sidecar["keystore_pool"], work_dir)
        payload, error_types, signature_verification_count, operation_report = run_cryptainer_decryption_scenario(
            asset_path, keystore_pool, scenario, return_report=True
        )
        check_flightbox_report_entries(operation_report, expected_load_findings, (asset_path, scenario["name"]))
        if scenario["expected"] == "success":
            assert payload == plaintext, "Scenario %r did not return the original plaintext" % scenario["name"]
            expected_error_types = set(scenario.get("expected_warnings", [])) - TRUSTEE_DEPENDENT_ERROR_TYPES
            assert set(error_types) - TRUSTEE_DEPENDENT_ERROR_TYPES == expected_error_types, (scenario["name"], error_types)
            # Proves that signatures, whatever their generation's field naming, are still verified
            assert signature_verification_count == expected_signature_count, (
                scenario["name"],
                signature_verification_count,
                expected_signature_count,
            )
        else:
            assert payload is None, "Scenario %r unexpectedly decrypted the cryptainer" % scenario["name"]
            assert error_types, scenario["name"]
            assert set(scenario.get("expected_errors", [])) <= set(error_types), (scenario["name"], error_types)

    # Listing, validation and decryption through a storage of cryptainers, as done by applications
    storage_dir = Path(work_dir) / ("storage-" + asset_path.name)
    storage_dir.mkdir()
    for asset_file in list_asset_files(asset_path):
        shutil.copyfile(asset_file, storage_dir / asset_file.name)
    storage = ReadonlyCryptainerStorage(
        storage_dir, keystore_pool=copy_keystore_pool(sidecar_path, sidecar["keystore_pool"], work_dir)
    )
    assert storage.list_cryptainer_names() == [Path(asset_path.name)]
    if is_expected_valid:
        storage.check_cryptainer_sanity(asset_path.name)
    elif has_error_finding:  # The storage refuses files whose loading has an error finding
        try:
            storage.check_cryptainer_sanity(asset_path.name)
        except ValidationError as exc:
            error_messages = [finding["message"] for finding in expected_load_findings if finding["criticity"] == "ERROR"]
            assert any(message in str(exc) for message in error_messages), str(exc)
        else:
            raise AssertionError("Cryptainer %s passed the validation of its storage" % asset_path)
    if not sidecar.get("decryption_scenarios"):
        return  # Unfinished cryptainer, which can't be decrypted
    first_scenario = sidecar["decryption_scenarios"][0]
    payload, operation_report = storage.decrypt_cryptainer_from_storage(
        asset_path.name, passphrase_mapper=parse_passphrase_mapper(first_scenario["passphrase_mapper"])
    )
    if expected_load_findings:
        check_flightbox_report_entries(operation_report, expected_load_findings, (asset_path, "storage"))
    expected_payload = plaintext if first_scenario["expected"] == "success" else None
    assert payload == expected_payload, "Unexpected outcome of decryption from storage"


FIXTURE_CHECKERS = {
    "plaintext": check_plaintext_fixture,
    "cipherdict": check_cipherdict_fixture,
    "signature": check_signature_fixture,
    "keystore_pool": check_keystore_pool_fixture,
    "cryptoconf": check_cryptoconf_fixture,
    "cryptainer": check_cryptainer_fixture,
}


def check_fixture(sidecar_path: Path, work_dir: Path, backend_name: str = None, registry: Registry = None) -> dict:
    """Fully check a fixture against the current library: sidecar schema, asset integrity, then behavior.

    Raises FixtureSkipped (after the structural checks) if the crypto backend lacks a declared requirement;
    when this backend is the active one, the fixture must then really fail its behavioral checks, so that
    BACKEND_LIMITATIONS can't silently hide fixtures from a backend which gained the missing capabilities.
    """
    from wacryptolib._crypto_backend import BACKEND_NAME as active_backend_name

    if backend_name is None:
        backend_name = active_backend_name
    sidecar = load_sidecar(sidecar_path, registry=registry)
    check_asset_integrity(sidecar_path, sidecar)
    expected_fixture_kind = get_expected_fixture_kind(get_asset_path(sidecar_path))
    assert sidecar["fixture_kind"] == expected_fixture_kind, (sidecar["fixture_kind"], expected_fixture_kind)
    if sidecar["fixture_kind"] in DOCUMENT_FIXTURE_KINDS:
        check_document_format(sidecar_path, sidecar)
    if "equivalent_asset" in sidecar:
        check_equivalent_asset(sidecar_path, sidecar, work_dir=Path(work_dir))
    fixture_checker = FIXTURE_CHECKERS[sidecar["fixture_kind"]]
    missing_requirements = get_missing_requirements(sidecar, backend_name)
    if missing_requirements:
        missing_requirements_str = ", ".join(missing_requirements)
        if backend_name == active_backend_name:
            try:
                fixture_checker(sidecar_path, sidecar, Path(work_dir))
            except Exception:
                pass  # Expected, since the backend lacks these requirements
            else:
                raise AssertionError(
                    "%s crypto backend handles this fixture despite lacking %s, BACKEND_LIMITATIONS must be updated"
                    % (backend_name, missing_requirements_str)
                )
        raise FixtureSkipped(
            "%s crypto backend lacks %s, required by this fixture" % (backend_name, missing_requirements_str)
        )
    fixture_checker(sidecar_path, sidecar, Path(work_dir))
    return sidecar


# CORPUS-WIDE CHECKS (returning lists of problems, empty when the corpus is sound) #

ALLOWED_TRUSTEE_TYPES = {"local_keyfactory", "authenticator"}

# Files of the corpus root which belong to no fixture
CORPUS_DOCUMENTATION_FILENAMES = ("README.md",)


def get_expected_fixture_kind(asset_path: Path) -> str:
    if is_keystore_pool_dir(asset_path):
        return "keystore_pool"
    return get_fixture_kind_from_asset_name(asset_path.name)


def _load_raw_sidecars(corpus_dir: Path):
    """Yield (sidecar_path, sidecar) pairs, WITHOUT schema validation, skipping unparseable sidecars."""
    for sidecar_path in iter_sidecar_paths(corpus_dir):
        try:
            sidecar = json.loads(sidecar_path.read_text(encoding="utf8"))
        except ValueError:
            continue  # Reported by the schema validation of this fixture
        if isinstance(sidecar, dict):
            yield sidecar_path, sidecar


def find_orphan_paths(corpus_dir: Path = CORPUS_DIR) -> list:
    """Return problems about sidecars without their asset, assets without their sidecar, and corpus files which
    belong to no fixture (e.g. an offloaded payload without its cryptainer, or a leftover staging directory)."""
    problems = []
    accounted_paths = {corpus_dir / filename for filename in CORPUS_DOCUMENTATION_FILENAMES}

    for sidecar_path in iter_sidecar_paths(corpus_dir):
        accounted_paths.add(sidecar_path)
        accounted_paths.update(list_asset_files(get_asset_path(sidecar_path)))

    # A ".json" file without its asset is not a sidecar, but it is no asset either if its name isn't the one of an
    # asset (e.g. "x.bin.json")
    for path in sorted(corpus_dir.rglob("*" + SIDECAR_SUFFIX)):
        if (
            path.is_file()
            and not _is_hidden_or_schema(path, corpus_dir)
            and not is_sidecar_path(path)
            and not get_fixture_kind_from_asset_name(path.name)
        ):
            problems.append("Sidecar without its asset: %s" % path)
            accounted_paths.add(path)

    for asset_path in iter_asset_paths(corpus_dir):
        if not get_sidecar_path(asset_path).exists():
            problems.append("Asset without its sidecar: %s" % asset_path)
            accounted_paths.update(list_asset_files(asset_path))  # Already reported

    schemas_dir = corpus_dir / SCHEMAS_DIR.name
    for path in sorted(corpus_dir.rglob("*")):
        if path.is_file() and path not in accounted_paths and path.parent != schemas_dir:
            problems.append("File belonging to no fixture: %s" % path)
    return problems


def find_forbidden_trustees(corpus_dir: Path = CORPUS_DIR) -> list:
    """Return problems about valid cryptoconfs, or cryptainers, using other trustees than local/authenticator ones."""
    problems = []
    for sidecar_path, sidecar in _load_raw_sidecars(corpus_dir):
        if sidecar.get("fixture_kind") == "cryptainer" or (
            sidecar.get("fixture_kind") == "cryptoconf" and sidecar.get("expected_valid")
        ):
            asset_path = get_asset_path(sidecar_path)
            if not asset_path.is_file():
                continue  # Reported as orphan
            if "expected_rejection" in sidecar:
                continue  # Flightbox file holding no complete cryptainer, hence no trustee
            forbidden_trustee_types = collect_trustee_types(load_document_asset(sidecar_path)) - ALLOWED_TRUSTEE_TYPES
            if forbidden_trustee_types:
                problems.append("Forbidden trustee types %s in %s" % (sorted(forbidden_trustee_types), asset_path))
    return problems


def find_uncovered_algorithms(corpus_dir: Path = CORPUS_DIR) -> dict:
    """Return, per algorithm registry of the library, the algorithms which appear in no fixture of the corpus: cipher
    algorithms need a cipherdict vector, signature algorithms a signature vector, and asymmetric key algorithms a
    keypair in a keystore pool."""
    from wacryptolib.cipher import CIPHER_ALGOS_REGISTRY
    from wacryptolib.keygen import ASYMMETRIC_KEY_ALGOS_REGISTRY
    from wacryptolib.signature import SIGNATURE_ALGOS_REGISTRY

    covered_cipher_algos, covered_signature_algos, covered_key_algos = set(), set(), set()
    for sidecar_path, sidecar in _load_raw_sidecars(corpus_dir):
        fixture_kind = sidecar.get("fixture_kind")
        if fixture_kind == "cipherdict":
            covered_cipher_algos.add(sidecar.get("cipher_algo"))
        elif fixture_kind == "signature":
            covered_signature_algos.add(sidecar.get("signature_algo"))
        elif fixture_kind == "keystore_pool":
            keystores = [sidecar.get("local_keyfactory", {})] + sidecar.get("authenticators", [])
            covered_key_algos.update(keypair["key_algo"] for keystore in keystores for keypair in keystore["keypairs"])

    uncovered_algorithms = {
        "cipher_algos": sorted(set(CIPHER_ALGOS_REGISTRY) - covered_cipher_algos),
        "signature_algos": sorted(set(SIGNATURE_ALGOS_REGISTRY) - covered_signature_algos),
        "asymmetric_key_algos": sorted(set(ASYMMETRIC_KEY_ALGOS_REGISTRY) - covered_key_algos),
    }
    return {registry: algos for registry, algos in uncovered_algorithms.items() if algos}


def find_non_lowercase_names(corpus_dir: Path = CORPUS_DIR) -> list:
    """Return problems about files and directories of generations, other than the frozen MIXED_CASE_GENERATIONS,
    whose names are not lowercase (each faulty name is reported once, by its full path)."""
    problems = []
    for kind_dirname in GENERATION_KIND_DIRNAMES:
        kind_dir = corpus_dir / kind_dirname
        if not kind_dir.is_dir():
            continue
        for generation_dir in sorted(kind_dir.iterdir()):
            if generation_dir.name in MIXED_CASE_GENERATIONS or generation_dir.name.startswith("."):
                continue
            for path in [generation_dir] + sorted(generation_dir.rglob("*")):
                if path.name != path.name.lower():
                    problems.append("Non-lowercase name in generation %s: %s" % (generation_dir.name, path))
    return problems


def snapshot_corpus(corpus_dir: Path = CORPUS_DIR) -> dict:
    """Return the {relpath: sha256} map of all files of the corpus."""
    return snapshot_directory(corpus_dir)


# STRICT EXTENDED JSON READING #

def check_strict_extended_json_reading(corpus_dir: Path = CORPUS_DIR) -> dict:
    """Load strictly (no key given twice in an object, no bare NaN or infinite constant) every Extended JSON document
    asset of the corpus, recognized by its first significant byte, and every readable Extended JSON key ciphertext of
    every cryptainer asset (Extended JSON, WA-CBOR and flightbox files, those refused as such being skipped).

    Return a dict with "refusals", a list of (asset path, generation, error message), and "read_generations", the
    {fixture kind: set of generations} of the assets read."""
    from wacryptolib.cryptainer import read_flightbox_file
    from wacryptolib.exceptions import FlightboxFileError
    from wacryptolib.utilities import DocumentFormat, load_from_cbor_bytes
    from wacryptolib.utilities.document_utils import _load_from_strict_json_bytes, _sniff_document_format

    refusals = []
    read_generations = {}

    def _strict_load(data, asset_path, generation, location):
        try:
            return _load_from_strict_json_bytes(data)
        except ValueError as exc:
            refusals.append((asset_path, generation, "%s: %s" % (location, exc)))
            return None

    for sidecar_path in iter_sidecar_paths(corpus_dir):
        sidecar = load_sidecar(sidecar_path)
        fixture_kind = sidecar["fixture_kind"]
        if fixture_kind not in DOCUMENT_FIXTURE_KINDS:
            continue
        asset_path = get_asset_path(sidecar_path)
        generation = sidecar["generation"]
        if asset_path.name.endswith(FLIGHTBOX_FILE_SUFFIX):
            try:
                document = read_flightbox_file(asset_path, include_payload_ciphertext=False).cryptainer
            except FlightboxFileError:
                continue  # Flightbox files to refuse have no readable cryptainer
        else:
            raw_document = asset_path.read_bytes()
            document_format = _sniff_document_format(raw_document)
            if document_format == DocumentFormat.JSON:
                document = _strict_load(raw_document, asset_path, generation, "document")
                if document is None:
                    continue
            elif document_format == DocumentFormat.CBOR:
                try:
                    document = load_from_cbor_bytes(raw_document)
                except ValueError:
                    continue  # WA-CBOR edge cases refused by their own decoder, e.g. for a duplicate map key
            else:
                continue  # E.g. a truncated document of an edge case, which no reader accepts
        read_generations.setdefault(fixture_kind, set()).add(generation)
        if fixture_kind == "cryptainer" and isinstance(document, dict):
            for holder in _iter_key_ciphertext_holders(document.get("payload_cipher_layers", [])):
                key_ciphertext = holder["key_ciphertext"]
                if holder.get("key_ciphertext_format", "json") == "json" and isinstance(key_ciphertext, bytes):
                    if _sniff_document_format(key_ciphertext) == DocumentFormat.JSON:
                        _strict_load(key_ciphertext, asset_path, generation, "key ciphertext")
    return dict(refusals=refusals, read_generations=read_generations)
