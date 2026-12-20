# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import logging
import os
import random
import re
import shutil
import stat
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import AnyStr, Optional
from uuid import UUID

from schema import Or, And, Optional as OptionalKey, Schema

from wacryptolib.exceptions import (
    KeyAlreadyExists,
    KeyDoesNotExist,
    KeystoreDoesNotExist,
    ValidationError,
    KeystoreMetadataDoesNotExist,
    SchemaValidationError,
)
from wacryptolib.keygen import generate_keypair, SUPPORTED_ASYMMETRIC_KEY_ALGOS
from wacryptolib.utilities import (
    synchronized,
    load_from_json_file,
    PeriodicTaskHandler,
    generate_uuid0,
    dump_to_json_file,
    is_datetime_tz_aware,
    catch_and_log_exception,
    validate_data_against_schema,
)

logger = logging.getLogger(__name__)


def non_empty(value):
    return bool(value)


KEYSTORE_FORMAT = "keystore_1.0"

_KEYSTORE_METADATA_SCHEMA = {
    "keystore_type": Or("keyfactory", "authenticator"),
    "keystore_format": KEYSTORE_FORMAT,  # For forward compatibility
    "keystore_uid": UUID,
    "keystore_owner": And(str, non_empty),
    OptionalKey("keystore_creation_datetime"): And(datetime, is_datetime_tz_aware),
    OptionalKey("keystore_secret"): str,
    OptionalKey("keystore_passphrase_hint"): And(str, non_empty),  # For authenticators
}

# TODO add dedicated KEYSTORE_METADATA_SCHEMA for AUTHENTICATORS, and for FOREIGN KEYSTORES (without passphrase hint)?

KEYSTORE_METADATA_SCHEMA = Schema({**_KEYSTORE_METADATA_SCHEMA})

KEYSTORE_TREE_SCHEMA = Schema(
    {
        **_KEYSTORE_METADATA_SCHEMA,
        "keypairs": [
            {
                "keychain_uid": UUID,
                "key_algo": Or(*SUPPORTED_ASYMMETRIC_KEY_ALGOS),  # Signature-only algos included
                "public_key": bytes,  # MANDATORY
                "private_key": Or(None, bytes),
            }
        ],
    }
)


def validate_keystore_metadata(keystore_metadata):
    validate_data_against_schema(keystore_metadata, schema=KEYSTORE_METADATA_SCHEMA)


def validate_keystore_tree(authenticator):
    validate_data_against_schema(authenticator, schema=KEYSTORE_TREE_SCHEMA)


def load_keystore_metadata(keystore_dir: Path) -> dict:
    """
    Return the authenticator metadata dict stored in the given folder, after validating its format.

    Raises KeystoreMetadataDoesNotExist if no metadata file is present.

    Raises SchemaValidationError if keystore appears initialized, but has corrupted metadata (unparseable, or with
    an invalid structure).
    """

    metadata_file = _get_keystore_metadata_file_path(keystore_dir)
    legacy_metadata_file = _get_legacy_keystore_metadata_file_path(keystore_dir)

    try:
        metadata = _load_keystore_metadata_file(metadata_file)
    except FileNotFoundError:
        try:
            metadata = _load_keystore_metadata_file(legacy_metadata_file)  # FIXME remove this asap ??
        except FileNotFoundError as exc:
            raise KeystoreMetadataDoesNotExist("Keystore metadata file %s does not exist" % metadata_file) from exc
    validate_keystore_metadata(metadata)
    return metadata


def _load_keystore_metadata_file(metadata_file: Path):
    """Load a keystore metadata file, raising FileNotFoundError if it is missing, and SchemaValidationError if it is
    unparseable (e.g. truncated or not UTF-8)."""
    try:
        return load_from_json_file(metadata_file)
    except FileNotFoundError:
        raise
    except (ValueError, TypeError, RecursionError) as exc:  # E.g. JSONDecodeError and UnicodeDecodeError
        raise SchemaValidationError(
            "Corrupted keystore metadata file %s (%s)" % (metadata_file, type(exc).__name__)
        ) from exc


def _get_keystore_metadata_file_path(keystore_dir: Path):
    """
    Return path of standard metadata file for key storage.
    """
    return keystore_dir.joinpath("keystore_metadata.json")


def _get_legacy_keystore_metadata_file_path(keystore_dir: Path):
    """
    Return path of legacy metadata file for key storage.
    """
    return keystore_dir.joinpath(".keystore.json")


class KeystoreBase(ABC):
    _lock = threading.Lock()

    @abstractmethod
    def _public_key_exists(self, *, keychain_uid: uuid.UUID, key_algo: str) -> bool:  # pragma: no cover
        raise NotImplementedError("KeystoreBase._public_key_exists()")

    @abstractmethod
    def _private_key_exists(self, *, keychain_uid: uuid.UUID, key_algo: str) -> bool:  # pragma: no cover
        raise NotImplementedError("KeystoreBase._private_key_exists()")

    def _check_public_key_does_not_exist(self, keychain_uid: uuid.UUID, key_algo: str):
        if self._public_key_exists(keychain_uid=keychain_uid, key_algo=key_algo):
            raise KeyAlreadyExists("Already existing public key %s/%s" % (key_algo, keychain_uid))
        assert not self._private_key_exists(keychain_uid=keychain_uid, key_algo=key_algo)  # By construction

    def _check_private_key_does_not_exist(self, keychain_uid: uuid.UUID, key_algo: str):
        if self._private_key_exists(keychain_uid=keychain_uid, key_algo=key_algo):
            raise KeyAlreadyExists("Already existing private key %s/%s" % (key_algo, keychain_uid))


class KeystoreReadBase(KeystoreBase):
    """
    Subclasses of this storage interface can be implemented to retrieve keys from
    miscellaneous locations (disk, database...), without permission checks.
    """

    @synchronized
    def get_public_key(self, *, keychain_uid: uuid.UUID, key_algo: str) -> bytes:
        """
        Fetch a public key from persistent storage.

        :param keychain_uid: unique ID of the keychain
        :param key_algo: one of SUPPORTED_ASYMMETRIC_KEY_ALGOS

        :return: public key in clear PEM format, or raise KeyDoesNotExist
        """
        key_algo = key_algo.upper()
        if not self._public_key_exists(keychain_uid=keychain_uid, key_algo=key_algo):
            raise KeyDoesNotExist("Public key %s/%s not found" % (key_algo, keychain_uid))
        return self._get_public_key(keychain_uid=keychain_uid, key_algo=key_algo)

    @synchronized
    def get_private_key(self, *, keychain_uid: uuid.UUID, key_algo: str) -> bytes:
        """
        Fetch a private key from persistent storage.

        :param keychain_uid: unique ID of the keychain
        :param key_algo: one of SUPPORTED_ASYMMETRIC_KEY_ALGOS

        :return: private key in PEM format (potentially passphrase-protected), or raise KeyDoesNotExist
        """
        key_algo = key_algo.upper()
        if not self._private_key_exists(keychain_uid=keychain_uid, key_algo=key_algo):
            raise KeyDoesNotExist("Private key %s/%s not found" % (key_algo, keychain_uid))
        return self._get_private_key(keychain_uid=keychain_uid, key_algo=key_algo)

    @synchronized
    def list_keypair_identifiers(self) -> list:
        """
        List identifiers of PUBLIC keys present in the storage, along with their potential private key existence.

        Might raise an OperationNotSupported exception if not supported by this keystore.

        :return: a SORTED list of key information dicts with standard fields "keychain_uid" and "key_algo", as well as
                 a boolean "private_key_present" which is True if the related private key exists in storage.
                 Sorting is done by keychain_uid and then key_algo.
        """
        key_information_list = self._list_unordered_keypair_identifiers()
        key_information_list.sort(key=lambda x: (x["keychain_uid"], x["key_algo"]))
        return key_information_list

    @abstractmethod
    def _get_public_key(self, *, keychain_uid: uuid.UUID, key_algo: str) -> bytes:  # pragma: no cover
        raise NotImplementedError("KeystoreReadBase._get_public_key()")

    @abstractmethod
    def _get_private_key(self, *, keychain_uid: uuid.UUID, key_algo: str) -> bytes:  # pragma: no cover
        raise NotImplementedError("KeystoreReadBase._get_private_key()")

    @abstractmethod
    def _list_unordered_keypair_identifiers(self) -> list:  # pragma: no cover
        raise NotImplementedError("KeystoreReadBase._list_unordered_keypair_identifiers()")


class KeystoreWriteBase(KeystoreBase):
    """
    Subclasses of this storage interface can be implemented to store keys into
    miscellaneous locations (disk, database...), without permission checks.
    """

    @synchronized
    def set_keypair(self, *, keychain_uid: uuid.UUID, key_algo: str, public_key: bytes, private_key: bytes) -> None:
        """
        Store a pair of asymmetric keys into storage, attached to a specific UUID.

        Must raise a KeyAlreadyExists exception if a public/private key already exists for these uid/type identifiers.

        :param keychain_uid: unique ID of the keychain
        :param key_algo: one of SUPPORTED_ASYMMETRIC_KEY_ALGOS
        :param public_key: public key in clear PEM format
        :param private_key: private key in PEM format (potentially encrypted)
        """
        key_algo = key_algo.upper()
        assert public_key and private_key, (bool(public_key), bool(private_key))
        self._check_public_key_does_not_exist(keychain_uid=keychain_uid, key_algo=key_algo)
        self._set_keypair(keychain_uid=keychain_uid, key_algo=key_algo, public_key=public_key, private_key=private_key)

    def _set_keypair(self, *, keychain_uid: uuid.UUID, key_algo: str, public_key: bytes, private_key: bytes) -> None:
        self._set_public_key(keychain_uid=keychain_uid, key_algo=key_algo, public_key=public_key)
        self._set_private_key(keychain_uid=keychain_uid, key_algo=key_algo, private_key=private_key)

    @synchronized
    def set_public_key(self, *, keychain_uid, key_algo, public_key: bytes) -> None:
        """
        Store a public key, which must not already exist - else KeyAlreadyExists is raised.

        :param keychain_uid: unique ID of the keychain
        :param key_algo: one of SUPPORTED_ASYMMETRIC_KEY_ALGOS
        :param public_key: public key in clear PEM format
        """
        key_algo = key_algo.upper()
        self._check_public_key_does_not_exist(keychain_uid=keychain_uid, key_algo=key_algo)
        self._set_public_key(keychain_uid=keychain_uid, key_algo=key_algo, public_key=public_key)

    @synchronized
    def set_private_key(self, *, keychain_uid, key_algo, private_key: bytes) -> None:
        """
        Store a private key, which must not already exist - else a KeyAlreadyExists is raised.

        Important : the PUBLIC key for this private key must already exist in the keystore,
        else KeyDoesNotExist is raised.

        :param keychain_uid: unique ID of the keychain
        :param key_algo: one of SUPPORTED_ASYMMETRIC_KEY_ALGOS
        :param private_key: private key in PEM format (potentially encrypted)
        """
        key_algo = key_algo.upper()
        if not self._public_key_exists(
            keychain_uid=keychain_uid, key_algo=key_algo
        ):  # We don't want lonely private keys
            raise KeyDoesNotExist(
                "Public key %s/%s does not exist, cannot attach private key to it" % (key_algo, keychain_uid)
            )
        self._check_private_key_does_not_exist(keychain_uid=keychain_uid, key_algo=key_algo)
        self._set_private_key(keychain_uid=keychain_uid, key_algo=key_algo, private_key=private_key)

    @synchronized
    def get_free_keypairs_count(self, key_algo: str) -> int:
        """
        Calculate the count of keypairs of type `key_algo` which are free for subsequent attachment to an UUID.

        :param key_algo: one of SUPPORTED_ASYMMETRIC_KEY_ALGOS
        :return: count of free keypairs of said type
        """
        key_algo = key_algo.upper()
        return self._get_free_keypairs_count(key_algo=key_algo)

    @synchronized
    def add_free_keypair(self, *, key_algo: str, public_key: bytes, private_key: bytes) -> None:
        """
        Store a pair of asymmetric keys into storage, free for subsequent attachment to an UUID.

        :param key_algo: one of SUPPORTED_ASYMMETRIC_KEY_ALGOS
        :param public_key: public key in clear PEM format
        :param private_key: private key in PEM format (potentially encrypted)
        """
        key_algo = key_algo.upper()
        return self._add_free_keypair(key_algo=key_algo, public_key=public_key, private_key=private_key)

    @synchronized
    def attach_free_keypair_to_uuid(self, *, keychain_uid: uuid.UUID, key_algo: str) -> None:
        """
        Fetch one of the free keypairs of storage of type `key_algo`, and attach it to UUID `keychain_uid`.

        If no free keypair is available, a KeyDoesNotExist is raised.

        :param keychain_uid: unique ID of the keychain
        :param key_algo: one of SUPPORTED_ASYMMETRIC_KEY_ALGOS
        :return: public key of the keypair, in clear PEM format
        """
        key_algo = key_algo.upper()
        self._check_public_key_does_not_exist(keychain_uid=keychain_uid, key_algo=key_algo)
        return self._attach_free_keypair_to_uuid(keychain_uid=keychain_uid, key_algo=key_algo)

    @abstractmethod
    def _set_public_key(self, *, keychain_uid: uuid.UUID, key_algo: str, public_key: bytes) -> None:  # pragma: no cover
        raise NotImplementedError("KeystoreWriteBase._set_public_key()")

    @abstractmethod
    def _set_private_key(
        self, *, keychain_uid: uuid.UUID, key_algo: str, private_key: bytes
    ) -> None:  # pragma: no cover
        raise NotImplementedError("KeystoreWriteBase._set_private_key()")

    @abstractmethod
    def _get_free_keypairs_count(self, key_algo: str) -> int:  # pragma: no cover
        raise NotImplementedError("KeystoreWriteBase._get_free_keypairs_count()")

    @abstractmethod
    def _add_free_keypair(self, *, key_algo: str, public_key: bytes, private_key: bytes) -> None:  # pragma: no cover
        raise NotImplementedError("KeystoreWriteBase._add_free_keypair()")

    @abstractmethod
    def _attach_free_keypair_to_uuid(self, *, keychain_uid: uuid.UUID, key_algo: str) -> None:  # pragma: no cover
        raise NotImplementedError("KeystoreWriteBase._attach_free_keypair_to_uuid()")


class KeystoreReadWriteBase(KeystoreWriteBase, KeystoreReadBase):
    pass  # Derive from this class to have full-featured keystores


class InMemoryKeystore(KeystoreReadWriteBase):
    """
    Dummy key storage for use in tests, where keys are kepts only process-locally.

    NOT MEANT TO BE THREAD-SAFE
    """

    def __init__(self):
        self._cached_keypairs = {}  # Maps (keychain_uid, key_algo) to dicts of public_key/private_key
        self._free_keypairs = {}  # Maps key types to lists of dicts of public_key/private_key

    def _get_keypair_dict_or_none(self, *, keychain_uid, key_algo):
        return self._cached_keypairs.get((keychain_uid, key_algo))

    def _public_key_exists(self, *, keychain_uid, key_algo):
        keypair_dict = self._get_keypair_dict_or_none(keychain_uid=keychain_uid, key_algo=key_algo)
        return bool(keypair_dict and keypair_dict.get("public_key"))

    def _private_key_exists(self, *, keychain_uid, key_algo):
        keypair_dict = self._get_keypair_dict_or_none(keychain_uid=keychain_uid, key_algo=key_algo)
        return bool(keypair_dict and keypair_dict.get("private_key"))

    def _get_public_key(self, *, keychain_uid, key_algo):
        keypair = self._get_keypair_dict_or_none(keychain_uid=keychain_uid, key_algo=key_algo)
        return keypair["public_key"]  # MUST EXIST by construction

    def _get_private_key(self, *, keychain_uid, key_algo):
        keypair = self._get_keypair_dict_or_none(keychain_uid=keychain_uid, key_algo=key_algo)
        return keypair["private_key"]  # MUST EXIST by construction

    def _list_unordered_keypair_identifiers(self):
        key_information_list = []
        for (keychain_uid, key_algo), keypair in self._cached_keypairs.items():
            key_information = dict(
                keychain_uid=keychain_uid, key_algo=key_algo, private_key_present=bool(keypair.get("private_key"))
            )
            key_information_list.append(key_information)
        return key_information_list

    def _set_public_key(self, *, keychain_uid: uuid.UUID, key_algo, public_key):
        assert (keychain_uid, key_algo) not in self._cached_keypairs
        self._cached_keypairs[(keychain_uid, key_algo)] = dict(public_key=public_key)

    def _set_private_key(self, *, keychain_uid: uuid.UUID, key_algo, private_key):
        self._cached_keypairs[(keychain_uid, key_algo)]["private_key"] = private_key

    def _get_free_keypairs_count(self, key_algo):
        return len(self._free_keypairs.get(key_algo, []))

    def _add_free_keypair(self, *, key_algo, public_key, private_key):
        keypair = dict(public_key=public_key, private_key=private_key)
        sublist = self._free_keypairs.setdefault(key_algo, [])
        sublist.append(keypair)

    def _attach_free_keypair_to_uuid(self, *, keychain_uid, key_algo):
        try:
            sublist = self._free_keypairs[key_algo]
            keypair = sublist.pop()
        except LookupError:
            raise KeyDoesNotExist("No free keypair of type %s available in dummy storage" % key_algo)
        else:
            self._set_keypair(
                keychain_uid=keychain_uid,
                key_algo=key_algo,
                public_key=keypair["public_key"],
                private_key=keypair["private_key"],
            )


_DISK_ALGO_NAME_PATTERN = r"[_a-zA-Z0-9]{1,64}"  # Algo names usable in the file names of filesystem keystores


def _get_disk_algo_names(key_algo: str) -> tuple:
    """
    Return the distinct spellings of an algo name in the file and directory names of filesystem keystores, the
    canonical one first: (lowercase, legacy uppercase), or a single spelling if the name has no letters, or an
    empty tuple if the name can't appear in file names (so no such key can exist on disk).

    The canonical lowercase spelling is used for all new files, while the legacy uppercase spelling, written by
    earlier releases, is still loaded. This is the only place where these spellings are decided.
    """
    if not re.fullmatch(_DISK_ALGO_NAME_PATTERN, key_algo):
        return ()
    canonical_algo_name, legacy_algo_name = key_algo.lower(), key_algo.upper()
    if canonical_algo_name == legacy_algo_name:
        return (canonical_algo_name,)
    return canonical_algo_name, legacy_algo_name


def _get_canonical_disk_algo_name(key_algo: str) -> str:
    """Return the spelling of an algo name for new files, or raise ValidationError if it can't be stored on disk."""
    disk_algo_names = _get_disk_algo_names(key_algo)
    if not disk_algo_names:
        raise ValidationError(
            "Algo name %r can't be stored in a filesystem keystore (1 to 64 ASCII letters, digits or underscores "
            "expected)" % key_algo[:80]
        )
    return disk_algo_names[0]


def _stat_if_existing(path: Path):
    """
    Return the stat result of a path, or None if it doesn't exist.

    Other OS errors (permissions, I/O...) are deliberately propagated, so that they are never mistaken for missing
    keys, which could get generated over existing ones. Invalid file names are prevented by _get_disk_algo_names().
    """
    try:
        return path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return None


class ReadonlyFilesystemKeystore(KeystoreReadBase):
    """
    Read-only filesystem-based key storage.
    """

    _private_key_suffix = "_private_key.pem"
    _public_key_suffix = "_public_key.pem"
    PUBLIC_KEY_FILENAME_REGEX = r"^(?P<keychain_uid>[-0-9a-z]+)_(?P<key_algo>%s)%s$" % (
        _DISK_ALGO_NAME_PATTERN,
        _public_key_suffix,
    )

    def __init__(self, keys_dir: Path):
        keys_dir = Path(keys_dir).absolute()
        assert keys_dir.is_dir(), keys_dir
        self._keys_dir = keys_dir

    def _list_key_filenames(self) -> list:
        """Return the names of the entries of the keys directory, as actually spelled on disk."""
        return os.listdir(self._keys_dir)

    def _get_key_filename(self, keychain_uid, disk_algo_name: str, is_public: bool) -> str:
        """Build the name of a key file, for an algo name ALREADY spelled as on disk (see _get_disk_algo_names())."""
        return "%s_%s%s" % (
            keychain_uid,
            disk_algo_name,
            self._public_key_suffix if is_public else self._private_key_suffix,
        )

    def _get_key_filepath(self, keychain_uid, disk_algo_name: str, is_public: bool) -> Path:
        """Build the path of a key file, for an algo name ALREADY spelled as on disk (see _get_disk_algo_names())."""
        return self._keys_dir.joinpath(self._get_key_filename(keychain_uid, disk_algo_name, is_public=is_public))

    def _get_existing_key_filepath(self, keychain_uid: uuid.UUID, key_algo: str, is_public: bool) -> Optional[Path]:
        """
        Return the path of an existing key file, or None: the lowercase algo name is tried first, then, as a silent
        fallback, the legacy uppercase algo name written by earlier releases.

        Each key file is resolved on its own, so the halves of a keypair may have different spellings (e.g. a private
        key added next to a legacy public key). On case-insensitive filesystems, the first lookup already finds any
        spelling. If distinct files exist under both spellings (case-sensitive filesystems), the lowercase one wins.
        """
        for disk_algo_name in _get_disk_algo_names(key_algo):
            filepath = self._get_key_filepath(keychain_uid, disk_algo_name, is_public=is_public)
            if _stat_if_existing(filepath) is not None:
                return filepath
        return None

    def _read_from_storage_file(self, filepath: Path):
        assert self._keys_dir in filepath.parents  # No weirdness with outside folders
        return filepath.read_bytes()

    def _public_key_exists(self, *, keychain_uid, key_algo):
        return self._get_existing_key_filepath(keychain_uid, key_algo=key_algo, is_public=True) is not None

    def _private_key_exists(self, *, keychain_uid, key_algo):
        return self._get_existing_key_filepath(keychain_uid, key_algo=key_algo, is_public=False) is not None

    def _read_existing_key_file(self, keychain_uid, key_algo, is_public):
        """Read a key file, raising KeyDoesNotExist if it disappeared since the existence check of the caller
        (e.g. an unplugged USB authenticator)."""
        filepath = self._get_existing_key_filepath(keychain_uid, key_algo=key_algo, is_public=is_public)
        try:
            if filepath is not None:
                return self._read_from_storage_file(filepath)
        except FileNotFoundError:
            pass
        raise KeyDoesNotExist("%s key %s/%s not found" % ("Public" if is_public else "Private", key_algo, keychain_uid))

    def _get_public_key(self, *, keychain_uid, key_algo):
        return self._read_existing_key_file(keychain_uid, key_algo=key_algo, is_public=True)

    def _get_private_key(self, *, keychain_uid, key_algo):
        return self._read_existing_key_file(keychain_uid, key_algo=key_algo, is_public=False)

    def _list_unordered_keypair_identifiers(self):
        """
        List keypairs from a single listing of the keys directory, with names compared like the platform does
        (case-insensitively on Windows only, where the getters also find files in any letter case).

        Key files with legacy uppercase algo names are listed like lowercase ones, silently. Files which the getters
        can't fetch (abnormal names, mixed-case algo names, non-canonical keychain uids) are skipped with a warning.
        """
        key_filenames = {os.path.normcase(name): name for name in self._list_key_filenames()}  # Normalized: actual
        keypair_keys = set()  # {(keychain_uid, uppercase key_algo)}

        for normalized_filename, public_key_pem_filename in sorted(key_filenames.items()):  # For deterministic warnings
            # Hidden files (e.g. "._*" AppleDouble files of macOS on FAT drives) are ignored, like glob did
            if normalized_filename.startswith(".") or not normalized_filename.endswith(self._public_key_suffix):
                continue

            match = re.match(self.PUBLIC_KEY_FILENAME_REGEX, normalized_filename)
            keychain_uid = None
            if match and match.group("key_algo") in _get_disk_algo_names(match.group("key_algo")):
                try:
                    keychain_uid = uuid.UUID(match.group("keychain_uid"))
                except ValueError:
                    pass

            if keychain_uid is None or str(keychain_uid) != match.group("keychain_uid"):
                logger.warning(
                    "Skipping abnormally named PEM file %r when listing public keys", public_key_pem_filename
                )
                continue

            keypair_keys.add((keychain_uid, match.group("key_algo").upper()))  # Uppercase, as exposed by the API

        keypair_identifiers = []
        for keychain_uid, key_algo in keypair_keys:
            private_key_present = any(  # Same lookup as the getters: lowercase name, else uppercase name
                os.path.normcase(self._get_key_filename(keychain_uid, disk_algo_name, is_public=False)) in key_filenames
                for disk_algo_name in _get_disk_algo_names(key_algo)
            )
            keypair_identifiers.append(
                dict(keychain_uid=keychain_uid, key_algo=key_algo, private_key_present=private_key_present)
            )

        return keypair_identifiers

    def get_keystore_metadata(self, include_keypair_identifiers=False):
        """Return a metadata dict for the filesystem keystore, or raise KeystoreMetadataDoesNotExist."""
        metadata = load_keystore_metadata(self._keys_dir)
        if include_keypair_identifiers:
            metadata["keypair_identifiers"] = self.list_keypair_identifiers()
        return metadata

    def export_to_keystore_tree(self, include_private_keys=True):
        """
        Export keystore metadata and keys (public and, if include_private_keys is true, private)
        to a data tree.
        """

        assert self._keys_dir.exists(), self._keys_dir
        metadata = self.get_keystore_metadata()
        keypair_identifiers = self.list_keypair_identifiers()
        keypairs = []

        for keypair_identifier in keypair_identifiers:
            # A keypair may have only its public key here (e.g. an authenticator imported without private keys)
            keypair = dict(
                keychain_uid=keypair_identifier["keychain_uid"],
                key_algo=keypair_identifier["key_algo"],
                public_key=self.get_public_key(
                    keychain_uid=keypair_identifier["keychain_uid"], key_algo=keypair_identifier["key_algo"]
                ),
                private_key=None,
            )
            if include_private_keys and keypair_identifier["private_key_present"]:
                keypair["private_key"] = self.get_private_key(
                    keychain_uid=keypair_identifier["keychain_uid"], key_algo=keypair_identifier["key_algo"]
                )
            keypairs.append(keypair)

        keystore_tree = metadata.copy()
        keystore_tree["keypairs"] = keypairs
        validate_keystore_tree(keystore_tree)  # Extra safety
        return keystore_tree


class FilesystemKeystore(ReadonlyFilesystemKeystore, KeystoreReadWriteBase):
    """
    Filesystem-based key storage.

    Protected by a process-wide lock, but not safe to use in multiprocessing environment, or in a process which can be brutally shutdown.
    To prevent corruption, caller should only persist UUIDs when the key storage operation is successfully finished.
    """

    _randint_args = (10**10, 10**11 - 1)

    def __init__(self, keys_dir: Path):
        super().__init__(keys_dir=keys_dir)
        self._free_keys_dir = self._keys_dir.joinpath("free_keys")  # Might not exist yet

    def _write_to_storage_file(self, filepath: Path, data: bytes, is_private: bool = False):
        assert self._keys_dir in filepath.parents  # No weirdness with outside folders
        if is_private:
            _write_private_file(filepath, data)
        else:
            filepath.write_bytes(data)

    def _get_new_key_filepath(self, keychain_uid: uuid.UUID, key_algo: str, is_public: bool) -> Path:
        """Return the path of a new key file, always with the lowercase algo name, or raise ValidationError."""
        return self._get_key_filepath(keychain_uid, _get_canonical_disk_algo_name(key_algo), is_public=is_public)

    def _set_public_key(self, *, keychain_uid, key_algo, public_key):
        filepath = self._get_new_key_filepath(keychain_uid, key_algo=key_algo, is_public=True)
        self._write_to_storage_file(filepath=filepath, data=public_key)

    def _set_private_key(self, *, keychain_uid, key_algo, private_key):
        # Lowercase even next to a legacy uppercase public key: each key file is looked up on its own
        filepath = self._get_new_key_filepath(keychain_uid, key_algo=key_algo, is_public=False)
        self._write_to_storage_file(filepath=filepath, data=private_key, is_private=True)

    def _ensure_free_keys_dir_exists(self):
        self._free_keys_dir.mkdir(exist_ok=True)

    def _get_existing_free_keys_subdirs(self, key_algo):
        """
        Return the existing free keys subdirectories of this algo, the canonical (lowercase) one first, then the
        legacy uppercase one, without duplicates (both names designate the same directory on case-insensitive filesystems).
        """
        subdirs = []
        subdir_stats = []
        for disk_algo_name in _get_disk_algo_names(key_algo):
            subdir = self._free_keys_dir.joinpath(disk_algo_name)
            subdir_stat = _stat_if_existing(subdir)
            if subdir_stat is None or not stat.S_ISDIR(subdir_stat.st_mode):
                continue
            if any(os.path.samestat(subdir_stat, other_stat) for other_stat in subdir_stats):
                continue
            subdirs.append(subdir)
            subdir_stats.append(subdir_stat)
        return subdirs

    def _get_free_keypairs_count(self, key_algo):
        # PRIVATE keys show existence of FREE keypairs
        return sum(
            len(list(subdir.glob("*" + self._private_key_suffix)))
            for subdir in self._get_existing_free_keys_subdirs(key_algo)
        )

    def _add_free_keypair(self, *, key_algo, public_key, private_key):
        canonical_algo_name = _get_canonical_disk_algo_name(key_algo)  # Validated before creating any directory
        self._ensure_free_keys_dir_exists()
        subdir = self._free_keys_dir.joinpath(canonical_algo_name)
        subdir.mkdir(exist_ok=True)

        random_name = str(random.randint(*self._randint_args))

        # If these free keys already exist, we overwrite them, it's OK
        # We first write the public key, since the private one identifies the presence of a full free key
        # Two-steps writing is used for increased atomicity

        subdir.joinpath(random_name + self._public_key_suffix + ".temp").write_bytes(public_key)
        _write_private_file(subdir.joinpath(random_name + self._private_key_suffix + ".temp"), private_key)

        subdir.joinpath(random_name + self._public_key_suffix + ".temp").replace(
            subdir.joinpath(random_name + self._public_key_suffix)
        )
        subdir.joinpath(random_name + self._private_key_suffix + ".temp").replace(
            subdir.joinpath(random_name + self._private_key_suffix)
        )

    def _pick_free_keypair_files(self, key_algo):
        """Return the (public, private) key filepaths of a free keypair of this algo, or raise KeyDoesNotExist."""
        for subdir in self._get_existing_free_keys_subdirs(key_algo):
            free_private_key_filepath = next(subdir.glob("*" + self._private_key_suffix), None)
            if free_private_key_filepath is not None:
                free_public_key_filepath = subdir.joinpath(
                    free_private_key_filepath.name.replace(self._private_key_suffix, self._public_key_suffix)
                )
                return free_public_key_filepath, free_private_key_filepath
        raise KeyDoesNotExist("No free keypair of type %s available in filesystem storage" % key_algo)

    def _attach_free_keypair_to_uuid(self, *, keychain_uid, key_algo):
        free_public_key_filepath, free_private_key_filepath = self._pick_free_keypair_files(key_algo)
        public_key_filepath = self._get_new_key_filepath(keychain_uid, key_algo=key_algo, is_public=True)
        private_key_filepath = self._get_new_key_filepath(keychain_uid, key_algo=key_algo, is_public=False)

        # First move the PRIVATE key, so that it's not shown anymore as "free"
        free_private_key_filepath.replace(private_key_filepath)
        free_public_key_filepath.replace(public_key_filepath)

    def _initialize_metadata_from_keystore_tree(self, keystore_tree: dict):
        metadata_file = _get_keystore_metadata_file_path(self._keys_dir)
        metadata_file.parent.mkdir(parents=True, exist_ok=True)

        metadata = keystore_tree.copy()
        del metadata["keypairs"]  # All other fields should be metadata

        validate_keystore_metadata(metadata)  # Extra safety
        dump_to_json_file(metadata_file, metadata)
        return metadata

    def import_from_keystore_tree(self, keystore_tree) -> bool:
        """
        Import keystore metadata and keys (public and, if included, private) fom a data tree.

        If keystore already exists, it is completed with new keys, but metadata are untouched.

        Returns True if and only if keystore was updated instead of created.
        """
        validate_keystore_tree(keystore_tree)

        # FIXME make this atomic, using temp directory and revived safe_copy_xxx() utility?

        try:
            metadata = self.get_keystore_metadata()
            if keystore_tree["keystore_uid"] != metadata["keystore_uid"]:
                raise ValidationError("Mismatch between existing and incoming keystore UIDs")
            keystore_updated = True
        except KeystoreMetadataDoesNotExist:
            self._initialize_metadata_from_keystore_tree(keystore_tree)
            keystore_updated = False

        for keypair in keystore_tree["keypairs"]:
            try:
                self.set_public_key(
                    keychain_uid=keypair["keychain_uid"], key_algo=keypair["key_algo"], public_key=keypair["public_key"]
                )
            except KeyAlreadyExists:
                pass  # We ASSUME that it's the same key content

            if keypair["private_key"]:  # Field must exist, due to Schema
                try:
                    self.set_private_key(
                        keychain_uid=keypair["keychain_uid"],
                        key_algo=keypair["key_algo"],
                        private_key=keypair["private_key"],
                    )
                except KeyAlreadyExists:
                    pass  # We ASSUME that it's the same key content

        return keystore_updated


class KeystorePoolBase:
    pass
    # FIXME fill base class with Python function signatures!! Like in KeystoreBase!

    # Unused for now:
    # def ensure_foreign_keystore_does_not_exist(self, keystore_uid):
    #    """Raises KeystoreAlreadyExists if imported keystore already exists."""
    #    if keystore_uid in self.list_foreign_keystore_uids():
    #        raise KeystoreAlreadyExists("Key storage with UUID %s was already imported locally" % keystore_uid)


class InMemoryKeystorePool(KeystorePoolBase):
    """
    Dummy key storage pool for use in tests, where keys are kepts only process-locally.

    NOT MEANT TO BE THREAD-SAFE
    """

    def __init__(self):
        self._local_keystore = InMemoryKeystore()
        self._foreign_keystores = {}

    def get_local_keyfactory(self):
        return self._local_keystore

    def get_foreign_keystore(self, keystore_uid: UUID, writable: Optional[bool] = None):
        assert writable is None, writable  # No read/write specialization for InMemoryKeystorePool
        foreign_keystore = self._foreign_keystores.get(keystore_uid)
        if not foreign_keystore:
            raise KeystoreDoesNotExist("Key storage %s not found" % keystore_uid)
        return foreign_keystore

    def list_foreign_keystore_uids(self):
        return list(self._foreign_keystores.keys())

    def _register_fake_imported_storage_uids(self, storage_uids: Sequence):
        """Test-specific API"""
        assert not (set(storage_uids) & set(self._foreign_keystores.keys()))
        new_storages = {storage_uid: InMemoryKeystore() for storage_uid in storage_uids}
        self._foreign_keystores.update(new_storages)


class FilesystemKeystorePool(KeystorePoolBase):
    """This class handles a set of locally stored key storages.

    The local storage represents the current device/owner, and is expected to be used by read-write trustees,
    whereas imported key storages are supposed to be readonly, and only filled with keypairs imported from key-devices.
    """

    LOCAL_KEYFACTORY_DIRNAME = "local_keyfactory"
    FOREIGN_KEYSTORES_DIRNAME = "foreign_keystores"
    FOREIGN_KEYSTORE_PREFIX = "keystore_"

    def __init__(self, root_dir):
        root_dir = Path(root_dir)
        assert root_dir.is_dir(), root_dir
        self._root_dir = root_dir.absolute()

    def get_local_keyfactory(self):
        """Storage automatically created if unexisting.

        Its private keys, generated on demand, are NOT protected by a passphrase: their files are only readable by
        their owner on POSIX systems (mode 0600), so the protection of this directory is that of the device."""
        local_keystore_dir = self._root_dir.joinpath(self.LOCAL_KEYFACTORY_DIRNAME)
        local_keystore_dir.mkdir(exist_ok=True)
        # TODO initialize metadata for local keystore too??
        return FilesystemKeystore(local_keystore_dir)

    def _get_foreign_keystore_dir(self, keystore_uid: UUID) -> Path:
        # Opened under its canonical name, so the filesystem decides whether letter case matters
        foreign_keystore_dir = self._root_dir.joinpath(
            self.FOREIGN_KEYSTORES_DIRNAME, "%s%s" % (self.FOREIGN_KEYSTORE_PREFIX, keystore_uid)
        )
        return foreign_keystore_dir

    def _ensure_foreign_keystore_dir_exists(self, keystore_uid: UUID):  # Not always INITIALIZED
        foreign_keystore_dir = self._get_foreign_keystore_dir(keystore_uid=keystore_uid)
        if not foreign_keystore_dir.exists():
            foreign_keystore_dir.mkdir(parents=True, exist_ok=True)

    def get_foreign_keystore(self, keystore_uid: UUID, writable: bool = False):
        """The selected storage MUST exist, else a KeystoreDoesNotExist is raised."""
        foreign_keystore_dir = self._get_foreign_keystore_dir(keystore_uid=keystore_uid)
        if not foreign_keystore_dir.exists():
            raise KeystoreDoesNotExist("Key storage %s not found" % keystore_uid)
        klass = FilesystemKeystore if writable else ReadonlyFilesystemKeystore
        return klass(foreign_keystore_dir)

    def list_foreign_keystore_uids(self) -> list:
        """Return a sorted list of UUIDs of key storages, corresponding
        to the keystore_uid of their origin authentication devices."""
        foreign_keystores_dir = self._root_dir.joinpath(self.FOREIGN_KEYSTORES_DIRNAME)
        prefix = self.FOREIGN_KEYSTORE_PREFIX
        keystore_uids = []
        # Names are compared like the platform does (case-insensitively on Windows only); this excludes TEMP folders
        for path in foreign_keystores_dir.glob("%s*" % prefix):
            uid_str = path.name[len(prefix):]  # The prefix may be spelled in another letter case on Windows
            try:
                keystore_uid = uuid.UUID(uid_str)
            except ValueError:
                keystore_uid = None
            if keystore_uid is None or os.path.normcase(uid_str) != str(keystore_uid):
                # Such a keystore couldn't be opened at its canonical path
                logger.warning(
                    "Skipping foreign keystore directory with abnormal name %r in %s", path.name, foreign_keystores_dir
                )
                continue
            keystore_uids.append(keystore_uid)
        return sorted(keystore_uids)

    def get_foreign_keystore_metadata(self, keystore_uid: UUID, include_keypair_identifiers=False):
        """Return a metadata dict for the keystore `keystore_uid`."""
        keystore = self.get_foreign_keystore(keystore_uid=keystore_uid)
        return keystore.get_keystore_metadata(include_keypair_identifiers=include_keypair_identifiers)

    def get_all_foreign_keystore_metadata(self, include_keypair_identifiers=False) -> dict:
        """Return a dict mapping key storage UUIDs to the dicts of their metadata.

        Raises if any metadata loading fails.
        """
        keystore_uids = self.list_foreign_keystore_uids()

        metadata_mapper = {}
        for keystore_uid in keystore_uids:
            assert isinstance(keystore_uid, UUID), keystore_uid
            metadata = self.get_foreign_keystore_metadata(
                keystore_uid, include_keypair_identifiers=include_keypair_identifiers
            )
            metadata_mapper[keystore_uid] = metadata

        return metadata_mapper

    def export_foreign_keystore_to_keystore_tree(self, keystore_uid: UUID, include_private_keys: bool = True):
        """
        Exports data tree from the keystore targeted by keystore_uid.
        """
        foreign_keystore = self.get_foreign_keystore(keystore_uid)
        keystore_tree = foreign_keystore.export_to_keystore_tree(include_private_keys)
        return keystore_tree

    def import_foreign_keystore_from_keystore_tree(self, keystore_tree: dict) -> bool:
        """
        Imports/updates data tree into the keystore targeted by keystore_uid.

        The tree is validated before any directory is created, and a keystore directory created by this call is
        removed if the import fails, since a directory without metadata would break the listing of keystores.
        """
        validate_keystore_tree(keystore_tree)
        keystore_uid = keystore_tree["keystore_uid"]
        foreign_keystore_dir = self._get_foreign_keystore_dir(keystore_uid=keystore_uid)
        is_new_keystore_dir = not foreign_keystore_dir.exists()
        self._ensure_foreign_keystore_dir_exists(keystore_uid)
        try:
            foreign_keystore = self.get_foreign_keystore(keystore_uid, writable=True)
            return foreign_keystore.import_from_keystore_tree(keystore_tree)
        except BaseException:
            if is_new_keystore_dir:
                shutil.rmtree(foreign_keystore_dir, ignore_errors=True)
            raise


def _write_private_file(filepath: Path, data: bytes):
    """Write a file only readable and writable by its owner on POSIX systems (mode 0600, also forced on an existing
    file), e.g. for unencrypted private keys of the local keyfactory; the mode is ignored on Windows."""
    fd = os.open(filepath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with open(fd, "wb") as f:
        if hasattr(os, "fchmod"):  # POSIX
            os.fchmod(f.fileno(), 0o600)
        f.write(data)


def generate_keypair_for_storage(  # FIXME document this, or integrate to class?
    key_algo: str, *, keystore, keychain_uid: Optional[UUID] = None, passphrase: Optional[AnyStr] = None
) -> dict:
    """
    Shortcut to generate an asymmetric keypair and store it into a key storage.

    `keychain_uid` is auto-generated if not provided.

    Returns the generated keypair dict.
    """
    keychain_uid = keychain_uid or generate_uuid0()
    keypair = generate_keypair(key_algo=key_algo, serialize=True, passphrase=passphrase)
    keystore.set_keypair(
        keychain_uid=keychain_uid,
        key_algo=key_algo,
        public_key=keypair["public_key"],
        private_key=keypair["private_key"],
    )
    return keypair


# Explicit list, so that existing free keys pools don't silently start generating newly supported key algos
DEFAULT_FREE_KEYPAIR_ALGOS = ("DSA_DSS", "ECC_DSS", "RSA_OAEP", "RSA_PSS")  # Immutable, since used as a default argument


def generate_free_keypair_for_least_provisioned_key_algo(
    keystore: KeystoreWriteBase,
    max_free_keys_per_algo: int,
    keygen_func=generate_keypair,
    key_algos=DEFAULT_FREE_KEYPAIR_ALGOS,
):
    """
    Generate a single free keypair for the key type which is the least available in key storage, and
    add it to storage. If the "free keys" pools of the storage are full, do nothing.

    :param keystore: the key storage to use
    :param max_free_keys_per_algo: how many free keys should exist per key type
    :param keygen_func: callable to use for keypair generation
    :param key_algos: the different key types (strings) to consider, by default DEFAULT_FREE_KEYPAIR_ALGOS
    :return: True iff a key was generated (i.e. the free keys pool was not full)
    """
    assert key_algos, key_algos
    key_algos = [key_algo.upper() for key_algo in key_algos]
    free_keys_counts = [(keystore.get_free_keypairs_count(key_algo), key_algo) for key_algo in key_algos]
    logger.debug("Count of current free keypairs: %s", str(free_keys_counts))

    (count, key_algo) = min(free_keys_counts)

    if count >= max_free_keys_per_algo:
        return False

    logger.debug("Generating new free keypair of type %s", key_algo)
    keypair = keygen_func(key_algo=key_algo, serialize=True)
    keystore.add_free_keypair(key_algo=key_algo, public_key=keypair["public_key"], private_key=keypair["private_key"])

    return True


def get_free_keypair_generator_worker(
    keystore: KeystoreWriteBase, max_free_keys_per_algo: int, sleep_on_overflow_s: float, **extra_generation_kwargs
) -> PeriodicTaskHandler:
    """
    Return a periodic task handler which will gradually fill the pools of free keys of the key storage,
    and wait longer when these pools are full.

    :param keystore: the key storage to use
    :param max_free_keys_per_algo: how many free keys should exist per key type
    :param sleep_on_overflow_s: time to wait when free keys pools are full
    :param extra_generation_kwargs: extra arguments to transmit to `generate_free_keypair_for_least_provisioned_key_algo()`
    :return: periodic task handler
    """

    @catch_and_log_exception("free_keypair_generator_task")
    def free_keypair_generator_task():
        has_generated = generate_free_keypair_for_least_provisioned_key_algo(
            keystore=keystore, max_free_keys_per_algo=max_free_keys_per_algo, **extra_generation_kwargs
        )
        # TODO - improve this with refactored multitimer, later
        if not has_generated:
            time.sleep(sleep_on_overflow_s)
        return has_generated

    periodic_task_handler = PeriodicTaskHandler(interval_s=0.001, task_func=free_keypair_generator_task)
    return periodic_task_handler
