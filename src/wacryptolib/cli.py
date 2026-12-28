# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import functools
import logging
from contextlib import contextmanager, suppress
import os
import shutil
import stat
import sys
import tempfile
from datetime import timedelta
from pathlib import Path
from pprint import pformat

import click  # See https://click.palletsprojects.com/en/7.x/
import click_log
from click import BaseCommand
from click.utils import LazyFile
from prettytable import PrettyTable

from wacryptolib import operations
from wacryptolib.cipher import SUPPORTED_ASYMMETRIC_CIPHER_ALGOS, SUPPORTED_SYMMETRIC_CIPHER_ALGOS, AUTHENTICATED_CIPHER_ALGOS
from wacryptolib.cryptainer import (
    LOCAL_KEYFACTORY_TRUSTEE_MARKER,
    decrypt_payload_from_cryptainer,
    CRYPTAINER_TEMP_SUFFIX,
    DECRYPTED_FILE_SUFFIX,
    OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER,
    OFFLOADED_PAYLOAD_FILENAME_SUFFIX,
    SHARED_SECRET_ALGO_MARKER,
    check_cryptoconf_sanity,
    ensure_validated_cryptoconf,
    get_cryptoconf_structure_warnings,
    check_cryptainer_sanity,
    check_cryptoconf_key_cipher_nesting_depth,
    estimate_total_key_ciphertext_size,
    DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH,
    DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE,
    get_cryptoconf_summary,
    CryptainerStorage,
    CRYPTAINER_TRUSTEE_TYPES,
    get_cryptainer_suffix,
    split_cryptainer_suffix,
    _get_offloaded_file_path,
    CRYPTAINER_FILE_FORMATS,
    FLIGHTBOX_FILE_FORMAT,
    get_cryptainer_document_format,
    OperationReport,
    DecryptionErrorType,
    DecryptionErrorCriticity,
    UNFINISHED_CRYPTAINER_ENTRY_MESSAGE,
    CRYPTAINER_STATES,
    copy_flightbox_file_ciphertext,
    iter_file_blocks,
    read_flightbox_file,
    write_flightbox_file,
    _get_cryptainer_inline_ciphertext_value,
)
from wacryptolib.cryptainer._filesystem import _get_final_cryptainer_filename, _is_flightbox_file
from wacryptolib.exceptions import (
    ValidationError,
    DecryptionError,
    SchemaValidationError,
    KeystoreMetadataDoesNotExist,
    FlightboxFileError,
    AmbiguousCryptainerNameError,
)
from wacryptolib.keystore import FilesystemKeystorePool, ReadonlyFilesystemKeystore
from wacryptolib.operations import _check_target_authenticator_parameters_validity
from wacryptolib.utilities import (
    dump_to_json_str,
    get_nice_size,
    is_file_basename,
    get_nfc_file_name,
    DocumentFormat,
    DOCUMENT_FORMATS,
    DocumentFormatError,
    WaCborError,
    convert_document_tree_to_bytes,
    detect_document_format,
    dump_to_cbor_bytes,
    load_from_document_bytes,
    normalize_recognized_extension,
)
from wacryptolib.utilities.document_utils import (
    _get_written_document_format_from_filename,
    FLIGHTBOX_FILE_EXTENSION,
    get_recognized_extension,
)

# We setup the whole logging tree!
_root_logger = logging.getLogger()
click_log.basic_config(logging.getLogger())

logger = logging.getLogger(__name__)

# from pprint import pprint
# print("ENVIRONMENT")
# pprint(dict(os.environ))

if os.getenv("_WA_RANDOMIZE_CLI_APP_DIR"):  # Only for TESTING
    _internal_app_dir_parent = tempfile.mkdtemp().replace("\\", "/")
    logger.warning("CLI is using temp APP DIR PARENT: %s" % _internal_app_dir_parent)
else:
    _internal_app_dir_parent = "~"

_INTERNAL_APP_DIR_STR = os.path.join(_internal_app_dir_parent, ".witnessangel")  # With ~ for docstrings
Path(_INTERNAL_APP_DIR_STR).expanduser().mkdir(exist_ok=True)

_DEFAULT_KEYSTORE_POOL_STR = os.path.join(_INTERNAL_APP_DIR_STR, "keystore_pool")  # With ~ for docstrings
DEFAULT_KEYSTORE_POOL_PATH = Path(_DEFAULT_KEYSTORE_POOL_STR).expanduser().resolve()
_DEFAULT_CRYPTAINER_STORAGE_STR = os.path.join(_INTERNAL_APP_DIR_STR, "cryptainers")  # With ~ for docstrings
DEFAULT_CRYPTAINER_STORAGE_PATH = Path(_DEFAULT_CRYPTAINER_STORAGE_STR).expanduser().resolve()
INDENT = "  "
# Beware, no "-f" short option anywhere in this CLI, since it would be ambiguous ("--format"? "--force"?)
FORMAT_OPTION = click.option(
    "--format",
    type=click.Choice(["plain", "json"], case_sensitive=False),
    default="plain",
    show_default=True,
    help="Display format of the output",
)
FILE_FORMAT_CHOICE = click.Choice(DOCUMENT_FORMATS, case_sensitive=False)  # Extended JSON or WA-CBOR
CRYPTAINER_FILE_FORMAT_CHOICE = click.Choice(CRYPTAINER_FILE_FORMATS, case_sensitive=False)  # Also flightbox files
FORCE_OPTION = click.option("--force", is_flag=True, help="Overwrite existing target files")
CONTEXT_SETTINGS = dict(help_option_names=["-h", "--help"])

# Used as fallback when no proper cryptoconf is provided (with an authenticated payload cipher, unlike AES_CBC)
SIMPLE_EXAMPLE_CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="CHACHA20_POLY1305",
            key_cipher_layers=[
                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
                dict(
                    key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                    key_shared_secret_threshold=1,
                    key_shared_secret_shards=[
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                    ],  # Beware, both shards use the same key, which "cryptoconf validate" warns about
                ),
            ],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA256",
                    payload_signature_algo="DSA_DSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                )
            ],
        )
    ]
)


def _get_cryptoconf_authenticity_warning(cryptoconf):
    """Return a warning message if no payload cipher layer of this cryptoconf has an authentication tag (e.g. an
    AES_CBC-only cryptoconf), else None."""
    payload_cipher_layers = cryptoconf.get("payload_cipher_layers") or ()
    if any(layer.get("payload_cipher_algo") in AUTHENTICATED_CIPHER_ALGOS for layer in payload_cipher_layers):
        return None
    has_signatures = bool(cryptoconf.get("payload_plaintext_signatures")) or any(
        layer.get("payload_ciphertext_signatures") or layer.get("payload_signatures")  # Legacy field name
        for layer in payload_cipher_layers
    )
    return (
        "no payload cipher layer has an authentication tag (AES_EAX or CHACHA20_POLY1305), so the alteration of "
        "its payloads can only be detected by %s"
        % (
            "its signatures, if their signers are checked on decryption"
            if has_signatures
            else "nothing, since it has no signatures either"
        )
    )


def _ensure_paths_not_existing(paths, force):
    """
    Raise a click.UsageError if one of these target file paths is blocked by an existing filesystem entry.

    An existing directory is always refused, even with `force`, while an existing file (or dangling symlink)
    is only accepted if `force` is True. The "-" path (STDIN/STDOUT) is ignored.
    """
    for path in paths:
        if os.fspath(path) == "-":
            continue
        if os.path.isdir(path):
            raise click.UsageError("Target path '%s' is a directory" % path)
        if not force and os.path.lexists(path):
            raise click.UsageError("Target file '%s' already exists, use --force to overwrite it" % path)


def _get_nfc_output_path(path):
    """Return an output path with its last component (the name of the file to create) in Unicode NFC, unless it
    isn't valid Unicode; its directory part designates an existing directory, so it is kept as given, as are "-"
    (STDIN/STDOUT) and paths without a name."""
    normalized_name = get_nfc_file_name(path.name)
    if normalized_name == path.name:
        return path  # Also e.g. "-", "." or ".."
    return path.with_name(normalized_name)


def _get_click_file_name(file):
    """Return the name of a file opened by click.File, or None for STDIN/STDOUT streams."""
    name = getattr(file, "name", None)
    if not isinstance(name, str) or name == "-" or name.startswith("<"):  # E.g. "<stdin>"
        return None
    return name


# What load_from_document_bytes() raises on malformed content: DocumentFormatError and WaCborError (both ValueErrors)
# but also, for Extended JSON, JSONDecodeError and UnicodeDecodeError (ValueErrors), ExtendedJsonDecodingError (a
# ValueError) on a key given twice or a bare NaN or infinite constant when read strictly, TypeError on wrongly-typed
# wrappers, OverflowError and decimal.InvalidOperation (ArithmeticErrors), and RecursionError on deep nesting
_DOCUMENT_LOADING_ERRORS = (ValueError, TypeError, ArithmeticError, RecursionError)


def _load_document_from_click_file(file):
    """Load an Extended JSON or WA-CBOR document from a file opened by click.File (or from STDIN), recognizing
    its format from its name, else from its content; Extended JSON is read strictly, as cryptoconfs are."""
    filename = _get_click_file_name(file)
    document_bytes = file.read()
    try:
        return load_from_document_bytes(
            document_bytes, filename=os.path.basename(filename) if filename else None, strict_json=True
        )
    except _DOCUMENT_LOADING_ERRORS as exc:
        raise click.UsageError("Couldn't load document file '%s': %s" % (filename or "-", exc))


_CRYPTAINER_NAME_ERROR = "Cryptainer name must be a file name, without path separators (nor colons, on Windows)"


def _ensure_cryptainer_name_is_basename(cryptainer_name):
    """Refuse, as a usage error naming it, a cryptainer name which isn't a file basename of the storage directory
    (a path, ".", "..", a name holding NUL, or a colon on Windows), before the storage is touched."""
    if not is_file_basename(cryptainer_name):
        raise click.BadParameter(
            "%s: '%s'" % (_CRYPTAINER_NAME_ERROR, cryptainer_name), param_hint="'CRYPTAINER_NAME'"
        )


def _split_typed_cryptainer_suffix(name):
    """Split a typed cryptainer name into its basename (kept as typed) and its format, or return None if it doesn't
    end with a cryptainer suffix (.crypt.json, .crypt.cbor, .flightbox or legacy .crypt, in any letter case); a
    temporary name ending with "~" doesn't end with any of them."""
    if name.endswith(CRYPTAINER_TEMP_SUFFIX):
        return None
    return split_cryptainer_suffix(name)


def _short_format_datetime(dt):
    if dt is None:
        return ""
    return dt.strftime("%Y-%m-%d %H:%M")


def _convert_dict_to_table_of_properties(dictionary, key_list):
    table = PrettyTable(["Property", "Value"])
    selected_fields = [(k, dictionary[k]) for k in key_list]
    for selected_field in selected_fields:
        table.add_row(selected_field)
    return table


def _dump_as_safe_formatted_json(data_tree):
    return dump_to_json_str(data_tree, ensure_ascii=True, indent=2)


def _get_keystore_pool(ctx):
    keystore_pool_dir = ctx.obj["keystore_pool"]
    if not keystore_pool_dir:
        keystore_pool_dir = Path().joinpath(DEFAULT_KEYSTORE_POOL_PATH).resolve()
        logger.debug("No keystore-pool directory provided, defaulting to '%s'" % keystore_pool_dir)
        keystore_pool_dir.mkdir(exist_ok=True)
    return FilesystemKeystorePool(keystore_pool_dir)


def _get_cryptainer_storage_dir(ctx):
    cryptainer_storage_dir_str = ctx.obj["cryptainer_storage"]
    if not cryptainer_storage_dir_str:
        cryptainer_storage_dir = Path().joinpath(DEFAULT_CRYPTAINER_STORAGE_PATH).resolve()
        logger.debug("No cryptainer-storage directory provided, defaulting to '%s'" % cryptainer_storage_dir)
        cryptainer_storage_dir.mkdir(exist_ok=True)
    else:
        cryptainer_storage_dir = Path(cryptainer_storage_dir_str)
    return cryptainer_storage_dir


def _get_cryptainer_storage(ctx, keystore_pool=None, offload_payload_ciphertext=True, **extra_kwargs):
    cryptainer_storage_dir = _get_cryptainer_storage_dir(ctx)
    return CryptainerStorage(
        cryptainer_storage_dir,
        keystore_pool=keystore_pool,
        offload_payload_ciphertext=offload_payload_ciphertext,
        **extra_kwargs
    )


@click.group(context_settings=CONTEXT_SETTINGS)
@click_log.simple_verbosity_option(_root_logger)
@click.option(
    "-k",
    "--keystore-pool",
    default=None,
    help="Folder tree to store keystores (else %s is used)" % _DEFAULT_KEYSTORE_POOL_STR,
    type=click.Path(
        exists=True,
        file_okay=False,
        dir_okay=True,
        writable=True,
        readable=True,
        resolve_path=True,
        allow_dash=False,
        path_type=Path,
    ),
)
@click.option(
    "-c",
    "--cryptainer-storage",
    default=None,
    help="Folder to store cryptainers (else %s is used)" % _DEFAULT_CRYPTAINER_STORAGE_STR,
    type=click.Path(
        exists=True,
        file_okay=False,
        dir_okay=True,
        writable=True,
        readable=True,
        resolve_path=True,
        allow_dash=False,
        path_type=Path,
    ),
)
@click.option(  # Fixme use Pypi click-params.URl one day?
    "-g",
    "--gateway-url",
    default=None,
    help="URL of the web registry endpoint",
)
@click.pass_context
def wacryptolib_cli(ctx, keystore_pool, cryptainer_storage, gateway_url) -> object:
    """Flexible cryptographic toolkit for multi-tenant encryption and signature"""
    ctx.ensure_object(dict)
    ctx.obj["keystore_pool"] = keystore_pool
    ctx.obj["cryptainer_storage"] = cryptainer_storage
    ctx.obj["gateway_url"] = gateway_url


@wacryptolib_cli.group("authenticator")
def authenticator_group():
    """Manage authenticator trustees"""
    pass


def _retrieve_keystore_passphrase():
    keystore_passphrase = os.getenv("WA_PASSPHRASE")

    if keystore_passphrase:
        logger.info("Using passphrase specified as WA_PASSPHRASE environment variable")
    else:
        keystore_passphrase = click.prompt("Please enter a passphrase for the authenticator", hide_input=True)
    if not keystore_passphrase.strip():  # Not an assert (python -O), which would also print the passphrase
        raise click.UsageError("The passphrase must not be empty, nor only made of whitespace")

    return keystore_passphrase


@authenticator_group.command("create")
@click.argument(
    "authenticator_dir",
    type=click.Path(
        exists=False,
        writable=True,
        resolve_path=True,
        path_type=Path,  # Beware, before python3.10 resolve_path is buggy on Windows
    ),
)
@click.option(
    "--keypair-count", default=3, help="Count of keypairs to generate (min 1)", type=click.INT, show_default=True
)
@click.option("--owner", help="Name of the authenticator owner", required=True)
@click.option("--passphrase-hint", help="Non-sensitive hint to help remember the passphrase", required=True)
@click.pass_context
def create_authenticator(ctx, authenticator_dir, keypair_count, owner, passphrase_hint):
    """
    Initialize an authenticator folder with a set of keypairs

    The target directory must not exist yet, but its parent directory must exist.

    Authenticator passphrase can be provided as WA_PASSPHRASE environment variable, else user will be prompted for it.

    No constraints are applied to the lengths of the passphrase or other fields, so beware of security considerations!
    """

    _check_target_authenticator_parameters_validity(
        authenticator_dir,
        keypair_count=keypair_count,
        keystore_passphrase_hint=passphrase_hint,
        exception_cls=click.UsageError,
    )  # Early check, to not ask for passphrase in vain

    keystore_passphrase = _retrieve_keystore_passphrase()

    operations.create_authenticator(
        authenticator_dir,
        keypair_count=keypair_count,
        keystore_owner=owner,
        keystore_passphrase_hint=passphrase_hint,
        keystore_passphrase=keystore_passphrase,
    )

    logger.info(
        "Authenticator successfully initialized with %d keypairs in directory %s", keypair_count, authenticator_dir
    )


@authenticator_group.command("validate")
@click.argument(
    "authenticator_dir",
    type=click.Path(exists=True, dir_okay=True, file_okay=False, readable=True, resolve_path=True, path_type=Path),
)
@click.pass_context
def validate_authenticator(ctx, authenticator_dir):
    """
    Verify the metadata and keypairs of an authenticator folder

    Authenticator passphrase can be provided as WA_PASSPHRASE environment variable, else user will be prompted for it.
    """

    keystore_passphrase = _retrieve_keystore_passphrase()

    success = True

    try:
        results = operations.check_authenticator(authenticator_dir, keystore_passphrase=keystore_passphrase)
    except (KeystoreMetadataDoesNotExist, SchemaValidationError) as exc:
        click.echo("Authenticator metadata couldn't be loaded: %s" % exc)
        success = False

    else:
        authenticator_metadata = results["authenticator_metadata"]
        keypair_identifiers = results["keypair_identifiers"]
        missing_private_keys = results["missing_private_keys"]
        undecodable_private_keys = results["undecodable_private_keys"]

        def _format_keypair_ids_list(keypair_ids_list):
            return ", ".join("-".join(str(y) for y in x) for x in keypair_ids_list)

        click.echo(
            "Authenticator has UID %s and belongs to owner %s"
            % (authenticator_metadata["keystore_uid"], authenticator_metadata["keystore_owner"])
        )

        keystore_creation_datetime = authenticator_metadata.get("keystore_creation_datetime")
        if keystore_creation_datetime:
            click.echo("Creation date: %s" % keystore_creation_datetime.isoformat(sep=" ", timespec="seconds"))

        click.echo("Keypair count: %d" % len(keypair_identifiers))

        click.echo("")

        if not keypair_identifiers:
            click.echo("No keypairs found, there should be at least one")
            success = False
        if missing_private_keys:
            click.echo("Missing private keys: %s" % _format_keypair_ids_list(missing_private_keys))
            success = False
        if undecodable_private_keys:
            click.echo("Undecodable private keys: %s" % _format_keypair_ids_list(undecodable_private_keys))
            success = False

    if success:
        logger.info("Authenticator successfully checked, no integrity errors found")
    else:
        logger.error("Integrity errors were found in authenticator")
        sys.exit(1)


def _analyse_keystore_and_return_data(keystore_dir, format, skipped_fields=()):
    filesystem_keystore = ReadonlyFilesystemKeystore(keystore_dir)
    metadata_enriched = filesystem_keystore.get_keystore_metadata(include_keypair_identifiers=True)
    # Restrict data to mask authenticator format, secret, etc.
    selected_field_list = [
        "keystore_uid",
        "keystore_owner",
        "keystore_passphrase_hint",
        "keystore_creation_datetime",
        "keypair_identifiers",
    ]
    selected_field_list = [k for k in selected_field_list if k not in skipped_fields]
    # Optional fields are output as None when missing: e.g. no creation datetime in old keystores, and no passphrase
    # hint in foreign keystores imported into a pool, since import strips it (authenticators always have one)
    metadata_enriched = {k: metadata_enriched.get(k) for k in selected_field_list}

    if format == "json":
        # Even if empty, we output it
        return _dump_as_safe_formatted_json(metadata_enriched)

    # Change the nested list to a string for display
    metadata_enriched["keystore_creation_datetime"] = _short_format_datetime(
        metadata_enriched["keystore_creation_datetime"]
    )
    metadata_enriched["keypair_identifiers"] = "\n".join(
        "%s %s" % (x["key_algo"], x["keychain_uid"]) for x in metadata_enriched["keypair_identifiers"]
    )
    return _convert_dict_to_table_of_properties(metadata_enriched, key_list=selected_field_list)


@authenticator_group.command("view")
@click.argument(
    "authenticator_dir",
    type=click.Path(exists=True, dir_okay=True, file_okay=False, readable=True, resolve_path=True, path_type=Path),
)
@FORMAT_OPTION
@click.pass_context
def view_authenticator(ctx, authenticator_dir, format):
    """View metadata and public keypair identifiers of an authenticator

    The presence and validity of private keys isn't checked.
    """
    data = _analyse_keystore_and_return_data(authenticator_dir, format=format)
    click.echo(data)


@authenticator_group.command("delete")
@click.argument(
    "authenticator_dir",
    type=click.Path(
        exists=True, dir_okay=True, file_okay=False, writable=True, readable=True, resolve_path=True, path_type=Path
    ),
)
@click.pass_context
def delete_authenticator(ctx, authenticator_dir):
    """Delete an authenticator folder along with all its content"""
    try:
        operations.delete_authenticator(authenticator_dir)
    except Exception as exc:
        logger.error("Deletion failed: %s", exc)
        sys.exit(1)
    else:
        logger.info("Authenticator %s successfully deleted", authenticator_dir)


_OUTPUT_BASENAME_ERROR = "Output basename must be a file name, without path separators (nor colons, on Windows)"


@wacryptolib_cli.command("encrypt")
@click.argument(
    "input_file",
    type=click.Path(
        exists=True, file_okay=True, dir_okay=True, readable=False, resolve_path=True, allow_dash=True, path_type=Path
    ),
)
@click.option(
    "-o",
    "--output-basename",
    help="Basename of the cryptainer storage output file (a premature cryptainer suffix is stripped)",
)
@click.option(
    "-c",
    "--cryptoconf",
    default=None,
    help="Cryptoconf file, in Extended JSON or WA-CBOR, or '-' for STDIN",
    type=click.File("rb"),
)
@click.option(
    "--bundle",
    help="Combine cryptainer metadata and payload (always the case for flightbox files)",
    is_flag=True,
)
@click.option(
    "--format",
    "file_format",
    type=CRYPTAINER_FILE_FORMAT_CHOICE,
    default=DocumentFormat.JSON,
    show_default=True,
    help="File format of the cryptainer, written as <basename>.crypt.json (Extended JSON), <basename>.crypt.cbor"
    " (WA-CBOR), or <basename>.flightbox (single file holding the cryptainer and its payload, streamed)",
)
@click.option(
    "--key-ciphertext-format",
    type=FILE_FORMAT_CHOICE,
    default=None,
    help="Format of the key structures (symmetric keys, shards, key cipherdicts...) serialized then encrypted"
    " inside the cryptainer, independently of its file format  [default: the value of --format, and cbor for"
    " flightbox files]",
)
@click.option(
    "--max-key-cipher-nesting-depth",
    type=click.IntRange(min=1),
    default=DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH,
    show_default=True,
    help="Maximum nesting depth of the key cipher layers of the cryptoconf (symmetric key layers and shared secrets"
    " each add a level)",
)
@click.option(
    "--max-total-key-ciphertext-size",
    type=click.IntRange(min=1),
    default=DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE,
    show_default=True,
    help="Maximum total size, in bytes, of the key ciphertexts of the cryptainer",
)
@FORCE_OPTION
@click.pass_context
def encrypt(
    ctx,
    input_file,
    output_basename,
    cryptoconf,
    bundle,
    file_format,
    key_ciphertext_format,
    max_key_cipher_nesting_depth,
    max_total_key_ciphertext_size,
    force,
):
    """Turn a media file into a secure container

    Existing cryptainer files are not overwritten, unless --force is used.

    A cryptoconf exceeding the encryption limits (nesting depth of its key cipher layers, total size of the key
    ciphertexts it would give) is refused before any file is written.
    """
    file_format = file_format.lower()
    key_ciphertext_format = (
        key_ciphertext_format.lower() if key_ciphertext_format else get_cryptainer_document_format(file_format)
    )
    is_flightbox_file = file_format == FLIGHTBOX_FILE_FORMAT

    offload_payload_ciphertext = not bundle  # No effect on flightbox files, which hold their payload

    if not cryptoconf:
        logger.warning("No cryptoconf provided, defaulting to simple and INSECURE example cryptoconf")
        cryptoconf_file_name = "<example cryptoconf>"
        cryptoconf = SIMPLE_EXAMPLE_CRYPTOCONF
    else:
        cryptoconf_file_name = _get_click_file_name(cryptoconf) or "-"
        cryptoconf = _load_document_from_click_file(cryptoconf)

    try:
        cryptoconf = ensure_validated_cryptoconf(cryptoconf)
    except SchemaValidationError as exc:
        raise click.UsageError("Cryptoconf file '%s' is invalid: %s" % (cryptoconf_file_name, exc))

    keystore_pool = _get_keystore_pool(ctx)

    is_stdin = os.fsdecode(input_file) == "-"
    if is_stdin and not output_basename:
        raise click.MissingParameter("Ouput basename must be provided when input file is STDIN")

    if output_basename is not None:  # An empty value is refused, not replaced by the input name
        if not is_file_basename(output_basename):
            raise click.BadParameter(_OUTPUT_BASENAME_ERROR)
        output_basename = get_nfc_file_name(output_basename)  # Before the handling of ASCII suffixes
        output_basename = normalize_recognized_extension(output_basename)  # E.g. "Clip.CRYPT" -> "Clip.crypt"
        split_output_basename = _split_typed_cryptainer_suffix(output_basename)
        if split_output_basename:
            output_basename = split_output_basename[0]  # Strip premature suffix, of any format
            if not is_file_basename(output_basename):  # E.g. "" from ".crypt", or "." from "..crypt"
                raise click.BadParameter(_OUTPUT_BASENAME_ERROR)

    # The input name is typed too, so e.g. "Conf.JSON" gives the cryptainer "Conf.json.crypt.json"; the input file
    # itself is opened under its given path, whatever the normalization form of its name
    if not output_basename and not is_file_basename(input_file.name):  # E.g. the stream "data.txt:stream" on Windows
        raise click.UsageError(
            "%s: '%s' can't name the cryptainer, use -o to give an output basename"
            % (_OUTPUT_BASENAME_ERROR, input_file.name)
        )
    output_basename = output_basename or normalize_recognized_extension(get_nfc_file_name(input_file.name))
    assert isinstance(output_basename, str), repr(output_basename)

    # Both files are checked even when bundling, since a leftover offloaded payload belongs to the same cryptainer
    # (and the leftover of an unfinished recording, for a flightbox file); cryptainers of the same basename in other
    # formats are not targets, they only trigger a warning
    cryptainer_filepath = _get_cryptainer_storage_dir(ctx).joinpath(
        output_basename + get_cryptainer_suffix(file_format)
    )
    offloaded_payload_filepath = cryptainer_filepath.with_name(
        cryptainer_filepath.name + OFFLOADED_PAYLOAD_FILENAME_SUFFIX
    )
    if is_flightbox_file:
        companion_filepath = cryptainer_filepath.with_name(cryptainer_filepath.name + CRYPTAINER_TEMP_SUFFIX)
    else:
        companion_filepath = offloaded_payload_filepath
    _ensure_paths_not_existing([cryptainer_filepath, companion_filepath], force=force)

    cryptainer_storage = _get_cryptainer_storage(
        ctx,
        keystore_pool=keystore_pool,
        offload_payload_ciphertext=offload_payload_ciphertext,
        cryptainer_file_format=file_format,
        key_ciphertext_format=key_ciphertext_format,
        max_key_cipher_nesting_depth=max_key_cipher_nesting_depth,
        max_total_key_ciphertext_size=max_total_key_ciphertext_size,
    )

    with click.open_file(input_file, mode="rb") as payload_handle:  # Also handles "-" for STDIN
        try:
            output_cryptainer_name = cryptainer_storage.encrypt_file(
                filename_base=output_basename,
                payload=payload_handle,
                cryptainer_metadata=None,
                cryptoconf=cryptoconf,
                overwrite=force,
            )
        except FileExistsError as exc:  # A target file appeared since the early check, e.g. from a concurrent run
            raise click.UsageError("Target file '%s' already exists, use --force to overwrite it" % exc.filename)
        except OSError as exc:  # E.g. a read-only target replaced with --force, refused before any write
            raise click.ClickException("Couldn't write cryptainer '%s': %s" % (cryptainer_filepath, exc))
        except SchemaValidationError as exc:  # E.g. an encryption limit, checked before any file is written
            raise click.UsageError("Cryptoconf file '%s' is invalid: %s" % (cryptoconf_file_name, exc))
        assert not payload_handle.closed, payload_handle  # We do not automatically alter the file handle

    if bundle and not is_flightbox_file and os.path.lexists(offloaded_payload_filepath):
        # Only possible with --force: this leftover of the overwritten cryptainer would be taken for the payload
        # of the new one by size computations and deletions, and would block later encryptions
        logger.info("Deleting obsolete offloaded payload file '%s'", offloaded_payload_filepath)
        os.remove(offloaded_payload_filepath)

    # Redundant:
    # logger.info(
    #    "Encryption of file '%s' to storage cryptainer '%s' successfully finished"
    #    % (input_file.name, output_cryptainer_name)
    # )


@wacryptolib_cli.group("cryptoconf")
def cryptoconf_group():
    """Manage cryptographic configurations"""
    pass


@cryptoconf_group.group("generate-simple", chain=True)
@click.option("--keychain-uid", help="Default UID for asymmetric keys", required=False, type=click.UUID)
@click.option(
    "-o",
    "--output-file",
    default="-",
    help="Output file for the cryptoconf (default: STDOUT); a .json or .cbor extension, in any letter case, gives"
    " the default file format, and is written in lowercase",
    type=click.Path(dir_okay=False, allow_dash=True, path_type=Path),
)
@click.option(
    "--format",
    "file_format",
    type=FILE_FORMAT_CHOICE,
    default=None,
    help="File format of the cryptoconf, Extended JSON or WA-CBOR (default: from the output file extension, else"
    " json)",
)
@FORCE_OPTION
@click.pass_context
def generate_simple_cryptoconf(ctx, keychain_uid, output_file, file_format, force):
    """
    Generate a simple cryptoconf using subcommands

    An existing output file is not overwritten, unless --force is used.
    """
    # All checks happen before any subcommand gets run
    file_format = file_format.lower() if file_format else None
    if os.fspath(output_file) != "-":
        output_file = _get_nfc_output_path(output_file)
        output_file = output_file.with_name(normalize_recognized_extension(output_file.name))  # E.g. "conf.cbor"
        extension_format = _get_written_document_format_from_filename(output_file)
        if file_format and extension_format and file_format != extension_format:
            raise click.UsageError(
                "File format '%s' contradicts the extension of output file '%s'" % (file_format, output_file)
            )
        file_format = file_format or extension_format
    ctx.obj["cryptoconf_output_file"] = output_file
    ctx.obj["cryptoconf_file_format"] = file_format or DocumentFormat.JSON
    _ensure_paths_not_existing([output_file], force=force)
    cryptoconf = {"payload_cipher_layers": []}
    if keychain_uid:
        cryptoconf["keychain_uid"] = keychain_uid
    ctx.obj["cryptoconf"] = cryptoconf


@generate_simple_cryptoconf.result_callback()
@click.pass_context
def display_cryptoconf(ctx, processors, keychain_uid, output_file, file_format, force):
    """Format and print a cryptoconf"""
    cryptoconf = ctx.obj["cryptoconf"]
    output_file = ctx.obj["cryptoconf_output_file"]  # With normalized extension
    file_format = ctx.obj["cryptoconf_file_format"]
    try:
        check_cryptoconf_sanity(cryptoconf)  # Safety
    except ValidationError as exc:
        raise click.UsageError("Generated cryptoconf is invalid: %s" % exc)
    if file_format == DocumentFormat.CBOR:
        cryptoconf_bytes = dump_to_cbor_bytes(cryptoconf)
    else:
        cryptoconf_bytes = (_dump_as_safe_formatted_json(cryptoconf) + "\n").encode("utf8")
    # Exclusive creation in case the file appeared since our early check; "-" still means (binary) STDOUT
    with click.open_file(output_file, mode="wb" if force else "xb", lazy=True) as output_stream:
        output_stream.write(cryptoconf_bytes)


@generate_simple_cryptoconf.command("add-payload-cipher-layer")
@click.option(
    "--sym-cipher-algo",
    help="Symmetric algorithms for payload encryption",
    required=True,
    type=click.Choice(SUPPORTED_SYMMETRIC_CIPHER_ALGOS, case_sensitive=False),
)  # MAKE IT A CHOICEFIELD!!!
@click.pass_context
def cryptoconf_add_payload_cipher_layer(ctx, sym_cipher_algo):
    """
    Add a layer of symmetric encryption of the data

    The random symmetric key used for that encryption will then have to be protected by asymmetric encryption.
    """
    payload_cipher_layer = {"payload_cipher_algo": sym_cipher_algo, "key_cipher_layers": [], "payload_ciphertext_signatures": []}
    ctx.obj["cryptoconf"]["payload_cipher_layers"].append(payload_cipher_layer)
    ctx.obj["current_add_key_shared_secret"] = None  # RESET


def _key_cipher_options(cmd):
    @click.option(
        "--asym-cipher-algo",
        help="Asymmetric algorithms for key encryption",
        required=True,
        type=click.Choice(SUPPORTED_ASYMMETRIC_CIPHER_ALGOS, case_sensitive=False),
    )
    @click.option(
        "--trustee-type",
        help="Kind of key-guardian used",
        required=True,
        type=click.Choice(
            [CRYPTAINER_TRUSTEE_TYPES.LOCAL_KEYFACTORY_TRUSTEE, CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE],
            case_sensitive=False,
        ),
    )
    @click.option(
        "--keystore-uid", help="UID of the key-guardian (only for authenticators)", required=False, type=click.UUID
    )
    @click.option("--keychain-uid", help="Overridden UID for asymmetric key", required=False, type=click.UUID)
    @click.option(
        "--sym-cipher-algo",
        help="Optional intermediate symmetric cipher, to avoid stacking trustees",
        required=False,
        type=click.Choice(SUPPORTED_SYMMETRIC_CIPHER_ALGOS, case_sensitive=False),
    )
    @click.pass_context
    @functools.wraps(cmd)
    def wrapper_common_options(*args, **kwargs):
        return cmd(*args, **kwargs)

    return wrapper_common_options


def _build_key_cipher_layer(asym_cipher_algo, trustee_type, keystore_uid, sym_cipher_algo, keychain_uid=None):
    key_cipher_trustee = {"trustee_type": trustee_type}

    if trustee_type == CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE:
        if not keystore_uid:
            raise click.BadParameter("Authenticator trustee requires a --keystore-uid value")
        if asym_cipher_algo != "RSA_OAEP":  # Only enforced here, cryptoconf schemas do not restrict trustee key algos
            raise click.BadParameter("Authenticator trustee only has RSA_OAEP keys for now")
        key_cipher_trustee["keystore_uid"] = keystore_uid

    key_cipher_layer = {
        "key_cipher_algo": asym_cipher_algo,
        "key_cipher_trustee": key_cipher_trustee,
    }
    if keychain_uid:
        key_cipher_layer["keychain_uid"] = keychain_uid  # Local override

    if sym_cipher_algo:  # Hybrid encryption
        key_cipher_layer = {"key_cipher_algo": sym_cipher_algo, "key_cipher_layers": [key_cipher_layer]}
    return key_cipher_layer


@generate_simple_cryptoconf.command("add-key-cipher-layer")
@_key_cipher_options
def cryptoconf_add_key_cipher_layer(ctx, asym_cipher_algo, trustee_type, keystore_uid, keychain_uid, sym_cipher_algo):
    """
    Add a layer of asymmetric encryption of the key

    A symmetric cipher can also be used, resulting in a hybrid encryption scheme.
    """
    payload_cipher_layer = ctx.obj["cryptoconf"]["payload_cipher_layers"][-1]

    key_cipher_layer = _build_key_cipher_layer(
        asym_cipher_algo, trustee_type, keystore_uid, sym_cipher_algo, keychain_uid=keychain_uid
    )

    payload_cipher_layer["key_cipher_layers"].append(key_cipher_layer)
    ctx.obj["current_add_key_shared_secret"] = None  # RESET


@generate_simple_cryptoconf.command("add-key-shared-secret")
@click.option(
    "--threshold", help="Number of key-guardians required for decryption of the secret", required=True, type=click.INT
)
@click.pass_context
def cryptoconf_add_key_shared_secret(ctx, threshold):
    """
    Transform a key into a shared secret
    """
    if threshold < 1:
        raise click.BadParameter("Shared-secret shard threshold must be strictly positive")

    payload_cipher_layer = ctx.obj["cryptoconf"]["payload_cipher_layers"][-1]

    shared_secret = {
        "key_cipher_algo": SHARED_SECRET_ALGO_MARKER,
        "key_shared_secret_threshold": threshold,
        "key_shared_secret_shards": [],  # Will be filled by "add-key-shard" subcommands
    }
    payload_cipher_layer["key_cipher_layers"].append(shared_secret)
    ctx.obj["current_add_key_shared_secret"] = shared_secret


@generate_simple_cryptoconf.command("add-key-shard")
@_key_cipher_options
def cryptoconf_add_key_shared_secret_shard(
    ctx, asym_cipher_algo, trustee_type, keystore_uid, keychain_uid, sym_cipher_algo
):
    """
    Add a shard configuration to a shared secret
    """
    shared_secret = ctx.obj.get("current_add_key_shared_secret", None)

    if shared_secret is None:
        raise click.UsageError("Command add-key-shard can only be used after add-key-shared-secret")

    key_cipher_layer = _build_key_cipher_layer(
        asym_cipher_algo, trustee_type, keystore_uid, sym_cipher_algo, keychain_uid=keychain_uid
    )

    shared_secret["key_shared_secret_shards"].append(
        dict(key_cipher_layers=[key_cipher_layer])  # SINGLE layer for shards, for now
    )


@cryptoconf_group.command("validate")
@click.argument("cryptoconf_file", type=click.File("rb"))
@click.option(
    "--max-key-cipher-nesting-depth",
    type=click.IntRange(min=1),
    default=DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH,
    show_default=True,
    help="Maximum nesting depth of the key cipher layers (symmetric key layers and shared secrets each add a level)",
)
@click.pass_context
def validate_cryptoconf(ctx, cryptoconf_file, max_key_cipher_nesting_depth):
    """Ensure that a cryptoconf structure is valid

    The cryptoconf file (or '-' for STDIN) may be in Extended JSON or WA-CBOR. Its key cipher layers must not be
    nested deeper than the maximum depth, which encryption enforces too.

    The total size of the key ciphertexts that it would give, without metadata, is also estimated, with a warning
    for each key ciphertext format where it would exceed the default bound of encryption.

    Warnings are also logged for shards of a shared secret sharing their keys, and for more than 2 RSA_OAEP layers
    successively wrapping the same key; they don't change the exit code.
    """
    cryptoconf = _load_document_from_click_file(cryptoconf_file)
    cryptoconf_file_name = _get_click_file_name(cryptoconf_file) or "-"
    try:
        check_cryptoconf_sanity(cryptoconf)
        check_cryptoconf_key_cipher_nesting_depth(cryptoconf, max_key_cipher_nesting_depth)
        logger.info("Cryptoconf file '%s' is valid" % cryptoconf_file_name)
    except ValidationError as exc:
        raise click.UsageError("Cryptoconf file '%s' is invalid: %r" % (cryptoconf_file_name, exc))
    # The key ciphertext format and the metadata are only chosen at encryption, so this doesn't affect the exit code
    for key_ciphertext_format, format_label in [
        (DocumentFormat.JSON, "Extended JSON"),
        (DocumentFormat.CBOR, "WA-CBOR"),
    ]:
        estimate = estimate_total_key_ciphertext_size(
            cryptoconf, key_ciphertext_format=key_ciphertext_format, limit=DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE
        )
        if estimate > DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE:  # The estimate then stopped early
            logger.warning(
                "Cryptoconf file '%s': with %s key ciphertexts (%s), its key ciphertexts would exceed the default "
                "bound of %d bytes of encryption (estimated without metadata, for RSA keys of 4096 bits)",
                cryptoconf_file_name,
                format_label,
                key_ciphertext_format,
                DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE,
            )
        else:
            logger.info(
                "Cryptoconf file '%s': total key ciphertext size of %d bytes with %s key ciphertexts (%s), "
                "estimated without metadata, for RSA keys of 4096 bits",
                cryptoconf_file_name,
                estimate,
                format_label,
                key_ciphertext_format,
            )
    authenticity_warning = _get_cryptoconf_authenticity_warning(cryptoconf)
    if authenticity_warning:
        logger.warning("Cryptoconf file '%s': %s", cryptoconf_file_name, authenticity_warning)
    for structure_warning in get_cryptoconf_structure_warnings(cryptoconf):
        logger.warning("Cryptoconf file '%s': %s", cryptoconf_file_name, structure_warning)


@cryptoconf_group.command("summarize")
@click.argument("cryptoconf_file", type=click.File("rb"))
@click.pass_context
def summarize_cryptoconf(ctx, cryptoconf_file):
    """Display a summary of a cryptoconf structure

    The cryptoconf file (or '-' for STDIN) may be in Extended JSON or WA-CBOR. It is not validated, but the warnings
    of "cryptoconf validate" about its structure are logged when it is valid.
    """
    cryptoconf = _load_document_from_click_file(cryptoconf_file)
    cryptoconf_file_name = _get_click_file_name(cryptoconf_file) or "-"
    text_summary = get_cryptoconf_summary(cryptoconf)
    click.echo("\n" + text_summary, nl=False)
    if not isinstance(cryptoconf, dict):
        return
    authenticity_warning = _get_cryptoconf_authenticity_warning(cryptoconf)
    if authenticity_warning:
        logger.warning("Cryptoconf file '%s': %s", cryptoconf_file_name, authenticity_warning)
    try:
        structure_warnings = get_cryptoconf_structure_warnings(cryptoconf)
    except ValidationError:  # "summarize" has never validated cryptoconfs, so nothing more is logged
        structure_warnings = []
    for structure_warning in structure_warnings:
        logger.warning("Cryptoconf file '%s': %s", cryptoconf_file_name, structure_warning)


@wacryptolib_cli.group("foreign-keystore")
def foreign_keystore_group():
    """Manage locally imported keystores"""
    pass


@foreign_keystore_group.command("list")
@FORMAT_OPTION
@click.pass_context
def list_foreign_keystores(ctx, format):  # FIXME list count of public/private keys too!
    """List locally imported keystores"""
    keystore_pool = _get_keystore_pool(ctx)
    foreign_keystore_metadata_list = keystore_pool.get_all_foreign_keystore_metadata(include_keypair_identifiers=True)
    # print(foreign_keystore_metadata_list)

    foreign_keystores = []

    for foreign_keystore_uid, foreign_keystore_metadata in sorted(foreign_keystore_metadata_list.items()):
        foreign_keystores.append(
            dict(
                keystore_uid=foreign_keystore_uid,
                keystore_owner=foreign_keystore_metadata["keystore_owner"],
                keystore_creation_datetime=foreign_keystore_metadata.get("keystore_creation_datetime"),
                public_key_count=len(foreign_keystore_metadata["keypair_identifiers"]),
                private_key_count=len(
                    [x for x in foreign_keystore_metadata["keypair_identifiers"] if x["private_key_present"]]
                ),
            )
        )

    if format == "json":
        # Even if empty, we output it
        click.echo(_dump_as_safe_formatted_json(foreign_keystores))
        return

    assert format == "plain"

    if not foreign_keystore_metadata_list:
        logger.warning("No foreign keystores found")
        return

    table = PrettyTable(["Keystore UID", "Owner", "Public keys", "Private Keys", "Created at (UTC)"])
    # table.align = "l"  useless
    for keystore_data in foreign_keystores:
        table.add_row(
            [
                keystore_data["keystore_uid"],
                keystore_data["keystore_owner"],
                keystore_data["public_key_count"],
                keystore_data["private_key_count"],
                _short_format_datetime(keystore_data["keystore_creation_datetime"]),
            ]
        )
    click.echo(table)


@foreign_keystore_group.command("view")
@click.argument("keystore_uid", type=click.UUID)
@FORMAT_OPTION
@click.pass_context
def view_foreign_keystore(ctx, keystore_uid, format):
    """View metadata and public keypair identifiers of an imported keystore

    The presence and validity of private keys isn't checked.
    """
    keystore_pool = _get_keystore_pool(ctx)
    keystore_path = keystore_pool._get_foreign_keystore_dir(keystore_uid)

    if not keystore_path.is_dir():
        raise click.UsageError("Foreign keystore UID %s not found" % keystore_uid)

    data = _analyse_keystore_and_return_data(keystore_path, format=format, skipped_fields=("keystore_passphrase_hint",))
    click.echo(data)


@foreign_keystore_group.command("delete")
@click.argument("keystore_uid", type=click.UUID)
@click.pass_context
def delete_foreign_keystore(ctx, keystore_uid):
    """Delete a locally imported keystore"""
    keystore_pool = _get_keystore_pool(ctx)
    keystore_path = keystore_pool._get_foreign_keystore_dir(keystore_uid)
    try:
        shutil.rmtree(keystore_path)
        logger.info("Foreign keystore %s successfully deleted" % keystore_uid)
    except OSError as exc:
        raise click.UsageError("Failed deletion of imported authentication device %s: %r" % (keystore_uid, exc))


@foreign_keystore_group.command("import")
@click.option("--from-usb", help="Fetch authenticators from plugged USB devices", is_flag=True)
@click.option(
    "--from-path",
    help="Fetch authenticator from folder path",
    type=click.Path(
        exists=True, file_okay=False, dir_okay=True, readable=True, resolve_path=True, allow_dash=False, path_type=Path
    ),
)
@click.option("--from-gateway", help="Fetch authenticator by uid from gateway", type=click.UUID)
@click.option("--include-private-keys", help="Import private keys when available", is_flag=True)
@click.pass_context
def import_foreign_keystore(ctx, from_usb, from_gateway, from_path, include_private_keys):
    """Import a remote keystore"""

    if not from_usb and not from_gateway and not from_path:
        raise click.UsageError("No source selected for keystore import")

    keystore_pool = _get_keystore_pool(ctx)

    if from_usb:
        logger.info(
            "Importing foreign keystores from USB devices, %s private keys"
            % ("with" if include_private_keys else "without")
        )
        results = operations.import_keystores_from_initialized_authdevices(
            keystore_pool, include_private_keys=include_private_keys
        )
        msg = "{foreign_keystore_count} new authenticators imported, {already_existing_keystore_count} updated, {corrupted_keystore_count} skipped because corrupted".format(
            **results
        )
        logger.info(msg)

    def _build_single_import_success_message(_keystore_metadata, _updated):
        _msg = "Authenticator {} (owner: {}) %s" % ("updated" if updated else "imported")
        return _msg.format(_keystore_metadata["keystore_uid"], _keystore_metadata["keystore_owner"])

    if from_path:
        logger.info(
            "Importing foreign keystore from folder %s, %s private keys"
            % (from_path, "with" if include_private_keys else "without")
        )
        keystore_metadata, updated = operations.import_keystore_from_path(
            keystore_pool, keystore_path=from_path, include_private_keys=include_private_keys
        )
        msg = _build_single_import_success_message(keystore_metadata, updated)
        logger.info(msg)

    if from_gateway:
        # print(">>>>>>>>>>>>>", ctx.obj)
        gateway_url = ctx.obj["gateway_url"]
        if not gateway_url:
            raise click.UsageError("No web gateway URL specified for keystore import")
        logger.info("Importing foreign keystore %s from web gateway" % from_gateway)
        keystore_metadata, updated = operations.import_keystore_from_web_gateway(
            keystore_pool, gateway_url=gateway_url, keystore_uid=from_gateway
        )
        msg = _build_single_import_success_message(keystore_metadata, updated)
        logger.info(msg)


@wacryptolib_cli.group("cryptainer")
def cryptainer_group():
    """Manage encrypted containers"""
    pass


@cryptainer_group.command("list")
@FORMAT_OPTION
@click.pass_context
def list_cryptainers(ctx, format):
    """List local cryptainers"""
    cryptainer_storage = _get_cryptainer_storage(ctx)
    cryptainer_properties_list = cryptainer_storage.list_cryptainer_properties(
        as_sorted_list=True, with_creation_datetime=True, with_size=True, with_offloaded=True
    )

    for cryptainer_properties in cryptainer_properties_list:
        cryptainer_properties["name"] = str(cryptainer_properties["name"])  # Avoid Path objects here

    if format == "json":
        # Even if empty, we output it
        click.echo(_dump_as_safe_formatted_json(cryptainer_properties_list))
        return

    assert format == "plain"

    if not cryptainer_properties_list:
        logger.warning("No cryptainers found")
        return

    table = PrettyTable(["Name", "Size", "Offloaded", "Created at (UTC)"])
    for cryptainer_properties in cryptainer_properties_list:
        table.add_row(
            [
                cryptainer_properties["name"],
                get_nice_size(cryptainer_properties["size"]),
                "X" if cryptainer_properties["offloaded"] else "",
                _short_format_datetime(cryptainer_properties["creation_datetime"]),
            ]
        )
    click.echo(table)


@cryptainer_group.command("validate")
@click.argument("cryptainer_name")
@click.pass_context
def validate_cryptainer(ctx, cryptainer_name):
    """Validate a cryptainer structure

    A flightbox file is also invalid when its documents disagree, or when it holds a damaged item.
    """
    _ensure_cryptainer_name_is_basename(cryptainer_name)
    try:
        cryptainer_storage = _get_cryptainer_storage(ctx)
        cryptainer_storage.check_cryptainer_sanity(cryptainer_name)  # Fails on an error finding of a flightbox file
        logger.info("Cryptainer file '%s' is valid" % cryptainer_name)
    except ValidationError as exc:
        raise click.UsageError("Cryptainer file '%s' is invalid: %r" % (cryptainer_name, exc))
    except AmbiguousCryptainerNameError as exc:
        raise click.UsageError(str(exc))
    except _DOCUMENT_LOADING_ERRORS as exc:  # Unparseable cryptainer file, e.g. truncated or with a duplicate key
        raise click.UsageError("Cryptainer file '%s' is invalid: %s" % (cryptainer_name, exc))
    except OSError as exc:  # E.g. a missing cryptainer or payload file
        raise click.ClickException("Couldn't load cryptainer '%s': %s" % (cryptainer_name, exc))


@cryptainer_group.command("summarize")
@click.argument("cryptainer_name")
@click.pass_context
def summarize_cryptainer(ctx, cryptainer_name):
    """Display a summary of a cryptainer structure"""
    _ensure_cryptainer_name_is_basename(cryptainer_name)
    cryptainer_storage = _get_cryptainer_storage(ctx)
    # The payload is not needed, so neither the payload file nor the chunks of a flightbox file are read
    try:
        cryptainer = cryptainer_storage.load_cryptainer_from_storage(cryptainer_name, include_payload_ciphertext=False)
    except AmbiguousCryptainerNameError as exc:
        raise click.UsageError(str(exc))
    except _DOCUMENT_LOADING_ERRORS as exc:  # Unparseable cryptainer file, e.g. truncated or with a duplicate key
        raise click.UsageError("Couldn't load cryptainer '%s': %s" % (cryptainer_name, exc))
    except OSError as exc:  # E.g. a missing cryptainer file
        raise click.ClickException("Couldn't load cryptainer '%s': %s" % (cryptainer_name, exc))
    text_summary = get_cryptoconf_summary(cryptainer)  # Works with cryptainers too
    click.echo("\n" + text_summary, nl=False)


@cryptainer_group.command("delete")
@click.argument("cryptainer_name")
@click.pass_context
def delete_cryptainer(ctx, cryptainer_name):
    """Delete a local cryptainer"""
    _ensure_cryptainer_name_is_basename(cryptainer_name)
    cryptainer_storage = _get_cryptainer_storage(ctx)
    try:
        if not cryptainer_storage.is_valid_cryptainer_name(cryptainer_name):
            raise click.UsageError("Invalid cryptainer name %s" % cryptainer_name)
        cryptainer_storage.delete_cryptainer(cryptainer_name=cryptainer_name)  # Also found by its NFC form
    except AmbiguousCryptainerNameError as exc:
        raise click.UsageError(str(exc))
    logger.info("Cryptainer %s successfully deleted" % cryptainer_name)


# Report entries which make "cryptainer decrypt" fail (unless --allow-errors), besides those of ERROR or CRITICAL
# criticity (which failed signature checks have): a tampered metadata means the decrypted content may not be the
# genuine one. WARNING entries, e.g. about a payload which nothing authenticates (AES_CBC-only without signatures),
# are only displayed
_DECRYPTION_REPORT_FAILURE_ENTRY_TYPES = (DecryptionErrorType.METADATA_INTEGRITY_ERROR,)
_DECRYPTION_REPORT_FAILURE_CRITICITIES = (DecryptionErrorCriticity.ERROR, DecryptionErrorCriticity.CRITICAL)


def _get_decryption_report_failure_entries(operation_report: OperationReport, allow_unfinished=False) -> list:
    return [
        entry
        for entry in operation_report.get_all_entries()
        if (
            entry["entry_criticity"] in _DECRYPTION_REPORT_FAILURE_CRITICITIES
            or entry["entry_type"] in _DECRYPTION_REPORT_FAILURE_ENTRY_TYPES
        )
        # Accepted by --allow-unfinished
        and not (allow_unfinished and entry["entry_message"] == UNFINISHED_CRYPTAINER_ENTRY_MESSAGE)
    ]


def _get_decryption_passphrases(passphrases) -> list:
    """Return the passphrases given as options, followed by the one of the WA_PASSPHRASE environment variable."""
    passphrases = list(passphrases)
    environment_passphrase = os.getenv("WA_PASSPHRASE")
    if environment_passphrase:
        passphrases.append(environment_passphrase)
    return passphrases


# FIXE move this OUT of cryptainer storage subcommand!!!!??? For symmetry
@cryptainer_group.command("decrypt")
@click.argument("cryptainer_name")
@click.option(
    "-o",
    "--output-file",
    help="Output file for the decrypted content, or '-' for STDOUT (default: cryptainer name without its suffix)",
    type=click.Path(dir_okay=False, allow_dash=True, path_type=Path),
)
@click.option(
    "--passphrase",
    "passphrases",
    multiple=True,
    help="Passphrase to try on the private keys of local and imported trustees (may be repeated, and is visible "
    "to other users of the machine: prefer the WA_PASSPHRASE environment variable, also used)",
)
@click.option(
    "--allow-errors",
    is_flag=True,
    help="Write the decrypted content even if the decryption report has errors (e.g. a failed signature check)",
)
@click.option(
    "--allow-unfinished",
    is_flag=True,
    help="Decrypt an unfinished cryptainer (name ending with '~', e.g. an interrupted recording) on a best-effort "
    "basis: its content is NOT authenticated, and its end may be missing or damaged",
)
@click.option("--full-report", is_flag=True, help="Print all the entries of the decryption report, not only problems")
@FORCE_OPTION
@click.pass_context
def decrypt(ctx, cryptainer_name, output_file, passphrases, allow_errors, allow_unfinished, full_report, force):
    """Turn a cryptainer back into the original media file

    Only the private keys of the local keystore, and of the imported keystores of authenticators, are used, with
    the passphrases given by --passphrase and the WA_PASSPHRASE environment variable; remote trustees are contacted
    without these passphrases. For real world use cases, see the Witness Angel software suite (Authenticator,
    Revelation Station...).

    The decryption report lists the problems met (all its entries with --full-report). If it has errors, or a
    failed signature or metadata check, the command fails without writing the decrypted content, unless
    --allow-errors is used.

    An unfinished cryptainer (e.g. "video.mp4.crypt.json~", left by an interrupted recording) is refused, unless
    --allow-unfinished is used: its content is then decrypted without any integrity check, and may be truncated or
    altered without notice.

    An existing output file is not overwritten, unless --force is used.
    """
    _ensure_cryptainer_name_is_basename(cryptainer_name)  # Else the default output path would be outside too

    if output_file:
        if output_file.name:  # Not e.g. "." or "/", which fail later on as directories
            output_file = _get_nfc_output_path(output_file)  # Directory part kept as given
            output_file = output_file.with_name(normalize_recognized_extension(output_file.name))  # E.g. "Data.json"
    else:
        split_cryptainer_name = _split_typed_cryptainer_suffix(cryptainer_name)
        if split_cryptainer_name:
            # This SHOULD be the case since we add the suffix ourselves on encryption
            output_file_name = split_cryptainer_name[0]
        else:
            output_file_name = cryptainer_name + DECRYPTED_FILE_SUFFIX
        output_file = Path(get_nfc_file_name(output_file_name))  # We output it in current directory...

    _ensure_paths_not_existing([output_file], force=force)  # Before any decryption work
    # Exclusive creation in case the file appeared in the meantime; "-" still means STDOUT
    output_file = LazyFile(output_file, "wb" if force else "xb")

    keystore_pool = _get_keystore_pool(ctx)
    # Common passphrases (None key) are tried on local and imported keys, and never sent to remote trustees
    passphrase_mapper = {None: _get_decryption_passphrases(passphrases)}

    cryptainer_storage = _get_cryptainer_storage(ctx)
    operation_report = OperationReport()  # Starts with the findings of the loading of a flightbox file, if any
    try:
        cryptainer = cryptainer_storage.load_cryptainer_from_storage(
            cryptainer_name, include_payload_ciphertext=True, operation_report=operation_report
        )
        if cryptainer.get("cryptainer_state") == CRYPTAINER_STATES.STARTED and not allow_unfinished:
            raise click.ClickException(
                "Cryptainer '%s' is unfinished (e.g. an interrupted recording), use --allow-unfinished to decrypt "
                "its content, which is NOT authenticated and may be truncated" % cryptainer_name
            )
        medium_content, operation_report = decrypt_payload_from_cryptainer(
            cryptainer,
            keystore_pool=keystore_pool,
            passphrase_mapper=passphrase_mapper,
            operation_report=operation_report,
            allow_unfinished=allow_unfinished,
        )
    except (OSError, AmbiguousCryptainerNameError) as exc:  # E.g. a missing cryptainer or payload file
        raise click.ClickException("Couldn't load cryptainer '%s': %s" % (cryptainer_name, exc))
    except (ValidationError, DecryptionError) + _DOCUMENT_LOADING_ERRORS as exc:  # Malformed or invalid cryptainer
        raise click.ClickException("Couldn't decrypt cryptainer '%s': %s" % (cryptainer_name, exc))

    reported_entries = operation_report.get_all_entries() if full_report else operation_report.get_error_entries()
    if reported_entries:
        logger.info("Decryption report:")
        click.echo(pformat(reported_entries))
    else:
        logger.info("Decryption report has no warnings nor errors")

    if medium_content is None:
        raise click.ClickException("Content could not be decrypted")

    failure_entries = _get_decryption_report_failure_entries(operation_report, allow_unfinished=allow_unfinished)
    if allow_unfinished and cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED:
        logger.warning(
            "Cryptainer '%s' is unfinished: its decrypted content is NOT authenticated, and may be truncated",
            cryptainer_name,
        )
    if failure_entries:
        if not allow_errors:
            raise click.ClickException(
                "Decryption report has %d error(s), so the decrypted content was not written (use --allow-errors to "
                "write it anyway)" % len(failure_entries)
            )
        logger.warning(
            "Decryption report has %d error(s), writing the decrypted content anyway (--allow-errors)",
            len(failure_entries),
        )

    with output_file:  # An empty content gives an empty file
        output_file.write(medium_content)

    logger.info(
        "Decryption of cryptainer '%s' to file '%s' successfully finished" % (cryptainer_name, output_file.name)
    )


@cryptainer_group.command("purge")
@click.pass_context
@click.option("--max-age", type=click.IntRange(min=0), help="Maximum age of cryptainer, in days")
@click.option("--max-count", type=click.IntRange(min=0), help="Maximum count of cryptainers in storage")
@click.option("--max-quota", type=click.IntRange(min=0), help="Maximum total size of cryptainers, in MBs")
def purge_cryptainers(ctx, max_age, max_count, max_quota):
    """Delete oldest cryptainers per criteria"""

    extra_kwargs = dict(
        max_cryptainer_age=(timedelta(days=max_age) if max_age is not None else None),
        max_cryptainer_count=max_count,  # Might be None
        max_cryptainer_quota=(max_quota * 1024**2 if max_quota is not None else None),  # Actually MiBs here...
    )

    extra_kwargs = {k: v for (k, v) in extra_kwargs.items() if v is not None}

    if not extra_kwargs:
        raise click.UsageError("Aborting purge, since no criterion was provided as argument")

    cryptainer_storage = _get_cryptainer_storage(ctx, **extra_kwargs)
    deleted_cryptainer_count = cryptainer_storage.purge_exceeding_cryptainers()
    logger.info("Cryptainers successfully deleted: %s" % deleted_cryptainer_count)


_FORMAT_EXTENSIONS = {DocumentFormat.JSON: ".json", DocumentFormat.CBOR: ".cbor"}


def _get_opposite_document_format(format):
    return DocumentFormat.CBOR if format == DocumentFormat.JSON else DocumentFormat.JSON


def _derive_converted_document_path(source, target_format):
    """Swap a final .json/.cbor extension of the source name (normalized to lowercase) for the lowercase extension
    of the target format, or else append that extension."""
    source_name = normalize_recognized_extension(source.name)  # E.g. "Report.JSON" -> "Report.json"
    for extension in _FORMAT_EXTENSIONS.values():
        if source_name.endswith(extension):
            source_name = source_name[: -len(extension)]
            break
    return _get_nfc_output_path(source.with_name(source_name + _FORMAT_EXTENSIONS[target_format]))


def _is_same_existing_file(path1, path2):
    """True if both paths designate the same existing file (the filesystem decides, e.g. about letter case)."""
    try:
        return os.path.samefile(path1, path2)
    except OSError:  # One of them doesn't exist
        return False


def _write_new_files_exclusively(file_writers):
    """Create each file exclusively and fill it with its writer callback, in order; on failure, delete the files
    created by this call, and re-raise."""
    created_paths = []
    try:
        for path, writer in file_writers:
            with open(path, "xb") as output_stream:
                created_paths.append(path)
                writer(output_stream)
    except BaseException:
        for path in created_paths:
            with suppress(OSError):
                os.remove(path)
        raise


def _get_temporary_sibling_path(path):
    return os.path.join(os.path.dirname(os.path.abspath(path)), ".convert-format-%s.tmp" % os.urandom(8).hex())


def _ensure_converted_targets_replaceable(paths):
    """On Windows, refuse an existing target with the read-only attribute, which os.replace() can't replace, before
    any file is written; a rename replaces a read-only file on POSIX systems, where nothing is checked. The entry
    itself is tested, a symbolic link being replaced, not followed."""
    if os.name != "nt":
        return
    for path in paths:
        try:
            file_attributes = os.lstat(path).st_file_attributes
        except FileNotFoundError:
            continue
        if file_attributes & stat.FILE_ATTRIBUTE_READONLY:
            raise click.ClickException("Couldn't write converted document: '%s' is read-only" % path)


def _remove_conversion_file(path, shared_with_target=None):
    """Delete a temporary or backup file of a conversion, ignoring errors. On Windows, a file which got the read-only
    attribute (copied from its target, or, for a backup hard link, shared with the target made read-only during the
    run) is made writable first, and `shared_with_target`, the target sharing the backup, gets this attribute back."""
    try:
        os.remove(path)
        return
    except OSError:
        if os.name != "nt":
            return
    with suppress(OSError):
        if not os.lstat(path).st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
            return  # Missing, or not deletable for another reason (e.g. opened by another program)
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)  # Clears the read-only attribute
        os.remove(path)
        if shared_with_target is not None and os.path.lexists(shared_with_target):
            os.chmod(shared_with_target, stat.S_IREAD)  # Its attribute was cleared with the one of its hard link


def _replace_files_atomically(file_writers):
    """Write each file to a temporary file of its target directory, then, once all of them are written, move them
    over their targets, in order. On failure, delete the temporary files, put back the targets already replaced
    (from hard links made beforehand, when the filesystem supports them), and re-raise.

    Replaced files keep their permissions, and other files get those of new files (per the umask, not mkstemp's 0600).
    """
    temporary_paths = []
    replacements = []  # (path, existed, backup_path) of each target about to be, or already, replaced
    replaced_count = 0
    try:
        for path, writer in file_writers:
            temporary_path = _get_temporary_sibling_path(path)
            with open(temporary_path, "xb") as output_stream:
                temporary_paths.append(temporary_path)
                writer(output_stream)
        for (path, _writer), temporary_path in zip(file_writers, temporary_paths):
            existed, backup_path = os.path.lexists(path), None
            if existed:
                backup_path = _get_temporary_sibling_path(path)
                try:
                    os.link(path, backup_path)
                except OSError:  # E.g. FAT filesystems, or hard links forbidden
                    backup_path = None
            replacements.append((path, existed, backup_path))
            if existed:
                with suppress(OSError):
                    shutil.copymode(path, temporary_path)
            os.replace(temporary_path, path)
            replaced_count += 1
    except BaseException:
        kept_backup_paths = []
        for path, existed, backup_path in reversed(replacements[:replaced_count]):
            try:
                if backup_path:
                    os.replace(backup_path, path)
                elif not existed:
                    os.remove(path)
                else:
                    logger.error("Couldn't restore file '%s' after a failed conversion (no backup)", path)
            except OSError as exc:
                logger.error("Couldn't restore file '%s' after a failed conversion (%s)", path, exc)
                if backup_path:
                    logger.error("Its previous content is kept in '%s'", backup_path)
                    kept_backup_paths.append(backup_path)
        for path, _existed, backup_path in replacements:
            if backup_path and backup_path not in kept_backup_paths:  # Still a hard link of its target, if any
                _remove_conversion_file(backup_path, shared_with_target=path)
        for temporary_path in temporary_paths:
            _remove_conversion_file(temporary_path)
        raise
    for _path, _existed, backup_path in replacements:
        if backup_path:
            with suppress(OSError):
                os.remove(backup_path)


@contextmanager
def _converted_file_writing_errors_as_click_errors():
    """Turn the errors of the writing of the target files of a conversion into errors of the command."""
    try:
        yield
    except FileExistsError as exc:  # A target file appeared since the early check
        raise click.UsageError("Target file '%s' already exists, use --force to overwrite it" % exc.filename)
    except (OSError, FlightboxFileError) as exc:  # E.g. a source flightbox file which changed while being unpacked
        raise click.ClickException("Couldn't write converted document: %s" % exc)


def _write_converted_files(file_writers, force):
    """Write the target files of a conversion, exclusively or, with `force`, by atomic replacement; no target is
    left after a failure."""
    with _converted_file_writing_errors_as_click_errors():
        if force:
            _ensure_converted_targets_replaceable([path for path, _writer in file_writers])  # Before any write
            _replace_files_atomically(file_writers)
        else:
            _write_new_files_exclusively(file_writers)  # Never clobbers a file appeared since the early check


_PACKING_REFUSAL = "only finished cryptainers can be written as flightbox files"


def _derive_unpacked_cryptainer_path(source):
    """Replace a final .flightbox extension (in any letter case) by .crypt.cbor, else append .cbor, after removing
    the temporary suffix "~" of a source such as "x.flightbox~" (which then gives "x.crypt.cbor")."""
    source = source.with_name(_get_final_cryptainer_filename(source))
    if get_recognized_extension(source.name) == FLIGHTBOX_FILE_EXTENSION:
        return _get_nfc_output_path(
            source.with_name(source.name[: -len(FLIGHTBOX_FILE_EXTENSION)] + get_cryptainer_suffix(DocumentFormat.CBOR))
        )
    return _derive_converted_document_path(source, target_format=DocumentFormat.CBOR)


def _unpack_flightbox_file(source, target, target_format, force):
    """Write the last document of a finished flightbox file, without finding, as a document file with the offloaded
    payload marker, and the content of its chunks as the payload file of this document."""
    try:
        content = read_flightbox_file(source, include_payload_ciphertext=False)
    except (OSError, FlightboxFileError) as exc:
        raise click.ClickException("Couldn't read flightbox file '%s': %s" % (source, exc))
    if content.cryptainer.get("cryptainer_state") != CRYPTAINER_STATES.FINISHED:
        raise click.ClickException("Flightbox file '%s' can't be unpacked: its cryptainer is unfinished" % source)
    if content.findings:  # Unpacking would write files which hide them
        raise click.ClickException(
            "Flightbox file '%s' can't be unpacked: %s"
            % (source, "; ".join(finding.message for finding in content.findings))
        )

    if target is None:
        target_format = DocumentFormat.CBOR
        target = _derive_unpacked_cryptainer_path(source)
    target_payload = _get_offloaded_file_path(target)
    for target_path in (target, target_payload):
        if _is_same_existing_file(target_path, source):
            raise click.UsageError("Target file '%s' is the same file as '%s'" % (target_path, source))

    _ensure_paths_not_existing([target, target_payload], force=force)  # Before any conversion or write

    try:
        target_bytes = convert_document_tree_to_bytes(content.cryptainer, target_format=target_format)
    except WaCborError as exc:  # Unsupported value, in either format
        raise click.ClickException("Couldn't convert document file '%s': %s" % (source, exc))

    def _copy_ciphertext(output_stream):
        copied_content = copy_flightbox_file_ciphertext(source, output_stream)  # Block by block
        if copied_content.findings or (copied_content.ciphertext_size, copied_content.document_count) != (
            content.ciphertext_size,
            content.document_count,
        ):
            raise FlightboxFileError("Flightbox file '%s' changed while being unpacked" % source)

    # Payload first, so that a document never points to a missing payload
    _write_converted_files(
        [(target_payload, _copy_ciphertext), (target, lambda output_stream: output_stream.write(target_bytes))],
        force=force,
    )
    logger.info(
        "Flightbox file '%s' successfully unpacked to %s file '%s' (with payload file '%s')",
        source,
        "WA-CBOR" if target_format == DocumentFormat.CBOR else "Extended JSON",
        target,
        target_payload,
    )


def _pack_into_flightbox_file(source, source_payload, document, target, force):
    """Write a valid FINISHED cryptainer, with its ciphertext inline or in its payload file, as a flightbox file,
    streaming a payload file into chunks."""
    if not isinstance(document, dict) or document.get("cryptainer_state") != CRYPTAINER_STATES.FINISHED:
        raise click.ClickException("Document file '%s' can't be packed: %s" % (source, _PACKING_REFUSAL))
    try:
        check_cryptainer_sanity(document, require_inline_payload=False)  # Its fields are read to build the head
    except ValidationError as exc:
        raise click.ClickException(
            "Document file '%s' can't be packed: %s, and it is invalid: %s" % (source, _PACKING_REFUSAL, exc)
        )

    if document.get("payload_ciphertext_struct") == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER:
        if not source_payload.is_file():
            raise click.ClickException("Offloaded payload file '%s' of the document is missing" % source_payload)

        def _get_ciphertext_kwargs():
            return dict(ciphertext_blocks=iter_file_blocks(source_payload))  # Never fully in memory

    else:
        payload_ciphertext = _get_cryptainer_inline_ciphertext_value(document)

        def _get_ciphertext_kwargs():
            return dict(payload_ciphertext=payload_ciphertext)

    # A flightbox file has no payload file, but is written as "<target>~", which may be the leftover of a recording
    temporary_target = target.with_name(target.name + CRYPTAINER_TEMP_SUFFIX)
    _ensure_paths_not_existing([target, temporary_target], force=force)

    with _converted_file_writing_errors_as_click_errors():
        # Like all flightbox writers: written as "<target>~", then renamed; without --force, neither file is replaced
        write_flightbox_file(target, document, overwrite=force, **_get_ciphertext_kwargs())
    logger.info("Cryptainer file '%s' successfully packed into flightbox file '%s'", source, target)


@wacryptolib_cli.command("convert-format")
@click.argument(
    "source",
    type=click.Path(exists=True, file_okay=True, dir_okay=False, readable=True, path_type=Path),
)
@click.option(
    "-o",
    "--output",
    "target",
    default=None,
    help="Target file, whose .json, .cbor or .flightbox extension (in any letter case, written in lowercase) gives"
    " the file format (default: the source path with its .json/.cbor extension swapped, its .flightbox extension"
    " replaced by .crypt.cbor, or the extension of the opposite format appended)",
    type=click.Path(dir_okay=False, path_type=Path),
)
@FORCE_OPTION
def convert_format(source, target, force):
    """Convert a document file between Extended JSON and WA-CBOR, or pack and unpack flightbox files

    Any document (cryptoconf, cryptainer, cipherdict...) is converted, without validation of its structure. Extended
    JSON is read strictly: a document holding an object with a key given twice, or a bare NaN, Infinity or -Infinity
    constant, is refused.
    The offloaded payload file of a cryptainer is copied next to the target. Source files are never modified.
    The encrypted key structures of a cryptainer are kept as they are, in their own key ciphertext format.

    A finished flightbox file, whose loading reports no problem, is unpacked into a cryptainer document and its
    payload file (by default <basename>.crypt.cbor and <basename>.crypt.cbor.payload). A valid finished cryptainer,
    with its ciphertext inline or in its payload file, is packed into a flightbox file when the target has a
    .flightbox extension.

    Existing target files are not overwritten, unless --force is used.
    """
    target_format = None  # Derived from the source format when no target is given
    if target is not None:
        if get_recognized_extension(target.name) == FLIGHTBOX_FILE_EXTENSION:
            target_format = FLIGHTBOX_FILE_FORMAT
        else:
            target_format = _get_written_document_format_from_filename(target)
        if not target_format:
            raise click.UsageError("Target file '%s' must have a .json, .cbor or .flightbox extension" % target)
        target = _get_nfc_output_path(target)  # Directory part kept as given
        target = target.with_name(normalize_recognized_extension(target.name))  # E.g. "OTHER.CBOR" -> "OTHER.cbor"

    try:
        is_flightbox_source = _is_flightbox_file(source)
    except OSError as exc:
        raise click.ClickException("Couldn't read document file '%s': %s" % (source, exc))
    if is_flightbox_source:
        if target_format == FLIGHTBOX_FILE_FORMAT:
            raise click.ClickException("Flightbox file '%s' can't be packed: %s" % (source, _PACKING_REFUSAL))
        return _unpack_flightbox_file(source, target=target, target_format=target_format, force=force)

    try:
        source_bytes = source.read_bytes()
        source_format = detect_document_format(source_bytes, filename=source.name)
    except (OSError, DocumentFormatError) as exc:
        raise click.ClickException("Couldn't read document file '%s': %s" % (source, exc))

    if target is None:
        target_format = _get_opposite_document_format(source_format)
        target = _derive_converted_document_path(source, target_format=target_format)

    source_payload = _get_offloaded_file_path(source)
    for forbidden_path in (source, source_payload):
        if _is_same_existing_file(target, forbidden_path):
            raise click.UsageError("Target file '%s' is the same file as '%s'" % (target, forbidden_path))

    try:
        document = load_from_document_bytes(source_bytes, format=source_format, strict_json=True)
    except _DOCUMENT_LOADING_ERRORS as exc:  # Malformed Extended JSON or WA-CBOR
        raise click.ClickException("Couldn't load document file '%s': %s" % (source, exc))

    if target_format == FLIGHTBOX_FILE_FORMAT:
        return _pack_into_flightbox_file(source, source_payload, document, target=target, force=force)

    target_paths = [target]
    target_payload = None
    if isinstance(document, dict) and document.get("payload_ciphertext_struct") == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER:
        if not source_payload.is_file():
            raise click.ClickException("Offloaded payload file '%s' of the document is missing" % source_payload)
        target_payload = _get_offloaded_file_path(target)
        for forbidden_path in (source, source_payload):
            if _is_same_existing_file(target_payload, forbidden_path):
                raise click.UsageError("Target file '%s' is the same file as '%s'" % (target_payload, forbidden_path))
        target_paths.insert(0, target_payload)

    _ensure_paths_not_existing(target_paths, force=force)  # Before any conversion or write

    try:
        target_bytes = convert_document_tree_to_bytes(document, target_format=target_format)  # Fully in memory
    except WaCborError as exc:  # Unsupported value, in either format
        raise click.ClickException("Couldn't convert document file '%s': %s" % (source, exc))

    def _copy_payload(output_stream):
        with open(source_payload, "rb") as input_stream:
            shutil.copyfileobj(input_stream, output_stream)

    file_writers = []  # Payload first, so that a document never points to a missing payload
    if target_payload:
        file_writers.append((target_payload, _copy_payload))
    file_writers.append((target, lambda output_stream: output_stream.write(target_bytes)))

    _write_converted_files(file_writers, force=force)

    logger.info(
        "Document file '%s' successfully converted to %s file '%s'%s",
        source,
        "WA-CBOR" if target_format == DocumentFormat.CBOR else "Extended JSON",
        target,
        " (with payload file '%s')" % target_payload if target_payload else "",
    )


def main(prog_name=None):
    """Launch Flightbox CLI"""
    wacryptolib_cli(prog_name=prog_name)


if __debug__:
    for k, v in globals().copy().items():
        if isinstance(v, BaseCommand):
            assert v.__doc__, "%s has no dosctring" % k
