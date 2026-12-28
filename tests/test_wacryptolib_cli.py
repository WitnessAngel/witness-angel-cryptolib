# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import copy
import io
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest import mock
from uuid import UUID

import click
import pytest
from click.testing import CliRunner

import wacryptolib
from _test_mockups import oneshot_command_line, random_bool, get_longrun_command_line
from test_wacryptolib_cryptainer import SIMPLE_CRYPTOCONF, SIMPLE_CRYPTOCONF_NO_SIGNING
from wacryptolib.authenticator import initialize_authenticator
from wacryptolib.cli import wacryptolib_cli as cli, _short_format_datetime, _ensure_paths_not_existing
from wacryptolib.cryptainer import (
    DUMMY_KEYSTORE_POOL,
    LOCAL_KEYFACTORY_TRUSTEE_MARKER,
    SHARED_SECRET_ALGO_MARKER,
    CryptainerEncryptionPipeline,
    CryptainerStorage,
    DecryptionErrorCriticity,
    DecryptionErrorType,
    OperationReport,
    UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE,
    check_cryptoconf_sanity,
)
from wacryptolib import operations
from wacryptolib.exceptions import KeystoreDoesNotExist, ValidationError
from wacryptolib.keygen import generate_keypair
from wacryptolib.keystore import (
    FilesystemKeystore,
    FilesystemKeystorePool,
    generate_keypair_for_storage,
    _get_keystore_metadata_file_path,
    load_keystore_metadata,
)
from wacryptolib.utilities import (
    dump_to_json_file,
    get_utc_now_date,
    load_from_json_str,
    load_from_json_bytes,
    convert_to_extjson,
    DocumentFormat,
    convert_document_tree_to_bytes,
    dump_to_json_str,
    dump_to_cbor_bytes,
    load_from_cbor_bytes,
    load_from_document_file,
)

FAKE_GATEWAY_URL = "https://gateway.example.com/jsonrpc/"  # Never contacted: JSON-RPC calls are mocked
FAKE_GATEWAY_KEYSTORE_UID = "0f0c0988-80c1-9362-11c1-b06909a3a53c"  # Authenticator of ¤aaa, served by the mock
FAKE_GATEWAY_KEYCHAIN_UID = UUID("0f0c0989-1111-a226-c471-99cbb2d203c3")


def _build_fake_gateway_get_public_authenticator():
    """Return a replacement for the remote `get_public_authenticator()` method, avoiding any network access."""
    public_authenticator = dict(
        keystore_owner="¤aaa",
        keystore_uid=UUID(FAKE_GATEWAY_KEYSTORE_UID),
        keystore_creation_datetime=get_utc_now_date(),
        public_keys=[
            dict(
                keychain_uid=FAKE_GATEWAY_KEYCHAIN_UID,
                key_algo="RSA_OAEP",
                key_value=generate_keypair(key_algo="RSA_OAEP", serialize=True)["public_key"],
            )
        ],
    )

    def get_public_authenticator(self, keystore_uid):
        if keystore_uid != public_authenticator["keystore_uid"]:
            raise KeystoreDoesNotExist("Keystore %s does not exist in database" % keystore_uid)
        return copy.deepcopy(public_authenticator)

    return get_public_authenticator

# For when runner.invoke() is not sufficient
FLIGHTBOX_CLI_INVOCATION_ARGS = [sys.executable, "-m", "wacryptolib"]


def _get_cli_runner():
    return CliRunner()


def test_cli_authenticator_view_without_passphrase_hint(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    authenticator_path = tmp_path / "authenticator"
    keystore_metadata = initialize_authenticator(
        authenticator_path, keystore_owner="Jane", keystore_passphrase_hint="somehint"
    )
    generate_keypair_for_storage(key_algo="RSA_OAEP", keystore=FilesystemKeystore(authenticator_path), passphrase=None)

    # Importing it into the pool strips the passphrase hint (and secret) of its copy
    result = runner.invoke(
        cli, base_args + ["foreign-keystore", "import", "--from-path", str(authenticator_path)], catch_exceptions=False
    )
    assert result.exit_code == 0
    imported_keystore_path = keystore_pool_path / "foreign_keystores" / ("keystore_%s" % keystore_metadata["keystore_uid"])
    assert "keystore_passphrase_hint" not in load_keystore_metadata(imported_keystore_path)

    # The genuine 0.11 corpus keystores were imported this way too
    legacy_keystore_path = tmp_path / "legacy_keystore"
    shutil.copytree(
        pathlib.Path(__file__).parent.parent.joinpath(
            "compatibility",
            "keystores",
            "2023_v0.11_genuine",
            "legacy_pool",
            "foreign_keystores",
            "keystore_a11ce000-0000-4000-8000-000000000001",
        ),
        legacy_keystore_path,
    )

    for keystore_path, expected_hint, expected_owner in [
        (authenticator_path, "somehint", "Jane"),  # Authenticators always have a hint
        (imported_keystore_path, None, "Jane"),
        (legacy_keystore_path, None, "compat-alice"),
    ]:
        result = runner.invoke(
            cli, ["authenticator", "view", str(keystore_path), "--format", "json"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        authenticator_data = load_from_json_str(result.stdout)
        assert authenticator_data["keystore_passphrase_hint"] == expected_hint  # Always output, even if None
        assert authenticator_data["keystore_owner"] == expected_owner
        assert len(authenticator_data["keypair_identifiers"]) == 1

        result = runner.invoke(cli, ["authenticator", "view", str(keystore_path)], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "keystore_passphrase_hint" in result.stdout
        assert expected_owner in result.stdout


def _get_cli_base_args_for_folder_isolation(tmp_path):
    keystore_pool_path = tmp_path / "keystore-pool"
    keystore_pool_path.mkdir()

    cryptainer_storage = tmp_path / "cryptainer-storage"
    cryptainer_storage.mkdir()

    base_args = ["-k", str(keystore_pool_path), "-c", str(cryptainer_storage)]

    return base_args, keystore_pool_path, cryptainer_storage


def test_cli_help_texts():
    runner = _get_cli_runner()

    result = runner.invoke(cli, ["-h"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "Usage:" in result.stdout

    result = runner.invoke(cli, ["encrypt", "-h"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "into a secure container" in result.stdout

    result = runner.invoke(cli, ["cryptoconf", "-h"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "validate" in result.stdout

    result = runner.invoke(cli, ["foreign-keystore", "-h"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "list" in result.stdout

    result = runner.invoke(cli, ["cryptainer", "-h"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "summarize" in result.stdout


def _iter_cli_commands(command, path=()):
    yield path, command
    for name, subcommand in getattr(command, "commands", {}).items():
        yield from _iter_cli_commands(subcommand, path + (name,))


def test_cli_has_no_ambiguous_f_short_option():
    commands = list(_iter_cli_commands(cli))
    assert len(commands) > 20, commands  # Sanity check of the tree walking, chained subcommands included

    force_command_paths = set()
    for path, command in commands:
        for param in command.params:
            assert "-f" not in param.opts + param.secondary_opts, (path, param.name)
            if param.name == "force":
                assert param.opts == ["--force"] and not param.secondary_opts, (path, param.opts)
                force_command_paths.add(path)
    assert force_command_paths == {
        ("encrypt",),
        ("cryptainer", "decrypt"),
        ("cryptoconf", "generate-simple"),
        ("convert-format",),
    }


def test_cli_format_option_is_long_only(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    result = runner.invoke(cli, base_args + ["cryptainer", "list", "-f", "json"])
    assert result.exit_code == 2
    assert "No such option" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "list", "--format", "json"])
    assert result.exit_code == 0, result.stderr
    assert load_from_json_str(result.stdout) == []

    # The --help of each command tells a display format from a file format
    result = runner.invoke(cli, ["cryptainer", "list", "--help"], catch_exceptions=False)
    assert "--format [plain|json] Display format of the output" in " ".join(result.stdout.split())
    result = runner.invoke(cli, ["encrypt", "--help"], catch_exceptions=False)
    assert "--format [json|cbor|flightbox] File format of the cryptainer" in " ".join(result.stdout.split())


def test_ensure_paths_not_existing(tmp_path):
    existing_file = tmp_path / "existing.txt"
    existing_file.write_text("hello")
    missing_file = tmp_path / "missing.txt"

    for force in (False, True):
        _ensure_paths_not_existing([missing_file, "-", pathlib.Path("-")], force=force)  # No error

        with pytest.raises(click.UsageError, match="is a directory"):
            _ensure_paths_not_existing([missing_file, tmp_path], force=force)

    _ensure_paths_not_existing([existing_file], force=True)
    with pytest.raises(click.UsageError, match=r"existing\.txt' already exists, use --force"):
        _ensure_paths_not_existing([missing_file, existing_file], force=False)
    assert existing_file.read_text() == "hello"

    dangling_symlink = tmp_path / "dangling_symlink"
    try:
        dangling_symlink.symlink_to(tmp_path / "nonexistent_target")
    except OSError:  # E.g. missing privileges on Windows
        pass
    else:
        _ensure_paths_not_existing([dangling_symlink], force=True)
        with pytest.raises(click.UsageError, match="already exists"):
            _ensure_paths_not_existing([dangling_symlink], force=False)


def test_cli_authenticator_management(tmp_path):
    authenticator_path = tmp_path / "myauthenticator"
    authenticator_subpath = authenticator_path / "mysubauthenticator"
    passphrase = "somepassphrase"

    runner = _get_cli_runner()

    result = runner.invoke(
        cli, ["authenticator", "create", str(tmp_path), "--owner", "Donald", "--passphrase-hint", "somehint"]
    )
    assert result.exit_code == 2
    assert "Target directory" in result.stderr
    assert "must not exist yet" in result.stderr

    result = runner.invoke(
        cli,
        ["authenticator", "create", str(authenticator_subpath), "--owner", "Donald", "--passphrase-hint", "somehint"],
    )
    assert result.exit_code == 2
    assert "Parent directory" in result.stderr
    assert "must already exist" in result.stderr

    result = runner.invoke(
        cli,
        [
            "authenticator",
            "create",
            str(authenticator_path),
            "--owner",
            "Donald",
            "--passphrase-hint",
            "somehint",
            "--keypair-count",
            "0",
        ],
    )
    assert result.exit_code == 2
    assert "At least 1 keypair must be created" in result.stderr

    for empty_hint in ["", "  "]:  # Authenticators must have a passphrase hint, checked before any passphrase prompt
        result = runner.invoke(
            cli, ["authenticator", "create", str(authenticator_path), "--owner", "Donald", "--passphrase-hint", empty_hint]
        )
        assert result.exit_code == 2
        assert "A non-empty passphrase hint must be provided" in result.stderr
        assert not authenticator_path.exists()

    for blank_passphrase in ["  ", "\t"]:  # Refused cleanly, without printing it in an AssertionError
        result = runner.invoke(
            cli,
            ["authenticator", "create", str(authenticator_path), "--owner", "Donald", "--passphrase-hint", "somehint"],
            env=dict(WA_PASSPHRASE=blank_passphrase),
        )
        assert result.exit_code == 2
        assert "The passphrase must not be empty, nor only made of whitespace" in result.stderr
        assert not authenticator_path.exists()

    result = runner.invoke(cli, ["authenticator", "delete", str(tmp_path)])
    assert result.exit_code == 1
    assert "not an initialized authenticator" in result.stderr

    booleans = [True, False]
    random.shuffle(booleans)

    for use_env_var_for_passphrase in booleans:
        assert not authenticator_path.exists()

        if use_env_var_for_passphrase:
            env = dict(WA_PASSPHRASE=passphrase, **os.environ)  # E.g. for PYTHONPATH etc.
            input = None
        else:
            env = None
            input = passphrase

        result = runner.invoke(
            cli,
            [
                "authenticator",
                "create",
                str(authenticator_path),
                "--owner",
                "Donald",
                "--passphrase-hint",
                "somehint",
                "--keypair-count",
                "1",
            ],
            env=env,
            input=input,
        )  # Passphrase needed, else this freezes
        assert result.exit_code == 0
        assert authenticator_path.is_dir()

        result = runner.invoke(cli, ["authenticator", "validate", str(authenticator_path)], env=env, input=input)
        assert result.exit_code == 0
        assert "no integrity errors found" in result.stderr

        result = runner.invoke(cli, ["authenticator", "view", str(authenticator_path), "--format", "json"])
        assert result.exit_code == 0
        authenticator_data = load_from_json_str(result.stdout)  # Test loading of output
        assert len(authenticator_data) == 5
        assert authenticator_data["keystore_uid"]
        assert authenticator_data["keystore_owner"] == "Donald"
        assert authenticator_data["keystore_passphrase_hint"] == "somehint"
        assert authenticator_data["keystore_creation_datetime"] <= get_utc_now_date()
        assert len(authenticator_data["keypair_identifiers"]) == 1
        keypair = authenticator_data["keypair_identifiers"][0]
        assert set(keypair) == set(["keychain_uid", "key_algo", "private_key_present"])
        assert isinstance(keypair["keychain_uid"], UUID), keypair
        assert keypair["key_algo"] == "RSA_OAEP"

        result = runner.invoke(cli, ["authenticator", "view", str(authenticator_path)])  # PLAIN format
        assert str(authenticator_data["keystore_uid"]) in result.stdout
        assert "Donald" in result.stdout
        assert "somehint" in result.stdout
        assert _short_format_datetime(authenticator_data["keystore_creation_datetime"]) in result.stdout
        assert keypair["key_algo"] in result.stdout
        assert str(keypair["keychain_uid"]) in result.stdout

        result = runner.invoke(cli, ["authenticator", "delete", str(authenticator_path)])
        assert result.exit_code == 0
        assert not authenticator_path.exists()


def test_cli_authenticator_validation_errors(tmp_path):
    authenticator_path = tmp_path / "myauthenticator"
    runner = _get_cli_runner()
    passphrase = "my pâssphraze"

    result = runner.invoke(
        cli,
        [
            "authenticator",
            "create",
            str(authenticator_path),
            "--owner",
            "Donald",
            "--passphrase-hint",
            "somehint",
            "--keypair-count",
            "1",
        ],
        input=passphrase,
    )  # Passphrase needed, else this freezes
    assert result.exit_code == 0
    assert authenticator_path.is_dir()

    def do_validate(pwd):
        return runner.invoke(cli, ["authenticator", "validate", str(authenticator_path)], input=pwd)

    result = do_validate(passphrase)
    assert result.exit_code == 0
    assert "Keypair count: 1" in result.stdout  # Prevent regression on this count

    result = do_validate("badpassphrase")
    assert result.exit_code == 1
    assert "Undecodable private keys" in result.stdout

    private_key_path = next(authenticator_path.glob("*_private_key.pem"))
    private_key_path.unlink()
    result = do_validate(passphrase)
    assert result.exit_code == 1
    assert "Missing private keys" in result.stdout

    for public_key in authenticator_path.glob("*_public_key.pem"):
        public_key.unlink()
    result = do_validate(passphrase)
    assert result.exit_code == 1
    assert "No keypairs found" in result.stdout

    metadata_file = _get_keystore_metadata_file_path(authenticator_path)
    metadata_file.unlink()
    result = do_validate(passphrase)
    assert result.exit_code == 1
    assert "Authenticator metadata couldn't be loaded" in result.stdout


def test_cli_encryption_and_decryption_via_pipe(tmp_path):  # UNFINISHED
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()  # Only used for isolated dir, here...

    with runner.isolated_filesystem() as tempdir, ThreadPoolExecutor(max_workers=1) as executor:
        print("TEMPORARY TEST DIRECTORY:", tempdir)

        # Test specific CLI constraints when using STDIN PIPE
        feeder = subprocess.Popen(oneshot_command_line, stdout=subprocess.PIPE)
        _encryption_args = ["encrypt", "-"] + (["--bundle"] if random_bool() else [])
        consumer_process_completed = subprocess.run(
            FLIGHTBOX_CLI_INVOCATION_ARGS + base_args + _encryption_args, stdin=feeder.stdout, stderr=subprocess.PIPE
        )
        assert consumer_process_completed.returncode == 2, consumer_process_completed.stderr
        assert b"Ouput basename must be provided when input file is STDIN" in consumer_process_completed.stderr

        for idx in range(2):  # Test both bundled (so all-at-once) and unbundled (so streamable) encryptions
            must_bundle = bool(idx)

            # First we test NORMAL execution of a short encryption pipeline

            feeder = subprocess.Popen(oneshot_command_line, stdout=subprocess.PIPE)
            _encryption_args = ["encrypt", "-", "-o", "my_piped_oneshot_cryptainer%d.crypt" % idx] + (
                ["--bundle"] if must_bundle else []
            )
            consumer_process_completed = subprocess.run(
                FLIGHTBOX_CLI_INVOCATION_ARGS + base_args + _encryption_args,
                stdin=feeder.stdout,
                stderr=subprocess.PIPE,
            )
            assert consumer_process_completed.returncode == 0, consumer_process_completed.stderr
            assert b"successfully encrypted" in consumer_process_completed.stderr
            assert cryptainer_storage.joinpath("my_piped_oneshot_cryptainer%d.crypt.json" % idx).is_file()
            assert (
                cryptainer_storage.joinpath("my_piped_oneshot_cryptainer%d.crypt.json.payload" % idx).is_file()
                != must_bundle
            )

            _decryption_args = ["cryptainer", "decrypt", "my_piped_oneshot_cryptainer%d.crypt.json" % idx]
            consumer_process_completed = subprocess.run(
                FLIGHTBOX_CLI_INVOCATION_ARGS + base_args + _decryption_args, stderr=subprocess.PIPE
            )
            assert consumer_process_completed.returncode == 0, consumer_process_completed.stderr
            assert b"successfully finished" in consumer_process_completed.stderr
            result_file = pathlib.Path("./my_piped_oneshot_cryptainer%d" % idx)
            assert result_file.is_file()
            result_data = result_file.read_bytes()
            assert (
                result_data.strip() == b"This is some test data output and then I quit immediately!"
            )  # Beware of newlines

            # Then we test ABNORMAL execution of a long, INTERRUPTED, encryption pipeline

            feeder = subprocess.Popen(
                get_longrun_command_line("encryption_and_decryption_via_pipe"), stdout=subprocess.PIPE
            )

            def _interrupt_feeder_soon():
                time.sleep(6)  # Let it some time to launch and output things
                feeder.kill()  # Brutal termination

            executor.submit(_interrupt_feeder_soon)

            _encryption_args = ["encrypt", "-", "-o", "my_piped_longrun_cryptainer%d.crypt" % idx] + (
                ["--bundle"] if must_bundle else []
            )
            consumer_process_completed = subprocess.run(
                FLIGHTBOX_CLI_INVOCATION_ARGS + base_args + _encryption_args,
                stdin=feeder.stdout,
                stderr=subprocess.PIPE,
            )
            assert consumer_process_completed.returncode == 0, consumer_process_completed.stderr
            assert b"successfully encrypted" in consumer_process_completed.stderr
            assert cryptainer_storage.joinpath("my_piped_longrun_cryptainer%d.crypt.json" % idx).is_file()
            assert (
                cryptainer_storage.joinpath("my_piped_longrun_cryptainer%d.crypt.json.payload" % idx).is_file()
                != must_bundle
            )

            _decryption_args = ["cryptainer", "decrypt", "my_piped_longrun_cryptainer%d.crypt.json" % idx]
            consumer_process_completed = subprocess.run(
                FLIGHTBOX_CLI_INVOCATION_ARGS + base_args + _decryption_args, stderr=subprocess.PIPE
            )
            print("STDERR FROM DECRYPTION:")
            print(consumer_process_completed.stderr.decode("utf8", "ignore"))
            assert consumer_process_completed.returncode == 0
            assert b"successfully finished" in consumer_process_completed.stderr
            result_file = pathlib.Path("./my_piped_longrun_cryptainer%d" % idx)
            assert result_file.is_file()
            result_data = result_file.read_bytes()
            result_data = result_data.splitlines()
            assert len(result_data) > 6, result_data
            assert set(result_data) == {
                b"This is some test data output [encryption_and_decryption_via_pipe]!"
            }  # No TRUNCATED line!


def test_cli_encryption_and_decryption_with_default_cryptoconf(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)

    runner = _get_cli_runner()

    data_file = "test_file.txt"
    data_sample = "Héllô\nguÿs"

    with runner.isolated_filesystem() as tempdir:
        print("TEMPORARY TEST DIRECTORY:", tempdir)

        with open(data_file, "w") as output_file:
            output_file.write(data_sample)

        result = runner.invoke(cli, base_args + ["encrypt", data_file, "--bundle"], catch_exceptions=False)
        assert result.exit_code == 0
        assert "successfully encrypted" in result.stderr
        assert cryptainer_storage.joinpath(data_file + ".crypt.json").is_file()
        assert not cryptainer_storage.joinpath(data_file + ".crypt.json.payload").is_file()  # NOT OFFLOADED in this case

        result = runner.invoke(cli, base_args + ["encrypt", data_file, "-o", "stuff.dat"], catch_exceptions=False)
        print("TEST-STDERR1:", result.stderr)
        assert result.exit_code == 0
        assert "successfully encrypted" in result.stderr
        assert not os.path.exists("./stuff.dat")  # This is NOT a full target filepath
        assert cryptainer_storage.joinpath("stuff.dat.crypt.json").is_file()
        assert cryptainer_storage.joinpath("stuff.dat.crypt.json.payload").is_file()  # OFFLOADED in this case

        result = runner.invoke(
            cli, base_args + ["encrypt", data_file, "-o", "folder/stuff.dat"], catch_exceptions=False
        )
        print("TEST-STDERR2:", result.stderr)
        assert result.exit_code == 2
        assert "basename must be a file name, without path separators" in result.stderr

        with open(cryptainer_storage.joinpath("stuff.dat.crypt.json"), "r") as input_file:
            data = input_file.read()
            assert "CHACHA20_POLY1305" in data  # Authenticated payload cipher of the default cryptoconf
            assert "AES_CBC" not in data

        os.remove(data_file)  # CLEANUP of original data file
        assert not os.path.exists(data_file)
        assert not cryptainer_storage.joinpath(
            data_file
        ).is_file()  # This will be the default output file for decryption

        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", data_file + ".crypt.json"], catch_exceptions=False
        )
        assert result.exit_code == 0
        assert os.path.exists(data_file)  # Created in CWD
        assert not cryptainer_storage.joinpath(data_file).is_file()  # Not created in CRYPTAINER STORAGE itself

        # Simulate weird suffix for cryptainer file (would cause problems with cryptainer listing, though)
        cryptainer_storage.joinpath("stuff.dat.crypt.json").rename(cryptainer_storage.joinpath("stuff.dat.fb"))
        cryptainer_storage.joinpath("stuff.dat.crypt.json.payload").rename(
            cryptainer_storage.joinpath("stuff.dat.fb.payload")
        )

        assert not os.path.exists("./stuff.dat.decrypted")
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "stuff.dat.fb"], catch_exceptions=False)
        assert result.exit_code == 0
        assert os.path.exists(
            "./stuff.dat.fb.decrypted"
        )  # Automatic extension, when no ".crypt" suffix in cryptainer name

        assert not os.path.exists("stuffs.txt")
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "stuff.dat.fb", "-o", "stuffs.txt"], catch_exceptions=False
        )
        assert result.exit_code == 0
        assert os.path.exists("stuffs.txt")

        for result_file in (data_file, "./stuff.dat.fb.decrypted", "stuffs.txt"):
            with open(result_file, "r") as input_file:
                data = input_file.read()
                assert data == data_sample

        empty_keystore_path = tmp_path.joinpath("subdir")
        empty_keystore_path.mkdir()
        result = runner.invoke(
            cli,
            [
                "-k",
                empty_keystore_path,
                "-c",
                str(cryptainer_storage),
                "cryptainer",
                "decrypt",
                "stuff.dat.fb",
                "-o",
                "mystuffs.txt",
            ],
        )
        assert result.exit_code == 1  # Decryption failed because keypair was regenerated
        assert "Decryption report:" in result.stderr
        assert "Error: Content could not be decrypted" in result.stderr  # Not a traceback
        assert not os.path.exists("mystuffs.txt")


def test_cli_encryption_and_summarize_with_custom_cryptoconf(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)

    runner = _get_cli_runner()

    data_file = "test_file.txt"
    data_sample = "Héllô\nguÿs"
    cryptoconf_file = "mycryptoconf.json"

    with runner.isolated_filesystem() as tempdir:
        print("TEMPORARY TEST DIRECTORY:", tempdir)

        with open(data_file, "w") as f:
            f.write(data_sample)

        with open(cryptoconf_file, "wb") as f:
            f.write(b"badcontent")

        result = runner.invoke(
            cli,
            base_args + ["cryptoconf", "summarize", cryptoconf_file],
        )
        assert result.exit_code == 2  # Wrong JSON content, as a clean usage error
        assert "Couldn't load document file 'mycryptoconf.json'" in result.stderr

        result = runner.invoke(
            cli,
            base_args + ["encrypt", data_file, "-o", "specialconf.crypt", "-c", cryptoconf_file],
        )
        assert result.exit_code == 2
        assert "Couldn't load document file 'mycryptoconf.json'" in result.stderr
        assert not os.path.exists("specialconf.crypt")

        simple_cryptoconf_tree = dict(
            payload_cipher_layers=[
                dict(
                    payload_cipher_algo="CHACHA20_POLY1305",
                    key_cipher_layers=[
                        dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                    ],
                    payload_ciphertext_signatures=[],
                )
            ]
        )
        check_cryptoconf_sanity(simple_cryptoconf_tree)

        dump_to_json_file(cryptoconf_file, simple_cryptoconf_tree)
        assert os.path.exists(cryptoconf_file)

        result = runner.invoke(cli, base_args + ["cryptoconf", "summarize", cryptoconf_file], catch_exceptions=False)
        assert result.exit_code == 0
        assert b"CHACHA20_POLY1305" in result.stdout_bytes
        assert b"RSA_OAEP" in result.stdout_bytes

        result = runner.invoke(
            cli,
            base_args + ["encrypt", data_file, "-o", "specialconf.crypt", "-c", cryptoconf_file],
            catch_exceptions=False,
        )
        print(">>>>>>", result.stderr)
        assert result.exit_code == 0
        assert cryptainer_storage.joinpath("specialconf.crypt.json").is_file()  # Premature suffix stripped
        assert not cryptainer_storage.joinpath("specialconf.crypt").exists()
        assert not cryptainer_storage.joinpath("specialconf.crypt.crypt.json").exists()

        data = cryptainer_storage.joinpath("specialconf.crypt.json").read_text()
        assert "CHACHA20_POLY1305" in data

        result = runner.invoke(
            cli,
            base_args + ["cryptainer", "summarize", "specialconf.crypt.json"],  # Works on CRYPTAINERS too
            catch_exceptions=False,
        )
        assert result.exit_code == 0
        assert b"CHACHA20_POLY1305" in result.stdout_bytes
        assert b"RSA_OAEP" in result.stdout_bytes

        result = runner.invoke(
            cli,
            base_args + ["cryptainer", "decrypt", "specialconf.crypt.json", "-o", "specialconf.crypt.decrypted"],
            catch_exceptions=False,
        )
        assert result.exit_code == 0
        assert os.path.exists("specialconf.crypt.decrypted")

        with open("specialconf.crypt.decrypted", "r") as input_file:
            data = input_file.read()
            assert data == data_sample


def test_cli_cryptoconf_generate_simple():
    runner = _get_cli_runner()

    def _load_and_validate_cryptoconf(_result):
        assert result.exit_code == 0, [_result.stdout, _result.stderr]
        _cryptoconf_str = _result.stdout.strip()
        _cryptoconf = load_from_json_str(_cryptoconf_str)
        check_cryptoconf_sanity(
            _cryptoconf
        )  # This is ALREADY supposed to happen in cryptoconf generation command of CLI
        return _cryptoconf

    # Simplest configuration
    command = """cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo aes_cbc add-key-cipher-layer
              --asym-cipher-algo RSA_OAEP --trustee-type authenticator --keystore-uid 0f2ee6c1-d91e-7593-1310-7036dc9b782e""".split()
    result = runner.invoke(cli, command)
    cryptoconf = _load_and_validate_cryptoconf(result)
    assert cryptoconf == {
        "payload_cipher_layers": [
            {
                "key_cipher_layers": [
                    {
                        "key_cipher_algo": "RSA_OAEP",
                        "key_cipher_trustee": {
                            "keystore_uid": UUID("0f2ee6c1-d91e-7593-1310-7036dc9b782e"),
                            "trustee_type": "authenticator",
                        },
                    }
                ],
                "payload_cipher_algo": "AES_CBC",
                "payload_ciphertext_signatures": [],
            }
        ]
    }

    # Simple configuration with hybrid key encryption
    command = """cryptoconf generate-simple --keychain-uid 123e4567-e89b-12d3-a456-426614174000 
                    add-payload-cipher-layer --sym-cipher-algo chacha20_poly1305 
                    add-key-cipher-layer 
                    --asym-cipher-algo RSA_OAEP --trustee-type local_keyfactory 
                    --sym-cipher-algo aes_eax --keychain-uid 6a3c8ac8-c26b-45fa-8810-6dd3157b97fa""".split()
    result = runner.invoke(cli, command)
    cryptoconf = _load_and_validate_cryptoconf(result)
    assert cryptoconf == {
        "keychain_uid": UUID("123e4567-e89b-12d3-a456-426614174000"),
        "payload_cipher_layers": [
            {
                "key_cipher_layers": [
                    {
                        "key_cipher_algo": "AES_EAX",
                        "key_cipher_layers": [
                            {
                                "key_cipher_algo": "RSA_OAEP",
                                "key_cipher_trustee": {"trustee_type": "local_keyfactory"},
                                "keychain_uid": UUID("6a3c8ac8-c26b-45fa-8810-6dd3157b97fa"),
                            }
                        ],
                    }
                ],
                "payload_cipher_algo": "CHACHA20_POLY1305",
                "payload_ciphertext_signatures": [],
            }
        ],
    }

    # Medium configuration with a shared secret
    command = """cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo aes_eax 
        add-key-shared-secret --threshold 1 
            add-key-shard --asym-cipher-algo RSA_OAEP --trustee-type authenticator 
                          --keystore-uid 0f2ee6c1-d91e-7593-1310-7036dc9b782e  --sym-cipher-algo aes_eax
            add-key-shard --asym-cipher-algo RSA_OAEP --trustee-type authenticator 
                          --keystore-uid af2ee6c1-d91e-7593-1310-7036dc9b782a --keychain-uid 6a3c8ac8-c26b-45fa-8810-6dd3157b97fd
        add-key-cipher-layer --asym-cipher-algo RSA_OAEP --trustee-type authenticator --keystore-uid 0f2ee6c1-d91e-7593-1310-7036dc9b783b """.split()
    result = runner.invoke(cli, command)
    cryptoconf = _load_and_validate_cryptoconf(result)
    # pprint(cryptoconf)
    assert cryptoconf == {
        "payload_cipher_layers": [
            {
                "key_cipher_layers": [
                    {
                        "key_cipher_algo": "[SHARED_SECRET]",
                        "key_shared_secret_shards": [
                            {
                                "key_cipher_layers": [
                                    {
                                        "key_cipher_algo": "AES_EAX",
                                        "key_cipher_layers": [
                                            {
                                                "key_cipher_algo": "RSA_OAEP",
                                                "key_cipher_trustee": {
                                                    "keystore_uid": UUID("0f2ee6c1-d91e-7593-1310-7036dc9b782e"),
                                                    "trustee_type": "authenticator",
                                                },
                                            }
                                        ],
                                    }
                                ]
                            },
                            {
                                "key_cipher_layers": [
                                    {
                                        "key_cipher_algo": "RSA_OAEP",
                                        "key_cipher_trustee": {
                                            "keystore_uid": UUID("af2ee6c1-d91e-7593-1310-7036dc9b782a"),
                                            "trustee_type": "authenticator",
                                        },
                                        "keychain_uid": UUID("6a3c8ac8-c26b-45fa-8810-6dd3157b97fd"),
                                    }
                                ]
                            },
                        ],
                        "key_shared_secret_threshold": 1,
                    },
                    {
                        "key_cipher_algo": "RSA_OAEP",
                        "key_cipher_trustee": {
                            "keystore_uid": UUID("0f2ee6c1-d91e-7593-1310-7036dc9b783b"),
                            "trustee_type": "authenticator",
                        },
                    },
                ],
                "payload_cipher_algo": "AES_EAX",
                "payload_ciphertext_signatures": [],
            }
        ]
    }

    # Output to a file instead of STDOUT
    with runner.isolated_filesystem():
        command = """cryptoconf generate-simple -o myconf.json add-payload-cipher-layer --sym-cipher-algo aes_cbc
                  add-key-cipher-layer --asym-cipher-algo RSA_OAEP --trustee-type local_keyfactory""".split()
        result = runner.invoke(cli, command)
        assert result.exit_code == 0, [result.stdout, result.stderr]
        assert not result.stdout.strip()
        with open("myconf.json") as f:
            cryptoconf = load_from_json_str(f.read())
        assert cryptoconf == {
            "payload_cipher_layers": [
                {
                    "key_cipher_layers": [
                        {"key_cipher_algo": "RSA_OAEP", "key_cipher_trustee": {"trustee_type": "local_keyfactory"}}
                    ],
                    "payload_cipher_algo": "AES_CBC",
                    "payload_ciphertext_signatures": [],
                }
            ]
        }

    wrong_commands = [
        # Missing payload encryption
        "cryptoconf generate-simple".split(),
        # Missing key encryption
        "cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo aes_cbc".split(),
        # Missing keystore-uid fro authenticator trustee
        "cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo chacha20_poly1305 "
        "add-key-cipher-layer --asym-cipher-algo RSA_OAEP --trustee-type authenticator ".split(),
        # Authenticators only have RSA_OAEP keys
        "cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo aes_cbc "
        "add-key-cipher-layer --asym-cipher-algo ECIES_X25519 --trustee-type authenticator "
        "--keystore-uid 0f2ee6c1-d91e-7593-1310-7036dc9b782e".split(),
        # Wrong threshold too small
        "cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo aes_cbc add-key-shared-secret --threshold 0 "
        "add-key-shard --asym-cipher-algo RSA_OAEP --trustee-type local_keyfactory".split(),
        # Wrong threshold too big
        "cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo aes_cbc add-key-shared-secret --threshold 2 "
        "add-key-shard --asym-cipher-algo RSA_OAEP --trustee-type local_keyfactory".split(),
        # Wrong place for 'add-key-shard'
        "cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo aes_cbc add-key-shard "
        "--asym-cipher-algo RSA_OAEP --trustee-type authenticator --keystore-uid 0f2ee6c1-d91e-7593-1310-7036dc9b782e  --sym-cipher-algo aes_eax".split(),
        # Wrong place for 'add-key-shard' again
        "cryptoconf generate-simple add-payload-cipher-layer --sym-cipher-algo aes_cbc add-key-shared-secret --threshold 1 "
        "add-key-shard --asym-cipher-algo RSA_OAEP --trustee-type authenticator --keystore-uid 0f2ee6c1-d91e-7593-1310-7036dc9b782e add-payload-cipher-layer "
        "--sym-cipher-algo aes_eax add-key-shard --asym-cipher-algo RSA_OAEP --trustee-type local_keyfactory",
    ]
    for wrong_command in wrong_commands:
        result = runner.invoke(cli, wrong_command)
        assert result.exit_code != 0, (result.exit_code, result.output)  # UsageError, not crash

    result = runner.invoke(cli, wrong_commands[3])  # Readable error, not a schema dump
    assert "Authenticator trustee only has RSA_OAEP keys for now" in result.output, result.output


def test_cli_cryptoconf_generate_simple_output_file(tmp_path):
    runner = _get_cli_runner()
    layers = """add-payload-cipher-layer --sym-cipher-algo aes_cbc
                add-key-cipher-layer --asym-cipher-algo RSA_OAEP --trustee-type local_keyfactory""".split()

    # Long option name, and the generated file is a valid cryptoconf
    output_file = tmp_path / "long.json"
    result = runner.invoke(cli, ["cryptoconf", "generate-simple", "--output-file", str(output_file)] + layers)
    assert result.exit_code == 0, [result.stdout, result.stderr]
    assert not result.stdout.strip()
    result = runner.invoke(cli, ["cryptoconf", "validate", str(output_file)])
    assert result.exit_code == 0, [result.stdout, result.stderr]

    # "-" explicitly means STDOUT, same content as the file
    result = runner.invoke(cli, ["cryptoconf", "generate-simple", "-o", "-"] + layers)
    assert result.exit_code == 0, [result.stdout, result.stderr]
    assert load_from_json_str(result.stdout) == load_from_json_str(output_file.read_text())

    # An invalid cryptoconf produces an error and no output file content
    wrong_output_file = tmp_path / "wrong.json"
    result = runner.invoke(cli, ["cryptoconf", "generate-simple", "-o", str(wrong_output_file)])
    assert result.exit_code != 0
    assert not wrong_output_file.exists() or not wrong_output_file.read_text()


def test_cli_cryptoconf_validate(tmp_path):
    cryptoconf_file = tmp_path / "good_cryptoconf.json"
    wrong_cryptoconf_file = tmp_path / "wrong_cryptoconf.json"

    simple_cryptoconf_tree = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=[
                    dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                ],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    check_cryptoconf_sanity(simple_cryptoconf_tree)
    dump_to_json_file(cryptoconf_file, simple_cryptoconf_tree)

    dump_to_json_file(wrong_cryptoconf_file, {})

    runner = _get_cli_runner()

    result = runner.invoke(cli, ["cryptoconf", "validate", "unexistingfile"])
    assert result.exit_code == 2
    assert "No such file or directory" in result.stderr

    result = runner.invoke(cli, ["cryptoconf", "validate", str(wrong_cryptoconf_file)])
    assert result.exit_code == 2
    assert "is invalid" in result.stderr
    assert "payload_cipher_layers" in result.stderr

    result = runner.invoke(cli, ["cryptoconf", "validate", str(cryptoconf_file)], catch_exceptions=False)
    assert result.exit_code == 0
    assert "is valid" in result.stderr


@pytest.mark.parametrize(
    "malformed_content",
    [
        b'{"payload_cipher_layers": [',  # Truncated (JSONDecodeError)
        b'{"x": "\xff"}',  # Not UTF-8 (UnicodeDecodeError)
        b'{"x": {"$uuid": "zz"}}',  # Bad UUID (ValueError)
        b'{"x": {"$binary": "AAAA"}}',  # Wrongly-typed wrapper (TypeError)
        b'{"x": {"$date": "2020-01-01T00:00:00"}}',  # Naive datetime (TypeError)
        b'{"x": {"$date": {"$numberLong": "99999999999999999"}}}',  # Out of range datetime (OverflowError)
        b'{"x": {"$numberDecimal": "abc"}}',  # Bad decimal (decimal.InvalidOperation)
        b"[" * 100000 + b"]" * 100000,  # Deep nesting (RecursionError)
    ],
    ids=["truncated", "not_utf8", "bad_uuid", "bad_binary", "naive_date", "huge_date", "bad_decimal", "deep"],
)
def test_cli_malformed_extended_json_documents_give_clean_errors(malformed_content, tmp_path):
    malformed_file = tmp_path / "malformed.json"
    malformed_file.write_bytes(malformed_content)
    runner = _get_cli_runner()

    for command in (["cryptoconf", "validate"], ["cryptoconf", "summarize"]):
        result = runner.invoke(cli, command + [str(malformed_file)], catch_exceptions=False)
        assert result.exit_code == 2, result.stderr
        assert "Couldn't load document file" in result.stderr and "malformed.json" in result.stderr

    result = runner.invoke(cli, ["convert-format", str(malformed_file)], catch_exceptions=False)
    assert result.exit_code == 1, result.stderr
    assert "Couldn't load document file" in result.stderr and "malformed.json" in result.stderr
    assert sorted(os.listdir(tmp_path)) == ["malformed.json"]


def test_cli_subprocess_invocation():
    src_dir = str(pathlib.Path(wacryptolib.__file__).resolve().parents[1])

    env = os.environ.copy()
    env["PYTHONPATH"] = env.get("PYTHONPATH", "") + os.pathsep + src_dir

    proc = subprocess.Popen(
        FLIGHTBOX_CLI_INVOCATION_ARGS + ["-h"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    stdout, stderr = proc.communicate(timeout=15)
    assert b"Options:" in stdout
    assert b"Commands:" in stdout
    assert b"CLI is using temp APP DIR PARENT" in stderr
    assert proc.returncode == 0


def test_cli_foreign_keystore_management(tmp_path):
    with mock.patch(
        "wacryptolib.jsonrpc_client.JsonRpcProxy.get_public_authenticator",
        new=_build_fake_gateway_get_public_authenticator(),
        create=True,
    ):
        _check_cli_foreign_keystore_management(tmp_path)


def _check_cli_foreign_keystore_management(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)

    authenticator_path = tmp_path / "authenticator"
    authenticator_path.mkdir()

    wrong_uuid_str = "676ff51f-1439-48d9-94f9-a6011357fd11"

    runner = _get_cli_runner()

    result = runner.invoke(
        cli, ["-v", "DEBUG", "foreign-keystore", "list"], catch_exceptions=False
    )  # No forced keystore pool here
    assert result.exit_code == 0
    assert "No keystore-pool directory provided, defaulting " in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "No foreign keystores found" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "import"])  # Must specify usb/gateway/...
    assert result.exit_code == 2
    assert "No source selected" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "import", "--from-usb"], catch_exceptions=False)
    assert result.exit_code == 0
    assert (
        "0 new authenticators imported, 0 updated, 0 skipped because corrupted" in result.stderr
    )  # DO NOT keep USB key in PC for now when running unit-tests, else this fails!

    result = runner.invoke(
        cli, base_args + ["foreign-keystore", "import", "--from-usb", "--include-private-keys"], catch_exceptions=False
    )
    assert result.exit_code == 0
    assert "0 new authenticators imported, 0 updated, 0 skipped because corrupted" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "No foreign keystores found" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "import", "--from-gateway", FAKE_GATEWAY_KEYSTORE_UID])
    assert result.exit_code == 2  # click.UsageError
    assert "No web gateway URL specified" in result.stderr

    result = runner.invoke(
        cli,
        base_args
        + [
            "--gateway-url",
            FAKE_GATEWAY_URL,  # Here --include-private-keys has no effect
            "foreign-keystore",
            "import",
            "--include-private-keys",
            "--from-gateway",
            FAKE_GATEWAY_KEYSTORE_UID,
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 0
    assert "Authenticator 0f0c0988-80c1-9362-11c1-b06909a3a53c (owner: ¤aaa) imported" in result.stderr

    result = runner.invoke(
        cli,
        base_args
        + [
            "--gateway-url",
            FAKE_GATEWAY_URL,
            "foreign-keystore",
            "import",
            "--from-gateway",
            FAKE_GATEWAY_KEYSTORE_UID,
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 0
    assert "Authenticator 0f0c0988-80c1-9362-11c1-b06909a3a53c (owner: ¤aaa) updated" in result.stderr

    result = runner.invoke(
        cli,
        base_args
        + [
            "--gateway-url",
            FAKE_GATEWAY_URL,
            "foreign-keystore",
            "import",
            "--from-gateway",
            "676ff51f-1439-48d9-94f9-xxx",
        ],
    )
    assert result.exit_code == 2
    assert "not a valid UUID." in result.stderr

    result = runner.invoke(
        cli,
        base_args + ["--gateway-url", FAKE_GATEWAY_URL, "foreign-keystore", "import", "--from-gateway", wrong_uuid_str],
    )
    assert result.exit_code == 1  # Other exception raised
    assert "does not exist in database" in str(result.exc_info[1])

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert " 0f0c0988-80c1-9362-11c1-b06909a3a53c " in result.stdout  # Table is displayed
    assert " ¤aaa " in result.stdout

    result = runner.invoke(
        cli, base_args + ["foreign-keystore", "view", FAKE_GATEWAY_KEYSTORE_UID], catch_exceptions=False
    )
    assert result.exit_code == 0
    assert " 0f0c0988-80c1-9362-11c1-b06909a3a53c " in result.stdout  # Table is displayed
    assert " ¤aaa " in result.stdout
    assert " RSA_OAEP 0f0c0989-1111-a226-c471-99cbb2d203c3 " in result.stdout  # Keypairs are listed

    result = runner.invoke(cli, base_args + ["foreign-keystore", "view", wrong_uuid_str])
    assert result.exit_code == 2
    assert "not found" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "import", "--from-gateway", FAKE_GATEWAY_KEYSTORE_UID])
    assert result.exit_code == 2
    assert "No web gateway URL specified" in result.stderr

    result = runner.invoke(
        cli, base_args + ["foreign-keystore", "delete", FAKE_GATEWAY_KEYSTORE_UID], catch_exceptions=False
    )
    assert result.exit_code == 0
    assert "successfully deleted" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "No foreign keystores found" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list", "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 0
    assert result.stdout == "[]\n"

    result = runner.invoke(cli, base_args + ["foreign-keystore", "import", "--from-path", authenticator_path])
    assert result.exit_code == 1
    assert "keystore_metadata.json does not exist" in str(result.exc_info[1])

    keystore_metadata = initialize_authenticator(
        authenticator_path, keystore_owner="myuserxyz", keystore_passphrase_hint="somestuffs"
    )
    new_keystore_uid = keystore_metadata["keystore_uid"]
    filesystem_keystore = FilesystemKeystore(authenticator_path)
    keypairs_count = random.randint(1, 3)

    for i in range(keypairs_count):
        generate_keypair_for_storage(key_algo="RSA_OAEP", keystore=filesystem_keystore, passphrase=None)

    result = runner.invoke(
        cli, base_args + ["foreign-keystore", "import", "--from-path", authenticator_path], catch_exceptions=False
    )
    assert result.exit_code == 0
    assert "imported" in result.stderr
    assert "updated" not in result.stderr
    assert "without private keys" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert str(new_keystore_uid) in result.stdout
    assert " 0 " in result.stdout  # Private keys
    assert (" %d " % keypairs_count) in result.stdout  # Public keys

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list", "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 0
    assert str(new_keystore_uid) not in result.stdout  # Output uses ExtendedJson encoding
    # RELAXED format uses plain integers instead of {"$numberInt": "N"}
    assert (': %d' % keypairs_count) in result.stdout  # Plain integer in RELAXED format
    data_tree = load_from_json_str(result.stdout)  # Test loading of output
    assert isinstance(data_tree, list)
    assert len(data_tree) == 1
    assert data_tree[0]["keystore_owner"] == "myuserxyz"

    result = runner.invoke(
        cli,
        base_args + ["foreign-keystore", "import", "--include-private-keys", "--from-path", authenticator_path],
        catch_exceptions=False,
    )
    assert result.exit_code == 0
    assert "imported" not in result.stderr
    assert "updated" in result.stderr
    assert "with private keys" in result.stderr

    result = runner.invoke(
        cli, base_args + ["foreign-keystore", "list", "--format", "plain"], catch_exceptions=False
    )  # Plain format is the default anyway
    assert result.exit_code == 0
    assert str(new_keystore_uid) in result.stdout
    assert " 0 " not in result.stdout
    assert result.stdout.count(" %d " % keypairs_count) == 2  # Public keys AND private keys

    result = runner.invoke(cli, base_args + ["foreign-keystore", "delete", wrong_uuid_str])
    assert result.exit_code == 2
    assert "Failed deletion" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert str(new_keystore_uid) in result.stdout
    assert " myuserxyz " in result.stdout

    result = runner.invoke(
        cli, base_args + ["foreign-keystore", "delete", str(new_keystore_uid)], catch_exceptions=False
    )
    assert result.exit_code == 0
    assert "successfully deleted" in result.stderr

    result = runner.invoke(cli, base_args + ["foreign-keystore", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "No foreign keystores found" in result.stderr


def test_cli_cryptainer_storage_list_delete_and_purge(tmp_path):
    cryptainer_storage_path = tmp_path

    cryptainer_storage = CryptainerStorage(cryptainer_storage_path, keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF)
    cryptainer_storage_bundled = CryptainerStorage(
        cryptainer_storage_path, keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, offload_payload_ciphertext=False
    )

    base_args = ["--cryptainer-storage", str(cryptainer_storage_path)]

    runner = _get_cli_runner()

    result = runner.invoke(
        cli, ["-v", "DEBUG", "cryptainer", "list"], catch_exceptions=False
    )  # No forced cryptainer storage here
    assert result.exit_code == 0
    assert "No cryptainer-storage directory provided, defaulting" in result.stderr

    result = runner.invoke(
        cli, base_args + ["cryptainer", "list", "--format", "plain"], catch_exceptions=False
    )  # Default format
    assert result.exit_code == 0
    assert "No cryptainers found" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "list", "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 0
    assert result.stdout == "[]\n"

    result = runner.invoke(cli, base_args + ["cryptainer", "delete", "badname.crypt"])
    assert result.exit_code == 2
    assert "Invalid cryptainer name" in result.stderr

    cryptainer_storage.enqueue_file_for_encryption("myfilename", payload=b"xyz", cryptainer_metadata=None)
    cryptainer_storage.wait_for_idle_state()

    result = runner.invoke(cli, base_args + ["cryptainer", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "myfilename.crypt.json" in result.stdout

    result = runner.invoke(cli, base_args + ["cryptainer", "delete", "myfilename.crypt.json"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "successfully deleted" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "No cryptainers found" in result.stderr

    recent_date_str = (get_utc_now_date() - timedelta(days=100)).strftime("%Y%m%d")
    first_cryptainer_name_base = "%s_152428_rtsp_camera_cryptainer.mp4" % recent_date_str
    cryptainer_storage.enqueue_file_for_encryption(first_cryptainer_name_base, payload=b"xyz", cryptainer_metadata=None)
    cryptainer_storage.enqueue_file_for_encryption(
        "20420221_152428_rtsp_camera_cryptainer.mp4", payload=b"xyz" * 1024**2, cryptainer_metadata=None
    )
    cryptainer_storage_bundled.enqueue_file_for_encryption(
        "20430221_152428_rtsp_camera_cryptainer.mp4", payload=b"xyz", cryptainer_metadata=None
    )

    cryptainer_storage.wait_for_idle_state()
    cryptainer_storage_bundled.wait_for_idle_state()

    result = runner.invoke(cli, base_args + ["cryptainer", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert " 20420221_152428_rtsp_camera_cryptainer.mp4.crypt.json " in result.stdout
    assert " X " in result.stdout  # For "is offloaded" column

    result = runner.invoke(cli, base_args + ["cryptainer", "list", "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 0
    assert '"20420221_152428_rtsp_camera_cryptainer.mp4.crypt.json"' in result.stdout
    data_tree = load_from_json_str(result.stdout)  # Test loading of output
    assert isinstance(data_tree, list)
    assert len(data_tree) == 3
    assert data_tree[0]["name"] == first_cryptainer_name_base + ".crypt.json"

    result = runner.invoke(cli, base_args + ["cryptainer", "purge"])  # Missing purge parameters
    assert result.exit_code == 2
    assert "no criterion was provided" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "purge", "--max-age", "101"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "Cryptainers successfully deleted: 0" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "purge", "--max-age", "99"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "Cryptainers successfully deleted: 1" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "purge", "--max-quota", "4"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "Cryptainers successfully deleted: 0" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "purge", "--max-quota", "3"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "Cryptainers successfully deleted: 1" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "purge", "--max-count", "1"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "Cryptainers successfully deleted: 0" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert " 20430221_152428_rtsp_camera_cryptainer.mp4.crypt.json " in result.stdout

    for negative_option in ("--max-age", "--max-count", "--max-quota"):
        result = runner.invoke(cli, base_args + ["cryptainer", "purge", negative_option, "-1"])
        assert result.exit_code == 2  # Usage error, not an AssertionError
        assert "Invalid value" in result.stderr

    # A zero quota is a quota, which was taken as no criterion at all
    result = runner.invoke(cli, base_args + ["cryptainer", "purge", "--max-quota", "0"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "Cryptainers successfully deleted: 1" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "purge", "--max-count", "0"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "Cryptainers successfully deleted: 0" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "list"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "No cryptainers found" in result.stderr


def test_cli_cryptainer_validate(tmp_path):
    cryptainer_storage_path = tmp_path

    (cryptainer_storage_path / "badcryptainer.crypt").write_bytes(b"{}")

    cryptainer_storage = CryptainerStorage(cryptainer_storage_path, keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF)
    cryptainer_storage.encrypt_file("goodfile", payload=b"ABCD", cryptainer_metadata=None)
    assert tmp_path.joinpath("goodfile.crypt.json").is_file()

    runner = _get_cli_runner()

    base_args = ["--cryptainer-storage", str(cryptainer_storage_path)]

    result = runner.invoke(cli, base_args + ["cryptainer", "validate", "unexistingfile"])
    assert result.exit_code == 1  # A missing cryptainer is reported without a traceback
    assert isinstance(result.exception, SystemExit), result.exc_info
    assert "Couldn't load cryptainer 'unexistingfile'" in result.stderr

    result = runner.invoke(cli, base_args + ["cryptainer", "validate", "goodfile.crypt.json"], catch_exceptions=False)
    assert result.exit_code == 0
    assert "is valid" in result.stderr

    result = runner.invoke(
        cli, base_args + ["cryptainer", "validate", "goodfile.crypt.json.payload"]
    )  # Exists but is not a proper cryptainer!
    # Random ciphertext is neither Extended JSON nor WA-CBOR, and depending on its first byte, it gives a
    # DocumentFormatError, a WaCborDecodingError, or a JSON parsing error (e.g. UnicodeDecodeError), all reported
    assert result.exit_code == 2
    assert "Cryptainer file 'goodfile.crypt.json.payload' is invalid" in result.stderr
    assert isinstance(result.exception, SystemExit), result.exc_info

    result = runner.invoke(cli, base_args + ["cryptainer", "validate", "badcryptainer.crypt"])
    assert result.exit_code == 2
    assert "is invalid" in result.stderr


def test_cli_default_app_root_creation():
    std_env = os.environ.copy()
    del std_env["_WA_RANDOMIZE_CLI_APP_DIR"]

    proc = subprocess.run(FLIGHTBOX_CLI_INVOCATION_ARGS + ["-h"], env=std_env)
    assert proc.returncode == 0

    assert os.path.exists(os.path.expanduser("~/.witnessangel/"))  # Auto-created on launch


def test_cli_decrypt_reports_and_errors(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem():
        # An empty payload is legal, and decrypts to an empty file
        _encrypt_sample_file_for_overwrite_tests(runner, base_args, "empty.dat", b"", ["--bundle"])
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "empty.dat.crypt.json", "-o", "empty.out"])
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("empty.out").read_bytes() == b""

        # Only problems are printed by default, the whole report with --full-report
        assert "Decryption report has no warnings nor errors" in result.stderr
        assert "INFORMATION" not in result.stdout
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "empty.dat.crypt.json", "-o", "-", "--full-report"]
        )
        assert result.exit_code == 0, result.stderr
        assert "INFORMATION" in result.stdout

        # Malformed or missing cryptainers give clean errors, not tracebacks
        cryptainer_path = cryptainer_storage / "empty.dat.crypt.json"
        cryptainer_bytes = cryptainer_path.read_bytes()
        for corrupted_bytes, expected_message in [
            (cryptainer_bytes[: len(cryptainer_bytes) // 2], "Couldn't decrypt cryptainer 'broken.crypt.json'"),
            (b'{"cryptainer_uid": 1}', "Couldn't decrypt cryptainer 'broken.crypt.json'"),
        ]:
            (cryptainer_storage / "broken.crypt.json").write_bytes(corrupted_bytes)
            result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "broken.crypt.json", "-o", "broken.out"])
            assert result.exit_code == 1, result.stderr
            assert expected_message in result.stderr
            assert result.exc_info[0] is SystemExit  # Handled
            assert not pathlib.Path("broken.out").exists()
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "missing.crypt.json", "-o", "missing.out"])
        assert result.exit_code == 1, result.stderr
        assert "Couldn't load cryptainer 'missing.crypt.json'" in result.stderr
        assert result.exc_info[0] is SystemExit

        # A tampered metadata (or a failed signature) makes decryption fail without output, unless --allow-errors
        _encrypt_sample_file_for_overwrite_tests(runner, base_args, "video.mp4", b"some video", ["--bundle"])
        cryptainer_path = cryptainer_storage / "video.mp4.crypt.json"
        cryptainer = json.loads(cryptainer_path.read_bytes())
        assert cryptainer["cryptainer_metadata"] is None
        cryptainer["cryptainer_metadata"] = {"place": "forged"}
        cryptainer_path.write_text(json.dumps(cryptainer))
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "video.mp4.crypt.json", "-o", "video.out"])
        assert result.exit_code == 1, result.stderr
        assert "METADATA_INTEGRITY_ERROR" in result.stdout
        assert "so the decrypted content was not written (use --allow-errors to write it anyway)" in result.stderr
        assert not pathlib.Path("video.out").exists()
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "video.mp4.crypt.json", "-o", "video.out", "--allow-errors"]
        )
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("video.out").read_bytes() == b"some video"

        # Passphrases are given, as common ones, from the options then from the WA_PASSPHRASE environment variable
        with mock.patch(
            "wacryptolib.cli.decrypt_payload_from_cryptainer", return_value=(b"abc", OperationReport())
        ) as decryption_mock:
            result = runner.invoke(
                cli,
                base_args
                + ["cryptainer", "decrypt", "empty.dat.crypt.json", "-o", "-", "--passphrase", "a b", "--passphrase", "c"],
                env=dict(WA_PASSPHRASE="from env"),
            )
        assert result.exit_code == 0, result.stderr
        assert decryption_mock.call_args.kwargs["passphrase_mapper"] == {None: ["a b", "c", "from env"]}

        # A failed signature makes decryption fail, while an unauthenticated payload (AES_CBC-only, without
        # signatures) is only reported
        for entry_criticity, entry_message, expected_exit_code in [
            (DecryptionErrorCriticity.ERROR, "Failed signature verification", 1),
            (DecryptionErrorCriticity.WARNING, UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE, 0),
        ]:
            operation_report = OperationReport()
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=entry_criticity,
                entry_message=entry_message,
            )
            with mock.patch(
                "wacryptolib.cli.decrypt_payload_from_cryptainer", return_value=(b"abc", operation_report)
            ):
                result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "empty.dat.crypt.json", "-o", "-"])
            assert result.exit_code == expected_exit_code, result.stderr
            assert entry_message[:30] in result.stdout

        # An AES_CBC-only and unsigned cryptainer is decrypted, with a warning
        aes_cbc_cryptoconf_path = pathlib.Path("aes_cbc_cryptoconf.json")
        dump_to_json_file(aes_cbc_cryptoconf_path, SIMPLE_CRYPTOCONF_NO_SIGNING)
        _encrypt_sample_file_for_overwrite_tests(
            runner, base_args, "cbc.dat", b"cbc data", ["--bundle", "--cryptoconf", str(aes_cbc_cryptoconf_path)]
        )
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "cbc.dat.crypt.json", "-o", "cbc.out"])
        assert result.exit_code == 0, result.stderr
        assert UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE[:30] in result.stdout
        assert pathlib.Path("cbc.out").read_bytes() == b"cbc data"


def test_cli_decrypt_unfinished_cryptainer(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    plaintext = b"A" * 1000 + b"B" * 37

    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo=payload_cipher_algo,
                key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
                payload_ciphertext_signatures=[],
            )
            for payload_cipher_algo in ("CHACHA20_POLY1305", "AES_CBC")
        ]
    )
    pipeline = CryptainerEncryptionPipeline(
        cryptainer_storage / "rec.mp4.crypt.json",
        cryptoconf=cryptoconf,
        cryptainer_metadata=None,
        signature_policy=None,
        keystore_pool=FilesystemKeystorePool(keystore_pool_path),
        dump_initial_cryptainer=True,
    )
    pipeline.encrypt_chunk(plaintext)
    pipeline._output_data_stream.flush()  # An interrupted recording
    pipeline._output_data_stream.close()

    with runner.isolated_filesystem():
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "rec.mp4.crypt.json~", "-o", "rec.mp4"])
        assert result.exit_code == 1, result.stderr
        assert "Cryptainer 'rec.mp4.crypt.json~' is unfinished" in result.stderr
        assert "use --allow-unfinished" in result.stderr
        assert not pathlib.Path("rec.mp4").exists()

        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "rec.mp4.crypt.json~", "-o", "rec.mp4", "--allow-unfinished"]
        )
        assert result.exit_code == 0, result.stderr
        assert "Cryptainer is unfinished" in result.stdout  # The ERROR entry of the report
        assert "Integrity of AES_CBC payload cipher layer not verified" in result.stdout
        assert "is unfinished: its decrypted content is NOT authenticated" in result.stderr
        assert pathlib.Path("rec.mp4").read_bytes() == plaintext[:1024]

        # Other errors still need --allow-errors
        cryptainer_path = cryptainer_storage / "rec.mp4.crypt.json~"
        cryptainer = load_from_json_bytes(cryptainer_path.read_bytes())
        cryptainer["cryptainer_metadata"] = {"forged": True}
        cryptainer_path.write_text(dump_to_json_str(cryptainer))
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "rec.mp4.crypt.json~", "-o", "forged.mp4", "--allow-unfinished"]
        )
        assert result.exit_code == 1, result.stderr
        assert "METADATA_INTEGRITY_ERROR" in result.stdout
        assert "Decryption report has 2 error(s)" in result.stderr  # One per payload cipher layer
        assert not pathlib.Path("forged.mp4").exists()


def test_cli_decrypt_with_passphrase_protected_authenticator_keys(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    authenticator_path = tmp_path / "authenticator"
    keystore_metadata = initialize_authenticator(
        authenticator_path, keystore_owner="Jane", keystore_passphrase_hint="somehint"
    )
    keychain_uid = UUID("06f4a7f5-7c33-4f52-a0a5-0d2b52f4e7b1")
    generate_keypair_for_storage(
        key_algo="RSA_OAEP", keystore=FilesystemKeystore(authenticator_path), keychain_uid=keychain_uid,
        passphrase="secret passphrase",
    )
    cryptoconf = dict(
        keychain_uid=keychain_uid,
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo="RSA_OAEP",
                        key_cipher_trustee=dict(
                            trustee_type="authenticator", keystore_uid=keystore_metadata["keystore_uid"]
                        ),
                    )
                ],
                payload_ciphertext_signatures=[],
            )
        ],
    )

    with runner.isolated_filesystem():
        result = runner.invoke(
            cli, base_args + ["foreign-keystore", "import", "--from-path", str(authenticator_path), "--include-private-keys"]
        )
        assert result.exit_code == 0, result.stderr
        pathlib.Path("conf.json").write_text(dump_to_json_str(cryptoconf))
        pathlib.Path("clip.dat").write_bytes(b"clip content")
        result = runner.invoke(cli, base_args + ["encrypt", "clip.dat", "-c", "conf.json"])
        assert result.exit_code == 0, result.stderr

        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "clip.dat.crypt.json", "-o", "clip.out"])
        assert result.exit_code == 1, result.stderr  # Missing passphrase
        assert "Could not load private key" in result.stdout
        assert not pathlib.Path("clip.out").exists()

        result = runner.invoke(
            cli,
            base_args + ["cryptainer", "decrypt", "clip.dat.crypt.json", "-o", "clip.out"],
            env=dict(WA_PASSPHRASE="secret passphrase"),
        )
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("clip.out").read_bytes() == b"clip content"


def _encrypt_sample_file_for_overwrite_tests(runner, base_args, data_file, data_sample, extra_args=()):
    with open(data_file, "wb") as f:
        f.write(data_sample)
    result = runner.invoke(cli, base_args + ["encrypt", data_file] + list(extra_args), catch_exceptions=False)
    assert result.exit_code == 0, result.stderr
    return result


def test_cli_decrypt_refuses_overwriting_existing_files(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    data_file = "video.mp4"
    data_sample = "original média content".encode("utf8")

    with runner.isolated_filesystem():
        _encrypt_sample_file_for_overwrite_tests(runner, base_args, data_file, data_sample)
        cryptainer_name = data_file + ".crypt.json"

        # Decrypting next to the original file, with the default output name, is refused before any decryption
        pathlib.Path(data_file).write_bytes(b"precious original")
        with mock.patch("wacryptolib.cli.decrypt_payload_from_cryptainer") as decryption_mock:
            result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", cryptainer_name])
            assert result.exit_code == 2, result.stderr
            assert "video.mp4' already exists, use --force to overwrite it" in result.stderr
            decryption_mock.assert_not_called()
        assert pathlib.Path(data_file).read_bytes() == b"precious original"

        # Same for an explicit existing output file
        pathlib.Path("out.bin").write_bytes(b"other precious content")
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "out.bin"])
        assert result.exit_code == 2, result.stderr
        assert "out.bin' already exists, use --force" in result.stderr
        assert pathlib.Path("out.bin").read_bytes() == b"other precious content"

        # The removed "-f" short option is not an alias of --force
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "out.bin", "-f"])
        assert result.exit_code == 2, result.stderr
        assert "No such option" in result.stderr
        assert pathlib.Path("out.bin").read_bytes() == b"other precious content"

        # Forced decryption overwrites existing files
        for extra_args, target_file in [([], data_file), (["-o", "out.bin"], "out.bin")]:
            result = runner.invoke(
                cli,
                base_args + ["cryptainer", "decrypt", cryptainer_name, "--force"] + extra_args,
                catch_exceptions=False,
            )
            assert result.exit_code == 0, result.stderr
            assert pathlib.Path(target_file).read_bytes() == data_sample

        # Directories are refused, even with --force
        pathlib.Path("some_dir").mkdir()
        for extra_args in ([], ["--force"]):
            result = runner.invoke(
                cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "some_dir"] + extra_args
            )
            assert result.exit_code == 2, result.stderr
            assert "some_dir" in result.stderr
            assert "is a directory" in result.stderr
            assert not any(pathlib.Path("some_dir").iterdir())

        # A new output file is written as before, and STDOUT is never blocked
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "new.bin"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("new.bin").read_bytes() == data_sample

        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "-"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert data_sample in result.stdout_bytes
        assert not os.path.exists("-")

        # If the target file appears after the early check, exclusive creation still refuses to overwrite it
        def _decrypt_and_create_target(*args, **kwargs):
            pathlib.Path("late.bin").write_bytes(b"late content")
            return data_sample, OperationReport()

        with mock.patch("wacryptolib.cli.decrypt_payload_from_cryptainer", side_effect=_decrypt_and_create_target):
            result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "late.bin"])
        assert result.exit_code == 1, result.stderr
        assert "late.bin" in result.stderr
        assert pathlib.Path("late.bin").read_bytes() == b"late content"


def test_cli_encrypt_refuses_overwriting_existing_cryptainers(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    data_file = "report.txt"

    with runner.isolated_filesystem():
        _encrypt_sample_file_for_overwrite_tests(runner, base_args, data_file, b"first content", ["-o", "report"])
        cryptainer_file = cryptainer_storage / "report.crypt.json"
        payload_file = cryptainer_storage / "report.crypt.json.payload"
        assert cryptainer_file.is_file() and payload_file.is_file()
        original_contents = (cryptainer_file.read_bytes(), payload_file.read_bytes())

        pathlib.Path(data_file).write_bytes(b"second content")

        # Re-encrypting with the same basename is refused before any encryption, both files staying untouched
        for extra_args in ([], ["--bundle"]):
            with mock.patch("wacryptolib.cli.CryptainerStorage.encrypt_file") as encryption_mock:
                result = runner.invoke(cli, base_args + ["encrypt", data_file, "-o", "report.crypt"] + extra_args)
                assert result.exit_code == 2, result.stderr
                assert "report.crypt.json' already exists, use --force to overwrite it" in result.stderr
                encryption_mock.assert_not_called()
            assert (cryptainer_file.read_bytes(), payload_file.read_bytes()) == original_contents

        # STDIN is not consumed when encryption is refused

        class _UnclosableBytesIO(io.BytesIO):
            def close(self):
                pass  # CliRunner closes its input stream, but we want to inspect it afterwards

        stdin_stream = _UnclosableBytesIO(b"piped content")
        result = runner.invoke(cli, base_args + ["encrypt", "-", "-o", "report"], input=stdin_stream)
        assert result.exit_code == 2, result.stderr
        assert stdin_stream.tell() == 0

        # A lone leftover offloaded payload file blocks encryption too, bundled or not
        cryptainer_file.unlink()
        for extra_args in ([], ["--bundle"]):
            result = runner.invoke(cli, base_args + ["encrypt", data_file, "-o", "report"] + extra_args)
            assert result.exit_code == 2, result.stderr
            assert "report.crypt.json.payload' already exists" in result.stderr
            assert not cryptainer_file.exists()

        # A directory in the way is refused even with --force
        cryptainer_storage.joinpath("dirred.crypt.json").mkdir()
        result = runner.invoke(cli, base_args + ["encrypt", data_file, "-o", "dirred", "--force"])
        assert result.exit_code == 2, result.stderr
        assert "is a directory" in result.stderr

        # Forced encryption overwrites the stored cryptainer, which then decrypts to the new content
        cryptainer_file.write_bytes(original_contents[0])
        result = runner.invoke(
            cli, base_args + ["encrypt", data_file, "-o", "report", "--force"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert cryptainer_file.read_bytes() != original_contents[0]
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "report.crypt.json", "-o", "decrypted.txt"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("decrypted.txt").read_bytes() == b"second content"

        # Forced bundled encryption removes the offloaded payload file of the overwritten cryptainer
        assert payload_file.is_file()
        pathlib.Path(data_file).write_bytes(b"third content")
        result = runner.invoke(
            cli, base_args + ["encrypt", data_file, "-o", "report", "--force", "--bundle"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert "Deleting obsolete offloaded payload file" in result.stderr
        assert cryptainer_file.is_file() and not payload_file.exists()
        result = runner.invoke(
            cli,
            base_args + ["cryptainer", "decrypt", "report.crypt.json", "-o", "decrypted.txt", "--force"],
            catch_exceptions=False,
        )
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("decrypted.txt").read_bytes() == b"third content"
        result = runner.invoke(  # The basename is thus not blocked by a leftover file
            cli, base_args + ["encrypt", data_file, "-o", "report", "--force", "--bundle"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert "Deleting obsolete" not in result.stderr


@pytest.mark.parametrize("file_format", ["json", "cbor", "flightbox"])
def test_cli_encrypt_refuses_cryptainer_appearing_after_the_early_check(tmp_path, file_format):
    from wacryptolib import cli as cli_module

    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    cryptainer_name = "report" + {"json": ".crypt.json", "cbor": ".crypt.cbor", "flightbox": ".flightbox"}[file_format]
    cryptainer_file = cryptainer_storage / cryptainer_name
    original_ensure_paths_not_existing = cli_module._ensure_paths_not_existing

    def _check_then_create_cryptainer(paths, force):
        original_ensure_paths_not_existing(paths, force=force)
        if cryptainer_file in paths:
            cryptainer_file.write_bytes(b"concurrent run")

    with runner.isolated_filesystem():
        pathlib.Path("report.txt").write_bytes(b"content")
        with mock.patch.object(cli_module, "_ensure_paths_not_existing", _check_then_create_cryptainer):
            result = runner.invoke(cli, base_args + ["encrypt", "report.txt", "-o", "report", "--format", file_format])
        assert result.exit_code == 2, result.stderr
        assert "%s' already exists, use --force to overwrite it" % cryptainer_name in result.stderr
        assert "Traceback" not in result.stderr
        assert sorted(path.name for path in cryptainer_storage.iterdir()) == [cryptainer_name]
        assert cryptainer_file.read_bytes() == b"concurrent run"

        # With --force, the appeared file is replaced
        with mock.patch.object(cli_module, "_ensure_paths_not_existing", _check_then_create_cryptainer):
            result = runner.invoke(
                cli, base_args + ["encrypt", "report.txt", "-o", "report", "--format", file_format, "--force"]
            )
        assert result.exit_code == 0, result.stderr
        assert cryptainer_file.read_bytes() != b"concurrent run"


def _set_read_only(path, read_only=True):
    import stat

    # The read-only attribute on Windows, the mode 0444 on POSIX systems
    os.chmod(path, stat.S_IREAD if read_only else stat.S_IREAD | stat.S_IWRITE)


def _check_clean_write_error(result, expected_name):
    assert result.exit_code == 1, (result.stderr, result.exc_info)
    assert isinstance(result.exception, SystemExit), result.exc_info  # Not a traceback
    assert expected_name in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_encrypt_reports_a_read_only_cryptainer_file_without_a_traceback(tmp_path):
    if os.name == "posix" and os.geteuid() == 0:
        pytest.skip("Root ignores the file modes")
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    cryptainer_file = cryptainer_storage / "x.crypt.json"

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("data.bin").write_bytes(b"previous content")
        result = runner.invoke(cli, base_args + ["encrypt", "data.bin", "-o", "x"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        snapshot = {name: (cryptainer_storage / name).read_bytes() for name in _list_filenames(cryptainer_storage)}
        assert sorted(snapshot) == ["x.crypt.json", "x.crypt.json.payload"]

        pathlib.Path("data.bin").write_bytes(b"new content")
        _set_read_only(cryptainer_file)
        try:
            result = runner.invoke(cli, base_args + ["encrypt", "data.bin", "-o", "x", "--force"])
            _check_clean_write_error(result, "x.crypt.json")
            assert "Couldn't write cryptainer" in result.stderr
            assert {name: (cryptainer_storage / name).read_bytes() for name in _list_filenames(cryptainer_storage)} == (
                snapshot
            )
        finally:
            _set_read_only(cryptainer_file, read_only=False)

        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "x.crypt.json", "-o", "out.bin"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("out.bin").read_bytes() == b"previous content"


@pytest.mark.skipif(sys.platform != "win32", reason="A rename replaces a read-only file on POSIX systems")
def test_cli_encrypt_reports_a_read_only_flightbox_file_without_a_traceback(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    flightbox_file = cryptainer_storage / "x.flightbox"

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("data.bin").write_bytes(b"content")
        flightbox_file.write_bytes(b"old flightbox file")
        _set_read_only(flightbox_file)
        try:
            result = runner.invoke(cli, base_args + ["encrypt", "data.bin", "-o", "x", "--format", "flightbox", "--force"])
            _check_clean_write_error(result, "x.flightbox")
            assert "Couldn't write cryptainer" in result.stderr
            assert flightbox_file.read_bytes() == b"old flightbox file"
            assert _list_filenames(cryptainer_storage) == ["x.flightbox"]  # No "x.flightbox~"
        finally:
            _set_read_only(flightbox_file, read_only=False)


def test_cli_cryptoconf_generate_simple_refuses_overwriting_existing_file(tmp_path):
    runner = _get_cli_runner()
    layers = """add-payload-cipher-layer --sym-cipher-algo aes_cbc
                add-key-cipher-layer --asym-cipher-algo RSA_OAEP --trustee-type local_keyfactory""".split()

    output_file = tmp_path / "conf.json"
    output_file.write_text("my precious cryptoconf")

    result = runner.invoke(cli, ["cryptoconf", "generate-simple", "-o", str(output_file)] + layers)
    assert result.exit_code == 2, result.stderr
    assert "conf.json' already exists, use --force to overwrite it" in result.stderr
    assert output_file.read_text() == "my precious cryptoconf"

    result = runner.invoke(cli, ["cryptoconf", "generate-simple", "--force", "-o", str(output_file)] + layers)
    assert result.exit_code == 0, result.stderr
    check_cryptoconf_sanity(load_from_json_str(output_file.read_text()))

    for extra_args in ([], ["--force"]):
        result = runner.invoke(cli, ["cryptoconf", "generate-simple", "-o", str(tmp_path)] + extra_args + layers)
        assert result.exit_code == 2, result.stderr
        assert "is a directory" in result.stderr

    result = runner.invoke(cli, ["cryptoconf", "generate-simple"] + layers)  # STDOUT is never blocked
    assert result.exit_code == 0, result.stderr
    check_cryptoconf_sanity(load_from_json_str(result.stdout))


def test_cli_authenticator_create_refuses_existing_paths(tmp_path):
    runner = _get_cli_runner()
    no_passphrase_env = {"WA_PASSPHRASE": None}  # Any passphrase prompt would then abort with exit code 1
    base_args = ["authenticator", "create", "--owner", "Donald", "--passphrase-hint", "somehint"]

    existing_dir = tmp_path / "existing_dir"
    existing_dir.mkdir()
    existing_dir.joinpath("content.txt").write_text("content")
    existing_file = tmp_path / "existing_file"
    existing_file.write_text("file content")

    result = runner.invoke(cli, base_args + [str(existing_dir)], env=no_passphrase_env)
    assert result.exit_code == 2, result.stderr
    assert "must not exist yet" in result.stderr
    assert "passphrase" not in result.stderr.lower()
    assert [p.name for p in existing_dir.iterdir()] == ["content.txt"]

    result = runner.invoke(cli, base_args + [str(existing_file)], env=no_passphrase_env)
    assert result.exit_code == 2, result.stderr
    assert "already exists and is not a directory, remove it first" in result.stderr
    assert "existing_file" in result.stderr
    assert "passphrase" not in result.stderr.lower()
    assert result.exc_info[0] is SystemExit  # No traceback
    assert existing_file.read_text() == "file content"

    # No overwriting option exists for directories
    result = runner.invoke(cli, base_args + [str(existing_dir), "--force"], env=no_passphrase_env)
    assert result.exit_code == 2, result.stderr
    assert "No such option: --force" in result.stderr
    result = runner.invoke(cli, ["authenticator", "create", "--help"])
    assert "--force" not in result.stdout

    # Library callers get a ValidationError too
    with pytest.raises(ValidationError, match="already exists and is not a directory"):
        operations.create_authenticator(
            existing_file,
            keypair_count=1,
            keystore_owner="Donald",
            keystore_passphrase_hint="somehint",
            keystore_passphrase="somepassphrase",
        )
    assert existing_file.read_text() == "file content"


_GENERATE_SIMPLE_LAYERS = """add-payload-cipher-layer --sym-cipher-algo aes_cbc
    add-key-cipher-layer --asym-cipher-algo RSA_OAEP --trustee-type local_keyfactory""".split()


def _get_document_file_format(path):
    """Detect the format of a document file from its content only."""
    first_byte = pathlib.Path(path).read_bytes()[:1]
    assert first_byte, path
    if first_byte in (b"{", b"["):
        return DocumentFormat.JSON
    assert 0x80 <= first_byte[0] <= 0xBF, (path, first_byte)
    return DocumentFormat.CBOR


def _list_filenames(directory="."):
    return sorted(os.listdir(directory))  # Actual names, whatever the case sensitivity of the filesystem


def test_cli_encrypt_with_file_format(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem():
        pathlib.Path("video.mp4").write_bytes(b"some video content")

        # Encrypt default
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames(cryptainer_storage) == ["video.mp4.crypt.json", "video.mp4.crypt.json.payload"]
        assert _get_document_file_format(cryptainer_storage / "video.mp4.crypt.json") == DocumentFormat.JSON

        # Encrypt to CBOR, offloaded or bundled, the warning naming the sibling of another format
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4", "--format", "cbor"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "existing cryptainer video.mp4.crypt.json," in result.stderr
        result = runner.invoke(
            cli, base_args + ["encrypt", "video.mp4", "-o", "bundled", "--format", "CBOR", "--bundle"]
        )
        assert result.exit_code == 0, result.stderr
        assert _list_filenames(cryptainer_storage) == [
            "bundled.crypt.cbor",
            "video.mp4.crypt.cbor",
            "video.mp4.crypt.cbor.payload",
            "video.mp4.crypt.json",
            "video.mp4.crypt.json.payload",
        ]
        for name in ("bundled.crypt.cbor", "video.mp4.crypt.cbor"):
            assert _get_document_file_format(cryptainer_storage / name) == DocumentFormat.CBOR

        # Decrypt default output name, for every suffix
        os.remove("video.mp4")
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "video.mp4.crypt.cbor"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("video.mp4").read_bytes() == b"some video content"
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "bundled.crypt.cbor"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("bundled").read_bytes() == b"some video content"

        result = runner.invoke(cli, base_args + ["cryptainer", "list", "--format", "json"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert sorted(entry["name"] for entry in load_from_json_str(result.stdout)) == [
            "bundled.crypt.cbor",
            "video.mp4.crypt.cbor",
            "video.mp4.crypt.json",
        ]

        # Unknown file format
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4", "-o", "other", "--format", "yaml"])
        assert result.exit_code == 2, result.stderr
        assert "Invalid value for '--format'" in result.stderr
        assert not any(name.startswith("other") for name in _list_filenames(cryptainer_storage))


def _get_key_ciphertext_formats(cryptainer_path):
    cryptainer = load_from_document_file(cryptainer_path)
    return [layer.get("key_ciphertext_format", "json") for layer in cryptainer["payload_cipher_layers"]]


def test_cli_encrypt_with_key_ciphertext_format(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    result = runner.invoke(cli, ["encrypt", "--help"], catch_exceptions=False)
    assert "--key-ciphertext-format" in result.stdout

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("video.mp4").write_bytes(b"some video content")

        def _encrypt(*args):
            result = runner.invoke(cli, base_args + ["encrypt", "video.mp4"] + list(args), catch_exceptions=False)
            assert result.exit_code == 0, result.stderr

        def _check_decryption(cryptainer_name):
            result = runner.invoke(
                cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "-"], catch_exceptions=False
            )
            assert result.exit_code == 0, result.stderr
            assert result.stdout_bytes.endswith(b"some video content")

        # Key ciphertext format follows the file format by default
        _encrypt()
        assert _get_key_ciphertext_formats(cryptainer_storage / "video.mp4.crypt.json") == ["json"]
        assert "key_ciphertext_format" not in (cryptainer_storage / "video.mp4.crypt.json").read_text()
        _encrypt("--format", "cbor")
        assert _get_document_file_format(cryptainer_storage / "video.mp4.crypt.cbor") == DocumentFormat.CBOR
        assert set(_get_key_ciphertext_formats(cryptainer_storage / "video.mp4.crypt.cbor")) == {"cbor"}

        # Explicit key ciphertext formats, independent of the file format
        _encrypt("-o", "mixed1", "--key-ciphertext-format", "cbor")
        assert _get_document_file_format(cryptainer_storage / "mixed1.crypt.json") == DocumentFormat.JSON
        assert set(_get_key_ciphertext_formats(cryptainer_storage / "mixed1.crypt.json")) == {"cbor"}
        _encrypt("-o", "mixed2", "--format", "cbor", "--key-ciphertext-format", "JSON")
        assert set(_get_key_ciphertext_formats(cryptainer_storage / "mixed2.crypt.cbor")) == {"json"}
        for cryptainer_name in ("video.mp4.crypt.json", "video.mp4.crypt.cbor", "mixed1.crypt.json", "mixed2.crypt.cbor"):
            _check_decryption(cryptainer_name)

        # Conversion keeps key ciphertexts as they are
        result = _invoke_convert_format(
            runner, [str(cryptainer_storage / "video.mp4.crypt.cbor"), "-o", str(cryptainer_storage / "converted.crypt.json")],
            catch_exceptions=False,
        )
        assert result.exit_code == 0, result.stderr
        source_cryptainer = load_from_document_file(cryptainer_storage / "video.mp4.crypt.cbor")
        converted_cryptainer = load_from_document_file(cryptainer_storage / "converted.crypt.json")
        assert _get_document_file_format(cryptainer_storage / "converted.crypt.json") == DocumentFormat.JSON
        assert converted_cryptainer["payload_cipher_layers"] == source_cryptainer["payload_cipher_layers"]
        assert set(_get_key_ciphertext_formats(cryptainer_storage / "converted.crypt.json")) == {"cbor"}
        _check_decryption("converted.crypt.json")

        # Unknown key ciphertext format
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4", "-o", "other", "--key-ciphertext-format", "yaml"])
        assert result.exit_code == 2, result.stderr
        assert "Invalid value for '--key-ciphertext-format'" in result.stderr
        assert not any(name.startswith("other") for name in _list_filenames(cryptainer_storage))


def test_cli_encrypt_overwrite_checks_per_file_format(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem():
        pathlib.Path("report.txt").write_bytes(b"new content")

        # Encrypting over an existing CBOR cryptainer is refused
        cryptainer_storage.joinpath("report.crypt.cbor").write_bytes(b"existing cbor cryptainer")
        result = runner.invoke(cli, base_args + ["encrypt", "report.txt", "-o", "report", "--format", "cbor"])
        assert result.exit_code == 2, result.stderr
        assert "report.crypt.cbor' already exists, use --force to overwrite it" in result.stderr
        assert cryptainer_storage.joinpath("report.crypt.cbor").read_bytes() == b"existing cbor cryptainer"
        assert _list_filenames(cryptainer_storage) == ["report.crypt.cbor"]

        # A leftover CBOR payload blocks CBOR encryption, bundled or not
        cryptainer_storage.joinpath("report.crypt.cbor").unlink()
        cryptainer_storage.joinpath("report.crypt.cbor.payload").write_bytes(b"leftover")
        for extra_args in ([], ["--bundle"]):
            result = runner.invoke(
                cli, base_args + ["encrypt", "report.txt", "-o", "report", "--format", "cbor"] + extra_args
            )
            assert result.exit_code == 2, result.stderr
            assert "report.crypt.cbor.payload' already exists" in result.stderr
            assert _list_filenames(cryptainer_storage) == ["report.crypt.cbor.payload"]
        cryptainer_storage.joinpath("report.crypt.cbor.payload").unlink()

        # A cryptainer in another format does not block encryption
        pathlib.Path("old.txt").write_bytes(b"old content")
        result = runner.invoke(cli, base_args + ["encrypt", "old.txt", "-o", "report"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        for suffix in ("", ".payload"):  # Renamed as a legacy cryptainer
            cryptainer_storage.joinpath("report.crypt.json" + suffix).rename(
                cryptainer_storage.joinpath("report.crypt" + suffix)
            )
        legacy_contents = {
            name: cryptainer_storage.joinpath(name).read_bytes() for name in ("report.crypt", "report.crypt.payload")
        }
        result = runner.invoke(cli, base_args + ["encrypt", "report.txt", "-o", "report"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "existing cryptainer report.crypt," in result.stderr  # Warning
        assert _list_filenames(cryptainer_storage) == [
            "report.crypt",
            "report.crypt.json",
            "report.crypt.json.payload",
            "report.crypt.payload",
        ]
        for name, content in legacy_contents.items():
            assert cryptainer_storage.joinpath(name).read_bytes() == content

        for cryptainer_name, expected_content in [("report.crypt", b"old content"), ("report.crypt.json", b"new content")]:
            result = runner.invoke(
                cli,
                base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "-"],
                catch_exceptions=False,
            )
            assert result.exit_code == 0, result.stderr
            assert expected_content in result.stdout_bytes


def test_cli_encrypt_strips_premature_cryptainer_suffixes(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem():
        pathlib.Path("video.mp4").write_bytes(b"clip content")

        for output_basename, extra_args, expected_name in [
            ("clip.crypt.json", ["--format", "cbor"], "clip.crypt.cbor"),  # Premature suffix stripped
            ("Clip.CRYPT", [], "Clip.crypt.json"),  # Premature suffix in another letter case
            ("Other.Crypt.Cbor", [], "Other.crypt.json"),
            ("legacy.crypt", ["--format", "cbor"], "legacy.crypt.cbor"),
            ("report.JSON", [], "report.json.crypt.json"),  # Not a cryptainer suffix, but a normalized extension
            ("temp.crypt.json~", [], "temp.crypt.json~.crypt.json"),  # Temporary names end with no cryptainer suffix
        ]:
            result = runner.invoke(
                cli, base_args + ["encrypt", "video.mp4", "-o", output_basename, "--bundle"] + extra_args
            )
            assert result.exit_code == 0, (output_basename, result.stderr)
            assert expected_name in _list_filenames(cryptainer_storage), (output_basename, _list_filenames(cryptainer_storage))

        assert _list_filenames(cryptainer_storage) == sorted(
            [
                "Clip.crypt.json",
                "Other.crypt.json",
                "clip.crypt.cbor",
                "legacy.crypt.cbor",
                "report.json.crypt.json",
                "temp.crypt.json~.crypt.json",
            ]
        )

        # Decrypt default output names: suffix stripped in any letter case, ".decrypted" added to temporary names
        shutil.copyfile(cryptainer_storage / "Clip.crypt.json", cryptainer_storage / "Upper.CRYPT.JSON")
        shutil.copyfile(cryptainer_storage / "Clip.crypt.json", cryptainer_storage / "unfinished.crypt.json~")
        for cryptainer_name, expected_output_name in [
            ("Upper.CRYPT.JSON", "Upper"),
            ("unfinished.crypt.json~", "unfinished.crypt.json~.decrypted"),
            ("report.json.crypt.json", "report.json"),
        ]:
            result = runner.invoke(
                cli, base_args + ["cryptainer", "decrypt", cryptainer_name], catch_exceptions=False
            )
            assert result.exit_code == 0, result.stderr
            assert pathlib.Path(expected_output_name).read_bytes() == b"clip content"
        assert _list_filenames() == ["Upper", "report.json", "unfinished.crypt.json~.decrypted", "video.mp4"]


def test_cli_typed_input_and_output_names_get_lowercase_extensions(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem():
        pathlib.Path("Notes.JSON").write_bytes(b"notes content")

        # The cryptainer name derived from the typed input name gets its recognized extension lowercased
        result = runner.invoke(cli, base_args + ["encrypt", "Notes.JSON", "--bundle"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames(cryptainer_storage) == ["Notes.json.crypt.json"]

        # Output files typed for decryption get their recognized extension lowercased, other names are kept
        for output_name, expected_output_name in [
            ("Out.JSON", "Out.json"),
            ("Back.CRYPT.CBOR", "Back.crypt.cbor"),
            ("Plain.TXT", "Plain.TXT"),
            (os.path.join("subdir", "Deep.Cbor"), os.path.join("subdir", "Deep.cbor")),
        ]:
            pathlib.Path("subdir").mkdir(exist_ok=True)
            result = runner.invoke(
                cli,
                base_args + ["cryptainer", "decrypt", "Notes.json.crypt.json", "-o", output_name],
                catch_exceptions=False,
            )
            assert result.exit_code == 0, (output_name, result.stderr)
            assert pathlib.Path(expected_output_name).read_bytes() == b"notes content"

        assert _list_filenames() == ["Back.crypt.cbor", "Notes.JSON", "Out.json", "Plain.TXT", "subdir"]
        assert _list_filenames("subdir") == ["Deep.cbor"]

        # The overwrite check applies to the normalized name, on every platform
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "Notes.json.crypt.json", "-o", "Out.Json"])
        assert result.exit_code == 2
        assert "'Out.json' already exists" in result.stderr


def _write_cryptoconf_files(tmp_path):
    json_cryptoconf_path = tmp_path / "conf.json"
    dump_to_json_file(json_cryptoconf_path, SIMPLE_CRYPTOCONF)
    cbor_cryptoconf_path = tmp_path / "conf.cbor"
    cbor_cryptoconf_path.write_bytes(dump_to_cbor_bytes(SIMPLE_CRYPTOCONF))
    return json_cryptoconf_path, cbor_cryptoconf_path


def test_cli_cryptoconf_readers_accept_both_file_formats(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    json_cryptoconf_path, cbor_cryptoconf_path = _write_cryptoconf_files(tmp_path)

    # Recognized by name, else by content, and from STDIN
    no_extension_path = tmp_path / "01_simple.cryptoconf"
    no_extension_path.write_bytes(cbor_cryptoconf_path.read_bytes())
    upper_extension_path = tmp_path / "UPPER.JSON"  # Opened as typed
    upper_extension_path.write_bytes(json_cryptoconf_path.read_bytes())

    for cryptoconf_path in (json_cryptoconf_path, cbor_cryptoconf_path, no_extension_path, upper_extension_path):
        result = runner.invoke(cli, ["cryptoconf", "validate", str(cryptoconf_path)], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "is valid" in result.stderr
        # AES_CBC-only cryptoconfs are accepted with a warning
        assert "no payload cipher layer has an authentication tag" in result.stderr
        assert "by its signatures, if their signers are checked on decryption" in result.stderr

        result = runner.invoke(cli, ["cryptoconf", "summarize", str(cryptoconf_path)], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "AES_CBC" in result.stdout
        assert "no payload cipher layer has an authentication tag" in result.stderr

    for cryptoconf_path in (json_cryptoconf_path, cbor_cryptoconf_path):
        cryptoconf_bytes = cryptoconf_path.read_bytes()
        result = runner.invoke(cli, ["cryptoconf", "validate", "-"], input=cryptoconf_bytes, catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        result = runner.invoke(cli, ["cryptoconf", "summarize", "-"], input=cryptoconf_bytes, catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "AES_CBC" in result.stdout

    # On STDIN, a document starting with neither Extended JSON nor WA-CBOR, after a BOM and JSON whitespace, is refused
    result = runner.invoke(cli, ["cryptoconf", "validate", "-"], input=b"\xef\xbb\xbf \r\n\tx{}")
    assert result.exit_code == 2, result.stderr
    assert "Format of document couldn't be detected from its content" in result.stderr

    data_file = tmp_path / "data.txt"
    data_file.write_bytes(b"some data")
    for cryptoconf_path in (json_cryptoconf_path, cbor_cryptoconf_path):
        output_basename = "data_" + cryptoconf_path.suffix[1:]
        result = runner.invoke(
            cli,
            base_args + ["encrypt", str(data_file), "-o", output_basename, "-c", str(cryptoconf_path)],
            catch_exceptions=False,
        )
        assert result.exit_code == 0, result.stderr
        assert cryptainer_storage.joinpath(output_basename + ".crypt.json").is_file()

    # CBOR cryptoconf piped to STDIN, for encryption too
    result = runner.invoke(
        cli,
        base_args + ["encrypt", str(data_file), "-o", "data_stdin", "-c", "-"],
        input=cbor_cryptoconf_path.read_bytes(),
        catch_exceptions=False,
    )
    assert result.exit_code == 0, result.stderr
    assert cryptainer_storage.joinpath("data_stdin.crypt.json").is_file()

    # Mislabeled file refused, naming the file and both formats
    mislabeled_path = tmp_path / "mislabeled.json"
    mislabeled_path.write_bytes(cbor_cryptoconf_path.read_bytes())
    for command in (["cryptoconf", "validate"], ["cryptoconf", "summarize"]):
        result = runner.invoke(cli, command + [str(mislabeled_path)])
        assert result.exit_code == 2, result.stderr
        assert "mislabeled.json" in result.stderr
        assert "should be Extended JSON from its name, but its content looks like WA-CBOR" in result.stderr
    result = runner.invoke(cli, base_args + ["encrypt", str(data_file), "-o", "data_bad", "-c", str(mislabeled_path)])
    assert result.exit_code == 2, result.stderr
    assert "mislabeled.json" in result.stderr
    assert not any(name.startswith("data_bad") for name in _list_filenames(cryptainer_storage))


def test_cli_cryptoconf_generate_simple_with_file_format(tmp_path):
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        for output_name, extra_args, created_name, expected_format in [
            ("conf.cbor", [], "conf.cbor", DocumentFormat.CBOR),  # Cryptoconf format from extension
            ("conf2.CBOR", [], "conf2.cbor", DocumentFormat.CBOR),  # Cryptoconf extension in another letter case
            ("conf3.Json", [], "conf3.json", DocumentFormat.JSON),
            ("conf4.json", ["--format", "json"], "conf4.json", DocumentFormat.JSON),
            ("conf5.txt", [], "conf5.txt", DocumentFormat.JSON),  # Any other name, in Extended JSON by default
            ("conf6.txt", ["--format", "cbor"], "conf6.txt", DocumentFormat.CBOR),
            ("conf7.TXT", ["--format", "CBOR"], "conf7.TXT", DocumentFormat.CBOR),
        ]:
            result = runner.invoke(
                cli, ["cryptoconf", "generate-simple", "-o", output_name] + extra_args + _GENERATE_SIMPLE_LAYERS
            )
            assert result.exit_code == 0, (output_name, result.stderr)
            assert created_name in _list_filenames(), (output_name, _list_filenames())
            assert _get_document_file_format(created_name) == expected_format
            cryptoconf = load_from_document_file(created_name, format=expected_format)
            check_cryptoconf_sanity(cryptoconf)
            assert cryptoconf["payload_cipher_layers"][0]["payload_cipher_algo"] == "AES_CBC"
        assert _list_filenames() == [
            "conf.cbor",
            "conf2.cbor",
            "conf3.json",
            "conf4.json",
            "conf5.txt",
            "conf6.txt",
            "conf7.TXT",
        ]

        # Contradicting format
        for output_name, extra_args in [("bad.cbor", ["--format", "json"]), ("bad.JSON", ["--format", "cbor"])]:
            result = runner.invoke(
                cli, ["cryptoconf", "generate-simple", "-o", output_name] + extra_args + _GENERATE_SIMPLE_LAYERS
            )
            assert result.exit_code == 2, result.stderr
            assert "contradicts the extension of output file" in result.stderr
        assert not any(name.lower().startswith("bad") for name in _list_filenames())

        # Overwrite protection applies to the normalized name, and --force replaces the file
        pathlib.Path("conf.cbor").write_bytes(b"precious")
        result = runner.invoke(cli, ["cryptoconf", "generate-simple", "-o", "conf.CBOR"] + _GENERATE_SIMPLE_LAYERS)
        assert result.exit_code == 2, result.stderr
        assert "conf.cbor' already exists, use --force" in result.stderr
        assert pathlib.Path("conf.cbor").read_bytes() == b"precious"
        result = runner.invoke(
            cli, ["cryptoconf", "generate-simple", "-o", "conf.CBOR", "--force"] + _GENERATE_SIMPLE_LAYERS
        )
        assert result.exit_code == 0, result.stderr
        assert _get_document_file_format("conf.cbor") == DocumentFormat.CBOR
        assert "conf.CBOR" not in _list_filenames()

    # Raw CBOR bytes, or JSON text, to STDOUT
    result = runner.invoke(cli, ["cryptoconf", "generate-simple", "--format", "cbor"] + _GENERATE_SIMPLE_LAYERS)
    assert result.exit_code == 0, result.stderr
    check_cryptoconf_sanity(load_from_cbor_bytes(result.stdout_bytes))
    result = runner.invoke(cli, ["cryptoconf", "generate-simple"] + _GENERATE_SIMPLE_LAYERS)
    assert result.exit_code == 0, result.stderr
    check_cryptoconf_sanity(load_from_json_str(result.stdout))

    # No -f short option
    result = runner.invoke(cli, ["cryptoconf", "generate-simple", "-f", "cbor"] + _GENERATE_SIMPLE_LAYERS)
    assert result.exit_code == 2, result.stderr
    assert "No such option" in result.stderr


def _invoke_convert_format(runner, args, **kwargs):
    return runner.invoke(cli, ["convert-format"] + args, **kwargs)


def test_cli_convert_format_of_simple_documents(tmp_path):
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        dump_to_json_file("conf.json", SIMPLE_CRYPTOCONF)
        original_json_bytes = pathlib.Path("conf.json").read_bytes()

        # Cryptoconf to CBOR
        result = _invoke_convert_format(runner, ["conf.json", "-o", "other.cbor"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("conf.json").read_bytes() == original_json_bytes
        assert pathlib.Path("other.cbor").read_bytes() == dump_to_cbor_bytes(load_from_json_bytes(original_json_bytes))

        # Back to JSON, with a derived name
        os.remove("conf.json")
        pathlib.Path("other.cbor").rename("conf.cbor")
        result = _invoke_convert_format(runner, ["conf.cbor"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("conf.json").read_bytes() == original_json_bytes
        assert _list_filenames() == ["conf.cbor", "conf.json"]

        # Unknown target extension
        for target in ("conf.yaml", "conf.crypt", "conf"):
            result = _invoke_convert_format(runner, ["conf.json", "-o", target])
            assert result.exit_code == 2, result.stderr
            assert "must have a .json, .cbor or .flightbox extension" in result.stderr
        assert _list_filenames() == ["conf.cbor", "conf.json"]

        # Target extension in another letter case
        result = _invoke_convert_format(runner, ["conf.json", "-o", "OTHER.CBOR"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames() == ["OTHER.cbor", "conf.cbor", "conf.json"]
        assert pathlib.Path("OTHER.cbor").read_bytes() == pathlib.Path("conf.cbor").read_bytes()

        # Source extension in another letter case, read as typed
        pathlib.Path("Report.JSON").write_bytes(original_json_bytes)
        result = _invoke_convert_format(runner, ["Report.JSON"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "Report.cbor" in _list_filenames()
        assert pathlib.Path("Report.cbor").read_bytes() == pathlib.Path("conf.cbor").read_bytes()

        # Corpus-style name
        pathlib.Path("01_simple.cryptoconf").write_bytes(original_json_bytes)
        result = _invoke_convert_format(runner, ["01_simple.cryptoconf"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("01_simple.cryptoconf.cbor").read_bytes() == pathlib.Path("conf.cbor").read_bytes()

        # Existing target refused
        before = _list_filenames()
        pathlib.Path("conf.cbor").write_bytes(b"precious")
        result = _invoke_convert_format(runner, ["conf.json"])
        assert result.exit_code == 2, result.stderr
        assert "conf.cbor' already exists, use --force to overwrite it" in result.stderr
        assert pathlib.Path("conf.cbor").read_bytes() == b"precious"

        # Forced overwrite
        result = _invoke_convert_format(runner, ["conf.json", "--force"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("conf.cbor").read_bytes() == pathlib.Path("OTHER.cbor").read_bytes()
        assert _list_filenames() == before  # No temporary file left

        # Target is the source
        for args in (["conf.json", "-o", "conf.json", "--force"], ["conf.cbor", "-o", "conf.cbor"]):
            result = _invoke_convert_format(runner, args)
            assert result.exit_code == 2, result.stderr
            assert "is the same file as" in result.stderr
        assert pathlib.Path("conf.json").read_bytes() == original_json_bytes

        # Letter case of the target: the filesystem decides whether it is the source
        pathlib.Path("upper.JSON").write_bytes(original_json_bytes)
        case_insensitive_filesystem = os.path.exists("upper.json")
        result = _invoke_convert_format(runner, ["upper.JSON", "-o", "upper.json", "--force"])
        if case_insensitive_filesystem:
            assert result.exit_code == 2, result.stderr
            assert "is the same file as" in result.stderr
            assert "upper.JSON" in _list_filenames()
        else:
            assert result.exit_code == 0, result.stderr
            assert {"upper.JSON", "upper.json"} <= set(_list_filenames())
        assert pathlib.Path("upper.JSON").read_bytes() == original_json_bytes

        # No -f short option
        before = _list_filenames()
        result = _invoke_convert_format(runner, ["conf.json", "-f"])
        assert result.exit_code == 2, result.stderr
        assert "No such option" in result.stderr
        assert _list_filenames() == before


def test_cli_convert_format_failures_leave_no_output(tmp_path):
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        # Unsupported value
        pathlib.Path("nan.json").write_text('{"value": {"$numberDecimal": "NaN"}}')
        result = _invoke_convert_format(runner, ["nan.json"])
        assert result.exit_code == 1, result.stderr
        assert "NaN" in result.stderr
        assert _list_filenames() == ["nan.json"]

        # Same for a same-format conversion, since conversions reject values that a format can't carry faithfully
        result = _invoke_convert_format(runner, ["nan.json", "-o", "nan2.json"])
        assert result.exit_code == 1, result.stderr
        assert _list_filenames() == ["nan.json"]

        # Malformed and mislabeled sources
        pathlib.Path("malformed.json").write_text('{"value": ')
        pathlib.Path("mislabeled.json").write_bytes(dump_to_cbor_bytes({"a": 1}))
        pathlib.Path("malformed.cbor").write_bytes(b"\xa1\x61")
        pathlib.Path("garbage.dat").write_bytes(b"garbage")
        for source in ("malformed.json", "mislabeled.json", "malformed.cbor", "garbage.dat"):
            result = _invoke_convert_format(runner, [source])
            assert result.exit_code == 1, (source, result.stderr)
            assert source in result.stderr
        assert "should be Extended JSON from its name, but its content looks like WA-CBOR" in _invoke_convert_format(
            runner, ["mislabeled.json"]
        ).stderr
        assert _list_filenames() == ["garbage.dat", "malformed.cbor", "malformed.json", "mislabeled.json", "nan.json"]

        # A target appearing after the early check is not clobbered without --force
        dump_to_json_file("conf.json", SIMPLE_CRYPTOCONF)

        def _convert_and_create_target(*args, **kwargs):
            pathlib.Path("conf.cbor").write_bytes(b"late content")
            return convert_document_tree_to_bytes(*args, **kwargs)

        with mock.patch("wacryptolib.cli.convert_document_tree_to_bytes", side_effect=_convert_and_create_target):
            result = _invoke_convert_format(runner, ["conf.json"])
        assert result.exit_code == 2, result.stderr
        assert "conf.cbor' already exists" in result.stderr
        assert pathlib.Path("conf.cbor").read_bytes() == b"late content"

        # A failed forced conversion leaves the previous target intact, and no temporary file
        before = _list_filenames()
        with mock.patch("wacryptolib.cli.os.replace", side_effect=OSError("disk full")):
            result = _invoke_convert_format(runner, ["conf.json", "--force"])
        assert result.exit_code == 1, result.stderr
        assert "disk full" in result.stderr
        assert pathlib.Path("conf.cbor").read_bytes() == b"late content"
        assert _list_filenames() == before


def test_cli_convert_format_forced_replacement_of_a_pair(tmp_path):
    import stat
    from wacryptolib.cryptainer import OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER

    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        dump_to_json_file("x.crypt.json", {"payload_ciphertext_struct": OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER})
        pathlib.Path("x.crypt.json.payload").write_bytes(b"new payload")
        pathlib.Path("x.crypt.cbor").write_bytes(b"old cryptainer")
        pathlib.Path("x.crypt.cbor.payload").write_bytes(b"old payload")
        before = _list_filenames()

        def _check_old_pair_intact():
            assert pathlib.Path("x.crypt.cbor").read_bytes() == b"old cryptainer"
            assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == b"old payload"
            assert _list_filenames() == before  # No temporary nor backup file left

        # The payload replaced, then the document replacement failing (e.g. a file locked on Windows): the
        # payload is put back, so that the old document doesn't point to a foreign payload
        real_replace = os.replace

        def _fail_on_document_replacement(source, target):
            if os.fspath(target).endswith("x.crypt.cbor"):
                raise PermissionError("file locked")
            return real_replace(source, target)

        with mock.patch("wacryptolib.cli.os.replace", side_effect=_fail_on_document_replacement):
            result = _invoke_convert_format(runner, ["x.crypt.json", "--force"])
        assert result.exit_code == 1, result.stderr
        assert "file locked" in result.stderr
        _check_old_pair_intact()

        # A failure while writing the document comes before any replacement
        with mock.patch("wacryptolib.cli.convert_document_tree_to_bytes", return_value=object()):  # Unwritable
            result = _invoke_convert_format(runner, ["x.crypt.json", "--force"])
        assert result.exit_code == 1
        _check_old_pair_intact()

        # Successful forced conversion
        result = _invoke_convert_format(runner, ["x.crypt.json", "--force"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == b"new payload"
        assert load_from_cbor_bytes(pathlib.Path("x.crypt.cbor").read_bytes()) == {
            "payload_ciphertext_struct": OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER
        }
        assert _list_filenames() == before

        if os.name == "posix":  # Replaced files keep their permissions, others get those of new files, not 0600
            os.chmod("x.crypt.cbor.payload", 0o640)
            os.remove("x.crypt.cbor")
            result = _invoke_convert_format(runner, ["x.crypt.json", "--force"], catch_exceptions=False)
            assert result.exit_code == 0, result.stderr
            umask = os.umask(0)
            os.umask(umask)
            assert stat.S_IMODE(os.stat("x.crypt.cbor").st_mode) == 0o666 & ~umask
            assert stat.S_IMODE(os.stat("x.crypt.cbor.payload").st_mode) == 0o640


@pytest.mark.skipif(sys.platform != "win32", reason="A rename replaces a read-only file on POSIX systems")
def test_cli_convert_format_forced_over_read_only_targets_on_windows(tmp_path):
    from wacryptolib.cryptainer import OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER

    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        # Single file
        dump_to_json_file("conf.json", SIMPLE_CRYPTOCONF)
        pathlib.Path("conf.cbor").write_bytes(b"old cbor")
        _set_read_only("conf.cbor")
        try:
            result = _invoke_convert_format(runner, ["conf.json", "--force"])
            _check_clean_write_error(result, "conf.cbor")
            assert "is read-only" in result.stderr
            assert pathlib.Path("conf.cbor").read_bytes() == b"old cbor"
            assert _list_filenames() == ["conf.cbor", "conf.json"]  # No temporary nor backup file left

            # A target made read-only after the early check: the replacement fails, and the cleanup deletes the
            # read-only temporary file and hard link backup, the target keeping its read-only attribute
            with mock.patch("wacryptolib.cli._ensure_converted_targets_replaceable"):
                result = _invoke_convert_format(runner, ["conf.json", "--force"])
            _check_clean_write_error(result, "conf.cbor")
            assert pathlib.Path("conf.cbor").read_bytes() == b"old cbor"
            assert _list_filenames() == ["conf.cbor", "conf.json"]
            assert not os.access("conf.cbor", os.W_OK)
        finally:
            _set_read_only("conf.cbor", read_only=False)
        for name in ("conf.json", "conf.cbor"):
            os.remove(name)

        # Pair with a payload file, either of the targets being read-only
        dump_to_json_file("x.crypt.json", {"payload_ciphertext_struct": OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER})
        pathlib.Path("x.crypt.json.payload").write_bytes(b"new payload")
        pathlib.Path("x.crypt.cbor").write_bytes(b"old cryptainer")
        pathlib.Path("x.crypt.cbor.payload").write_bytes(b"old payload")
        before = _list_filenames()
        for read_only_name in ("x.crypt.cbor", "x.crypt.cbor.payload"):
            _set_read_only(read_only_name)
            try:
                result = _invoke_convert_format(runner, ["x.crypt.json", "--force"])
                _check_clean_write_error(result, read_only_name)
                assert pathlib.Path("x.crypt.cbor").read_bytes() == b"old cryptainer"
                assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == b"old payload"
                assert _list_filenames() == before
            finally:
                _set_read_only(read_only_name, read_only=False)


def test_cli_convert_format_of_cryptainers(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("x").write_bytes(b"secret content")
        result = runner.invoke(cli, base_args + ["encrypt", "x"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        result = runner.invoke(cli, base_args + ["encrypt", "x", "-o", "inline", "--bundle"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        os.chdir(cryptainer_storage)
        source_contents = {name: pathlib.Path(name).read_bytes() for name in _list_filenames()}
        assert sorted(source_contents) == ["inline.crypt.json", "x.crypt.json", "x.crypt.json.payload"]

        def _check_sources_unchanged():
            for name, content in source_contents.items():
                assert pathlib.Path(name).read_bytes() == content

        def _check_decryption(cryptainer_name):
            result = runner.invoke(
                cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "-"], catch_exceptions=False
            )
            assert result.exit_code == 0, result.stderr
            assert b"secret content" in result.stdout_bytes

        # Offloaded cryptainer converted, its payload copied
        result = _invoke_convert_format(runner, ["x.crypt.json"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames() == [
            "inline.crypt.json",
            "x.crypt.cbor",
            "x.crypt.cbor.payload",
            "x.crypt.json",
            "x.crypt.json.payload",
        ]
        assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == source_contents["x.crypt.json.payload"]
        assert _get_document_file_format("x.crypt.cbor") == DocumentFormat.CBOR
        _check_sources_unchanged()
        _check_decryption("x.crypt.cbor")

        # Inline cryptainer converted, without payload
        result = _invoke_convert_format(runner, ["inline.crypt.json"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "inline.crypt.cbor" in _list_filenames()
        assert "inline.crypt.cbor.payload" not in _list_filenames()
        _check_decryption("inline.crypt.cbor")

        # Existing target payload refused
        os.remove("x.crypt.cbor")
        pathlib.Path("x.crypt.cbor.payload").write_bytes(b"precious payload")
        result = _invoke_convert_format(runner, ["x.crypt.json"])
        assert result.exit_code == 2, result.stderr
        assert "x.crypt.cbor.payload' already exists" in result.stderr
        assert not os.path.exists("x.crypt.cbor")
        assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == b"precious payload"

        # Forced conversion overwrites both target files
        pathlib.Path("x.crypt.cbor").write_bytes(b"precious cryptainer")
        result = _invoke_convert_format(runner, ["x.crypt.json", "--force"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == source_contents["x.crypt.json.payload"]
        _check_decryption("x.crypt.cbor")

        # Legacy cryptainer, in CANONICAL Extended JSON, normalized to RELAXED Extended JSON
        cryptainer = load_from_json_bytes(source_contents["x.crypt.json"])
        pathlib.Path("old.crypt").write_text(json.dumps(convert_to_extjson(cryptainer, canonical=True)))
        shutil.copyfile("x.crypt.json.payload", "old.crypt.payload")
        assert pathlib.Path("old.crypt").read_bytes() != source_contents["x.crypt.json"]
        result = _invoke_convert_format(runner, ["old.crypt", "-o", "old.crypt.json"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("old.crypt.json").read_bytes() == source_contents["x.crypt.json"]
        assert pathlib.Path("old.crypt.json.payload").read_bytes() == source_contents["x.crypt.json.payload"]

        # Legacy cryptainer with a derived name
        result = _invoke_convert_format(runner, ["old.crypt"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert {"old.crypt.cbor", "old.crypt.cbor.payload"} <= set(_list_filenames())
        _check_decryption("old.crypt.cbor")

        # Suffix in another letter case
        shutil.copyfile("x.crypt.json", "Upper.CRYPT.JSON")
        shutil.copyfile("x.crypt.json.payload", "Upper.CRYPT.JSON.payload")
        result = _invoke_convert_format(runner, ["Upper.CRYPT.JSON"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert {"Upper.crypt.cbor", "Upper.crypt.cbor.payload"} <= set(_list_filenames())
        _check_decryption("Upper.crypt.cbor")

        # Missing source payload
        before = _list_filenames()
        shutil.copyfile("x.crypt.json", "orphan.crypt.json")
        result = _invoke_convert_format(runner, ["orphan.crypt.json"])
        assert result.exit_code == 1, result.stderr
        assert "orphan.crypt.json.payload" in result.stderr
        assert _list_filenames() == sorted(before + ["orphan.crypt.json"])

        # A target payload which is the source itself is refused
        before = _list_filenames()
        shutil.copyfile("x.crypt.json", "weird.cbor.payload")  # Extended JSON detected from its content
        shutil.copyfile("x.crypt.json.payload", "weird.cbor.payload.payload")
        result = _invoke_convert_format(runner, ["weird.cbor.payload", "-o", "weird.cbor", "--force"])
        assert result.exit_code == 2, result.stderr
        assert "is the same file as" in result.stderr
        assert pathlib.Path("weird.cbor.payload").read_bytes() == source_contents["x.crypt.json"]
        assert _list_filenames() == sorted(before + ["weird.cbor.payload", "weird.cbor.payload.payload"])


# --- Flightbox files ---


def _rewrite_flightbox_head(path, **changes):
    """Rewrite the head of a flightbox file with some fields changed (the rest of the file is kept)."""
    from wacryptolib.cryptainer import FLIGHTBOX_FILE_LABEL
    from wacryptolib.cryptainer._flightbox_file import dump_flightbox_document
    from wacryptolib.utilities.wacbor import _scan_well_formed_item
    from wacryptolib.utilities import load_from_cbor_bytes

    data = path.read_bytes()
    head_start = len(FLIGHTBOX_FILE_LABEL)
    head_end = _scan_well_formed_item(data, head_start)
    head = dict(load_from_cbor_bytes(data[head_start:head_end]), **changes)
    path.write_bytes(data[:head_start] + dump_flightbox_document(head) + data[head_end:])


def _get_flightbox_key_ciphertext_formats(path):
    from wacryptolib.cryptainer import read_flightbox_file

    cryptainer = read_flightbox_file(path, include_payload_ciphertext=False).cryptainer
    return [layer.get("key_ciphertext_format", "json") for layer in cryptainer["payload_cipher_layers"]]


def test_cli_encrypt_to_flightbox_file(tmp_path):
    from wacryptolib.cryptainer import read_flightbox_file

    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    data_sample = os.urandom(300 * 1024)

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("video.mp4").write_bytes(data_sample)

        def _encrypt(*args):
            result = runner.invoke(cli, base_args + ["encrypt", "video.mp4"] + list(args), catch_exceptions=False)
            assert result.exit_code == 0, result.stderr
            return result

        def _decrypt_to_stdout(cryptainer_name):
            result = runner.invoke(
                cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "-"], catch_exceptions=False
            )
            assert result.exit_code == 0, result.stderr
            assert result.stdout_bytes.endswith(data_sample)

        # A single file, and nothing else, whose key ciphertexts are WA-CBOR by default
        _encrypt("--format", "flightbox")
        assert _list_filenames(cryptainer_storage) == ["video.mp4.flightbox"]
        assert set(_get_flightbox_key_ciphertext_formats(cryptainer_storage / "video.mp4.flightbox")) == {"cbor"}
        assert read_flightbox_file(cryptainer_storage / "video.mp4.flightbox").findings == []
        _decrypt_to_stdout("video.mp4.flightbox")

        # The bundle flag has no effect, and the format is matched in any letter case
        _encrypt("-o", "bundled", "--format", "FlightBox", "--bundle")
        assert _list_filenames(cryptainer_storage) == ["bundled.flightbox", "video.mp4.flightbox"]
        _decrypt_to_stdout("bundled.flightbox")

        # Explicit JSON key ciphertexts: no key_ciphertext_format field in any document of the file
        _encrypt("-o", "jsonkeys", "--format", "flightbox", "--key-ciphertext-format", "json")
        assert _get_flightbox_key_ciphertext_formats(cryptainer_storage / "jsonkeys.flightbox") == ["json"]
        assert b"key_ciphertext_format" not in (cryptainer_storage / "jsonkeys.flightbox").read_bytes()
        _decrypt_to_stdout("jsonkeys.flightbox")

        # Premature suffixes are stripped, in any letter case, the suffix of the requested format being appended
        _encrypt("-o", "Clip.FLIGHTBOX", "--format", "cbor", "--bundle")
        _encrypt("-o", "Clip.crypt.JSON", "--format", "flightbox")
        _encrypt("-o", "Other.FlightBox", "--format", "flightbox")
        assert _list_filenames(cryptainer_storage) == [
            "Clip.crypt.cbor",
            "Clip.flightbox",
            "Other.flightbox",
            "bundled.flightbox",
            "jsonkeys.flightbox",
            "video.mp4.flightbox",
        ]

        # Default output name of the decryption, which strips the suffix in any letter case
        os.remove("video.mp4")
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "video.mp4.flightbox"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("video.mp4").read_bytes() == data_sample
        os.rename(cryptainer_storage / "Other.flightbox", cryptainer_storage / "Other.FLIGHTBOX")
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "Other.FLIGHTBOX"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("Other").read_bytes() == data_sample

        # Flightbox files are not a file format of cryptoconfs
        result = runner.invoke(
            cli, ["cryptoconf", "generate-simple", "-o", "conf.json", "--format", "flightbox"] + _GENERATE_SIMPLE_LAYERS
        )
        assert result.exit_code == 2, result.stderr
        assert "Invalid value for '--format'" in result.stderr
        assert not os.path.exists("conf.json")


def test_cli_encrypt_refuses_overwriting_flightbox_files(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    data_sample = b"some precious recording"
    flightbox_args = ["-o", "report", "--format", "flightbox"]

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("video.mp4").write_bytes(data_sample)

        # An existing flightbox file
        (cryptainer_storage / "report.flightbox").write_bytes(b"existing flightbox file")
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4"] + flightbox_args)
        assert result.exit_code == 2, result.stderr
        assert "report.flightbox' already exists, use --force to overwrite it" in result.stderr
        assert (cryptainer_storage / "report.flightbox").read_bytes() == b"existing flightbox file"
        assert _list_filenames(cryptainer_storage) == ["report.flightbox"]

        # The leftover of an unfinished recording
        os.remove(cryptainer_storage / "report.flightbox")
        (cryptainer_storage / "report.flightbox~").write_bytes(b"unfinished recording")
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4"] + flightbox_args)
        assert result.exit_code == 2, result.stderr
        assert "report.flightbox~' already exists, use --force to overwrite it" in result.stderr
        assert (cryptainer_storage / "report.flightbox~").read_bytes() == b"unfinished recording"
        assert _list_filenames(cryptainer_storage) == ["report.flightbox~"]

        # Forced, the leftover is replaced by the final file
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4", "--force"] + flightbox_args)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames(cryptainer_storage) == ["report.flightbox"]
        first_content = (cryptainer_storage / "report.flightbox").read_bytes()
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4", "--force"] + flightbox_args)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames(cryptainer_storage) == ["report.flightbox"]
        assert (cryptainer_storage / "report.flightbox").read_bytes() != first_content  # New keys, new file

        # A cryptainer of another format doesn't block a flightbox file, nor the reverse, both giving a warning
        os.remove(cryptainer_storage / "report.flightbox")
        (cryptainer_storage / "report.crypt.cbor").write_bytes(b"existing cbor cryptainer")
        (cryptainer_storage / "report.crypt.cbor.payload").write_bytes(b"existing payload")
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4"] + flightbox_args, catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "existing cryptainer report.crypt.cbor," in result.stderr
        assert (cryptainer_storage / "report.crypt.cbor").read_bytes() == b"existing cbor cryptainer"
        assert (cryptainer_storage / "report.crypt.cbor.payload").read_bytes() == b"existing payload"
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4", "-o", "report"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "existing cryptainer report.flightbox," in result.stderr
        assert _list_filenames(cryptainer_storage) == [
            "report.crypt.cbor",
            "report.crypt.cbor.payload",
            "report.crypt.json",
            "report.crypt.json.payload",
            "report.flightbox",
        ]


def test_cli_cryptainer_commands_with_flightbox_files(tmp_path):
    from wacryptolib.cryptainer import FLIGHTBOX_FILE_LABEL, get_cryptoconf_summary, read_flightbox_file
    from wacryptolib.cryptainer import _flightbox_file

    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    data_sample = os.urandom(3 * 1024 * 1024)

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("video.mp4").write_bytes(data_sample)
        for output_basename in ("x", "y"):
            result = runner.invoke(
                cli,
                base_args + ["encrypt", "video.mp4", "-o", output_basename, "--format", "flightbox"],
                catch_exceptions=False,
            )
            assert result.exit_code == 0, result.stderr
        x_path = cryptainer_storage / "x.flightbox"
        file_size = x_path.stat().st_size
        assert file_size > len(data_sample)

        # A stray payload file next to a flightbox file is not part of it
        (cryptainer_storage / "y.flightbox.payload").write_bytes(b"stray file")

        read_byte_counts = []
        original_read_exactly = _flightbox_file._read_exactly

        def _counting_read_exactly(stream, count):
            read_byte_counts.append(count)
            return original_read_exactly(stream, count)

        # Listing and summarizing read the documents and the chunk headers, not the content of the chunks
        with mock.patch.object(_flightbox_file, "_read_exactly", _counting_read_exactly):
            result = runner.invoke(cli, base_args + ["cryptainer", "list", "--format", "json"], catch_exceptions=False)
            assert result.exit_code == 0, result.stderr
            entries = load_from_json_str(result.stdout)
            assert [entry["name"] for entry in entries] == ["x.flightbox", "y.flightbox"]
            assert [entry["offloaded"] for entry in entries] == [False, False]
            assert entries[0]["size"] == file_size  # The stray payload file is not counted

            result = runner.invoke(cli, base_args + ["cryptainer", "summarize", "x.flightbox"], catch_exceptions=False)
            assert result.exit_code == 0, result.stderr
        assert 0 < sum(read_byte_counts) < 64 * 1024, sum(read_byte_counts)
        cryptainer = read_flightbox_file(x_path, include_payload_ciphertext=False).cryptainer
        assert result.stdout == "\n" + get_cryptoconf_summary(cryptainer)

        result = runner.invoke(cli, base_args + ["cryptainer", "list"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "x.flightbox" in result.stdout and " X " not in result.stdout  # Not offloaded

        # Consistent file
        result = runner.invoke(cli, base_args + ["cryptainer", "validate", "x.flightbox"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "Cryptainer file 'x.flightbox' is valid" in result.stderr

        # Head and tail holding different metadata: validation fails, and the payload, decrypted with the tail, is only
        # written with --allow-errors
        _rewrite_flightbox_head(x_path, cryptainer_metadata=dict(a="forged"))
        result = runner.invoke(cli, base_args + ["cryptainer", "validate", "x.flightbox"])
        assert result.exit_code == 2, result.stderr
        assert "Cryptainer file 'x.flightbox' is invalid" in result.stderr
        assert "cryptainer_metadata" in result.stderr

        os.remove("video.mp4")
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "x.flightbox"], catch_exceptions=False)
        assert result.exit_code == 1, result.stderr  # An error finding makes the decryption fail, without output
        assert "FLIGHTBOX_FILE_ERROR" in result.stdout and "cryptainer_metadata" in result.stdout
        assert "Decryption report has 1 error(s), so the decrypted content was not written" in result.stderr
        assert not pathlib.Path("x").exists()
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "x.flightbox", "--allow-errors"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert "FLIGHTBOX_FILE_ERROR" in result.stdout and "cryptainer_metadata" in result.stdout
        assert "writing the decrypted content anyway (--allow-errors)" in result.stderr
        assert pathlib.Path("x").read_bytes() == data_sample

        # A damaged label is refused
        y_path = cryptainer_storage / "y.flightbox"
        y_path.write_bytes(b"\x00" * len(FLIGHTBOX_FILE_LABEL) + y_path.read_bytes()[len(FLIGHTBOX_FILE_LABEL) :])
        result = runner.invoke(cli, base_args + ["cryptainer", "validate", "y.flightbox"])
        assert result.exit_code == 2, result.stderr
        assert "doesn't start with the flightbox label" in result.stderr

        # Deletion leaves the stray payload file alone
        result = runner.invoke(cli, base_args + ["cryptainer", "delete", "y.flightbox"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames(cryptainer_storage) == ["x.flightbox", "y.flightbox.payload"]

        # Purge
        result = runner.invoke(
            cli, base_args + ["encrypt", "x", "-o", "z", "--format", "flightbox"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        result = runner.invoke(cli, base_args + ["cryptainer", "purge", "--max-count", "1"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "Cryptainers successfully deleted: 1" in result.stderr
        assert len([name for name in _list_filenames(cryptainer_storage) if name.endswith(".flightbox")]) == 1


def test_cli_convert_format_unpacks_flightbox_files(tmp_path):
    from wacryptolib.cryptainer import read_flightbox_file
    from wacryptolib.cryptainer._flightbox_file import dump_flightbox_document

    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    data_sample = os.urandom(int(2.5 * 1024 * 1024))

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("x").write_bytes(data_sample)
        result = runner.invoke(cli, base_args + ["encrypt", "x", "--format", "flightbox"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        os.chdir(cryptainer_storage)
        source_bytes = pathlib.Path("x.flightbox").read_bytes()
        content = read_flightbox_file("x.flightbox")
        last_document_bytes = dump_flightbox_document(content.cryptainer)
        assert source_bytes.endswith(last_document_bytes)  # The tail

        def _check_decryption(cryptainer_name):
            result = runner.invoke(
                cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "-"], catch_exceptions=False
            )
            assert result.exit_code == 0, result.stderr
            assert result.stdout_bytes.endswith(data_sample)

        # Unpacking to the two-file WA-CBOR layout, with the derived name
        result = _invoke_convert_format(runner, ["x.flightbox"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames() == ["x.crypt.cbor", "x.crypt.cbor.payload", "x.flightbox"]
        assert pathlib.Path("x.crypt.cbor").read_bytes() == last_document_bytes
        assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == content.payload_ciphertext
        assert pathlib.Path("x.flightbox").read_bytes() == source_bytes
        _check_decryption("x.crypt.cbor")

        # Unpacking to Extended JSON
        result = _invoke_convert_format(runner, ["x.flightbox", "-o", "y.crypt.JSON"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert {"y.crypt.json", "y.crypt.json.payload"} <= set(_list_filenames())
        assert _get_document_file_format("y.crypt.json") == DocumentFormat.JSON
        _check_decryption("y.crypt.json")

        # Source extension in another letter case, and a name recognized by the label of the file
        shutil.copyfile("x.flightbox", "Upper.FlightBox")
        shutil.copyfile("x.flightbox", "recording")
        for source, targets in [
            ("Upper.FlightBox", ["Upper.crypt.cbor", "Upper.crypt.cbor.payload"]),
            ("recording", ["recording.cbor", "recording.cbor.payload"]),
        ]:
            result = _invoke_convert_format(runner, [source], catch_exceptions=False)
            assert result.exit_code == 0, result.stderr
            assert set(targets) <= set(_list_filenames())
            assert pathlib.Path(targets[0]).read_bytes() == last_document_bytes

        # A finished file under its temporary name (e.g. a crash before its rename): the "~" isn't kept in the targets
        os.mkdir("temporary")
        shutil.copyfile("x.flightbox", os.path.join("temporary", "clip.flightbox~"))
        shutil.copyfile("x.flightbox", os.path.join("temporary", "recording~"))
        for source, targets in [
            ("clip.flightbox~", ["clip.crypt.cbor", "clip.crypt.cbor.payload"]),
            ("recording~", ["recording.cbor", "recording.cbor.payload"]),
        ]:
            result = _invoke_convert_format(runner, [os.path.join("temporary", source)], catch_exceptions=False)
            assert result.exit_code == 0, result.stderr
            assert set(targets) <= set(_list_filenames("temporary")), _list_filenames("temporary")
            assert pathlib.Path("temporary", targets[0]).read_bytes() == last_document_bytes
        assert len(_list_filenames("temporary")) == 6
        shutil.rmtree("temporary")

        # Refused sources: inconsistent, unfinished (temporary or final name), with a damaged item
        shutil.copyfile("x.flightbox", "inconsistent.flightbox")
        _rewrite_flightbox_head(pathlib.Path("inconsistent.flightbox"), cryptainer_metadata=dict(a="forged"))
        pathlib.Path("unfinished.flightbox~").write_bytes(source_bytes[: -len(last_document_bytes)])
        pathlib.Path("cut.flightbox").write_bytes(source_bytes[: -len(last_document_bytes)])
        pathlib.Path("damaged.flightbox").write_bytes(source_bytes + b"\xff")
        before = _list_filenames()
        for source, expected_error in [
            ("inconsistent.flightbox", "cryptainer_metadata"),
            ("unfinished.flightbox~", "its cryptainer is unfinished"),
            ("cut.flightbox", "its cryptainer is unfinished"),
            ("damaged.flightbox", "Invalid item at offset %d" % len(source_bytes)),
        ]:
            result = _invoke_convert_format(runner, [source, "-o", "refused.crypt.cbor"])
            assert result.exit_code == 1, (source, result.stderr)
            assert "Flightbox file '%s' can't be unpacked" % source in result.stderr
            assert expected_error in result.stderr, (source, result.stderr)
        assert _list_filenames() == before

        # A flightbox file which is not one
        pathlib.Path("fake.flightbox").write_bytes(b"{}")
        result = _invoke_convert_format(runner, ["fake.flightbox"])
        assert result.exit_code == 1, result.stderr
        assert "doesn't start with the flightbox label" in result.stderr
        assert _list_filenames() == sorted(before + ["fake.flightbox"])
        os.remove("fake.flightbox")

        # A target equal to the source
        result = _invoke_convert_format(runner, ["x.flightbox", "-o", "x.flightbox", "--force"])
        assert result.exit_code == 1, result.stderr
        assert "only finished cryptainers can be written as flightbox files" in result.stderr
        assert pathlib.Path("x.flightbox").read_bytes() == source_bytes

        # Existing target files
        for name in ("x.crypt.cbor", "x.crypt.cbor.payload"):
            os.remove(name)
        pathlib.Path("x.crypt.cbor.payload").write_bytes(b"precious payload")
        result = _invoke_convert_format(runner, ["x.flightbox"])
        assert result.exit_code == 2, result.stderr
        assert "x.crypt.cbor.payload' already exists, use --force" in result.stderr
        assert not os.path.exists("x.crypt.cbor")
        assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == b"precious payload"
        pathlib.Path("x.crypt.cbor").write_bytes(b"precious cryptainer")
        result = _invoke_convert_format(runner, ["x.flightbox"])
        assert result.exit_code == 2, result.stderr
        assert "x.crypt.cbor' already exists, use --force" in result.stderr

        # A failure in the middle of the copy leaves no target, and keeps replaced targets
        def _fail_in_copy(filepath, output_stream):
            output_stream.write(b"some ciphertext")
            raise OSError("disk full")

        before = _list_filenames()
        with mock.patch("wacryptolib.cli.copy_flightbox_file_ciphertext", side_effect=_fail_in_copy):
            result = _invoke_convert_format(runner, ["x.flightbox", "-o", "new.crypt.cbor"])
            assert result.exit_code == 1, result.stderr
            assert "disk full" in result.stderr
            assert _list_filenames() == before
            result = _invoke_convert_format(runner, ["x.flightbox", "--force"])
            assert result.exit_code == 1, result.stderr
            assert _list_filenames() == before
        assert pathlib.Path("x.crypt.cbor").read_bytes() == b"precious cryptainer"
        assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == b"precious payload"

        # A source changed between its check and its copy
        def _copy_with_finding(filepath, output_stream):
            copied_content = copy_flightbox_file_ciphertext(filepath, output_stream)
            copied_content.findings.append("some finding")
            return copied_content

        from wacryptolib.cryptainer import copy_flightbox_file_ciphertext

        with mock.patch("wacryptolib.cli.copy_flightbox_file_ciphertext", side_effect=_copy_with_finding):
            result = _invoke_convert_format(runner, ["x.flightbox", "-o", "new.crypt.cbor"])
        assert result.exit_code == 1, result.stderr
        assert "changed while being unpacked" in result.stderr
        assert _list_filenames() == before

        # Forced unpacking replaces both targets
        result = _invoke_convert_format(runner, ["x.flightbox", "--force"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("x.crypt.cbor").read_bytes() == last_document_bytes
        assert pathlib.Path("x.crypt.cbor.payload").read_bytes() == content.payload_ciphertext
        assert _list_filenames() == before


def test_cli_convert_format_packs_flightbox_files(tmp_path):
    import tracemalloc

    from wacryptolib.cryptainer import (
        CRYPTAINER_STATES,
        OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER,
        dump_cryptainer_to_filesystem,
        load_cryptainer_from_filesystem,
        read_flightbox_file,
    )

    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    data_sample = os.urandom(int(2.5 * 1024 * 1024))

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("x").write_bytes(data_sample)
        result = runner.invoke(cli, base_args + ["encrypt", "x", "--format", "cbor"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        result = runner.invoke(cli, base_args + ["encrypt", "x", "-o", "inline", "--bundle"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        dump_to_json_file("conf.json", SIMPLE_CRYPTOCONF)
        conf_path = pathlib.Path("conf.json").resolve()
        os.chdir(cryptainer_storage)
        source_contents = {name: pathlib.Path(name).read_bytes() for name in _list_filenames()}
        assert sorted(source_contents) == ["inline.crypt.json", "x.crypt.cbor", "x.crypt.cbor.payload"]

        def _check_sources_unchanged():
            for name, source_content in source_contents.items():
                assert pathlib.Path(name).read_bytes() == source_content

        def _check_decryption(cryptainer_name):
            result = runner.invoke(
                cli, base_args + ["cryptainer", "decrypt", cryptainer_name, "-o", "-"], catch_exceptions=False
            )
            assert result.exit_code == 0, result.stderr
            assert result.stdout_bytes.endswith(data_sample)

        def _get_one_call_flightbox_bytes(cryptainer_name):
            reference_path = tmp_path / "reference.flightbox"
            dump_cryptainer_to_filesystem(reference_path, load_cryptainer_from_filesystem(cryptainer_name))
            reference_bytes = reference_path.read_bytes()
            os.remove(reference_path)
            return reference_bytes

        # Packing an offloaded cryptainer: the same bytes as the one-call writer, and no payload file
        result = _invoke_convert_format(runner, ["x.crypt.cbor", "-o", "x.flightbox"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames() == ["inline.crypt.json", "x.crypt.cbor", "x.crypt.cbor.payload", "x.flightbox"]
        assert pathlib.Path("x.flightbox").read_bytes() == _get_one_call_flightbox_bytes("x.crypt.cbor")
        assert read_flightbox_file("x.flightbox").findings == []
        _check_sources_unchanged()
        _check_decryption("x.flightbox")

        # Packing an inline Extended JSON cryptainer, in another letter case
        result = _invoke_convert_format(runner, ["inline.crypt.json", "-o", "Inline.FLIGHTBOX"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "Inline.flightbox" in _list_filenames() and "Inline.FLIGHTBOX" not in _list_filenames()
        content = read_flightbox_file("Inline.flightbox")
        assert content.findings == [] and content.document_count == 2
        assert content.cryptainer["payload_ciphertext_struct"] == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER
        inline_cryptainer = load_from_json_bytes(source_contents["inline.crypt.json"])
        assert content.payload_ciphertext == inline_cryptainer["payload_ciphertext_struct"]["ciphertext_value"]
        assert pathlib.Path("Inline.flightbox").read_bytes() == _get_one_call_flightbox_bytes("inline.crypt.json")
        _check_decryption("Inline.flightbox")

        # Round trip, byte for byte
        result = _invoke_convert_format(runner, ["x.flightbox", "-o", "rt.crypt.cbor"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("rt.crypt.cbor").read_bytes() == source_contents["x.crypt.cbor"]
        assert pathlib.Path("rt.crypt.cbor.payload").read_bytes() == source_contents["x.crypt.cbor.payload"]

        # Refused sources: a cryptoconf, a STARTED cryptainer, an invalid cryptainer, a flightbox file
        shutil.copyfile(conf_path, "conf.json")
        started_cryptainer = dict(load_from_cbor_bytes(source_contents["x.crypt.cbor"]))
        started_cryptainer["cryptainer_state"] = CRYPTAINER_STATES.STARTED
        pathlib.Path("started.crypt.cbor~").write_bytes(dump_to_cbor_bytes(started_cryptainer))
        invalid_cryptainer = dict(load_from_cbor_bytes(source_contents["x.crypt.cbor"]))
        del invalid_cryptainer["payload_cipher_layers"]
        pathlib.Path("invalid.crypt.cbor").write_bytes(dump_to_cbor_bytes(invalid_cryptainer))
        shutil.copyfile("x.crypt.cbor.payload", "invalid.crypt.cbor.payload")
        before = _list_filenames()
        for source in ("conf.json", "started.crypt.cbor~", "invalid.crypt.cbor", "x.flightbox"):
            result = _invoke_convert_format(runner, [source, "-o", "refused.flightbox"])
            assert result.exit_code == 1, (source, result.stderr)
            assert "only finished cryptainers can be written as flightbox files" in result.stderr, result.stderr
        assert _list_filenames() == before

        # Missing source payload
        shutil.copyfile("x.crypt.cbor", "orphan.crypt.cbor")
        result = _invoke_convert_format(runner, ["orphan.crypt.cbor", "-o", "orphan.flightbox"])
        assert result.exit_code == 1, result.stderr
        assert "Offloaded payload file 'orphan.crypt.cbor.payload' of the document is missing" in result.stderr
        assert _list_filenames() == sorted(before + ["orphan.crypt.cbor"])
        os.remove("orphan.crypt.cbor")

        # Existing target, then forced replacement
        pathlib.Path("x.flightbox").write_bytes(b"precious flightbox file")
        result = _invoke_convert_format(runner, ["x.crypt.cbor", "-o", "x.flightbox"])
        assert result.exit_code == 2, result.stderr
        assert "x.flightbox' already exists, use --force" in result.stderr
        assert pathlib.Path("x.flightbox").read_bytes() == b"precious flightbox file"

        # A failure in the middle of the copy leaves no target, and keeps a replaced target
        def _fail_after_one_block(filepath, chunk_size=1024 * 1024):
            yield b"first block"
            raise OSError("disk full")

        with mock.patch("wacryptolib.cli.iter_file_blocks", side_effect=_fail_after_one_block):
            result = _invoke_convert_format(runner, ["x.crypt.cbor", "-o", "new.flightbox"])
            assert result.exit_code == 1, result.stderr
            assert "disk full" in result.stderr
            assert _list_filenames() == before
            result = _invoke_convert_format(runner, ["x.crypt.cbor", "-o", "x.flightbox", "--force"])
            assert result.exit_code == 1, result.stderr
            assert _list_filenames() == before
        assert pathlib.Path("x.flightbox").read_bytes() == b"precious flightbox file"

        result = _invoke_convert_format(runner, ["x.crypt.cbor", "-o", "x.flightbox", "--force"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("x.flightbox").read_bytes() == _get_one_call_flightbox_bytes("x.crypt.cbor")
        assert _list_filenames() == before

        # Like other flightbox writers, packing writes "<target>~", then renames it, without replacing any file
        # unless --force is given
        from wacryptolib.cryptainer import _flightbox_file

        expected_bytes = _get_one_call_flightbox_bytes("x.crypt.cbor")
        renamings = []

        def _spy(function_name, real_function):
            def _rename(source, target):
                renamings.append((function_name, os.path.basename(source), os.path.basename(target)))
                assert os.path.getsize(source) == len(expected_bytes)
                return real_function(source, target)

            return _rename

        with mock.patch.object(_flightbox_file.os, "replace", side_effect=_spy("replace", os.replace)):
            with mock.patch.object(
                _flightbox_file,
                "_rename_without_replacing",
                side_effect=_spy("rename_without_replacing", _flightbox_file._rename_without_replacing),
            ):
                for force_args, function_name in [([], "rename_without_replacing"), (["--force"], "replace")]:
                    del renamings[:]
                    result = _invoke_convert_format(
                        runner, ["x.crypt.cbor", "-o", "renamed.flightbox"] + force_args, catch_exceptions=False
                    )
                    assert result.exit_code == 0, result.stderr
                    assert renamings == [(function_name, "renamed.flightbox~", "renamed.flightbox")]
                    assert pathlib.Path("renamed.flightbox").read_bytes() == expected_bytes
                    os.remove("renamed.flightbox")
        assert _list_filenames() == before

        # The leftover "<target>~" of a recording is a target file too: refused without --force, then replaced
        pathlib.Path("new.flightbox~").write_bytes(b"leftover of a recording")
        result = _invoke_convert_format(runner, ["x.crypt.cbor", "-o", "new.flightbox"])
        assert result.exit_code == 2, result.stderr
        assert "new.flightbox~' already exists, use --force" in result.stderr
        assert pathlib.Path("new.flightbox~").read_bytes() == b"leftover of a recording"
        assert _list_filenames() == sorted(before + ["new.flightbox~"])
        result = _invoke_convert_format(runner, ["x.crypt.cbor", "-o", "new.flightbox", "--force"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("new.flightbox").read_bytes() == expected_bytes
        assert _list_filenames() == sorted(before + ["new.flightbox"])
        os.remove("new.flightbox")

        # Without --force, a target appearing during the writing, or a temporary file appearing before it, is kept
        real_prepare = _flightbox_file._prepare_one_call_flightbox_file
        for appearing_name in ("new.flightbox", "new.flightbox~"):

            def _prepare_and_make_file_appear(*args, **kwargs):
                prepared = real_prepare(*args, **kwargs)
                if appearing_name.endswith("~"):  # Before the creation of the temporary file
                    pathlib.Path(appearing_name).write_bytes(b"appeared")
                    return prepared
                head_bytes, ciphertext_blocks, tail_bytes = prepared

                def _blocks():  # While the chunks are written
                    yield from ciphertext_blocks
                    pathlib.Path(appearing_name).write_bytes(b"appeared")

                return head_bytes, _blocks(), tail_bytes

            with mock.patch.object(
                _flightbox_file, "_prepare_one_call_flightbox_file", side_effect=_prepare_and_make_file_appear
            ):
                result = _invoke_convert_format(runner, ["x.crypt.cbor", "-o", "new.flightbox"])
            assert result.exit_code == 2, (appearing_name, result.stderr)
            assert "Target file '%s' already exists, use --force" % appearing_name in result.stderr, result.stderr
            assert pathlib.Path(appearing_name).read_bytes() == b"appeared"
            assert _list_filenames() == sorted(before + [appearing_name])  # Nothing else left
            os.remove(appearing_name)

        # The payload file is streamed into chunks, never held in memory
        shutil.copyfile("x.crypt.cbor", "big.crypt.cbor")
        with open("big.crypt.cbor.payload", "wb") as big_payload:
            for _ in range(24):
                big_payload.write(os.urandom(1024 * 1024))
        tracemalloc.start()
        try:
            result = _invoke_convert_format(runner, ["big.crypt.cbor", "-o", "big.flightbox"], catch_exceptions=False)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert result.exit_code == 0, result.stderr
        assert peak < 8 * 1024 * 1024, peak
        assert read_flightbox_file("big.flightbox", include_payload_ciphertext=False).ciphertext_size == 24 * 1024**2


# "Cafe" with an acute accent: U+00E9 in NFC, "e" and U+0301 in NFD
_NFC_CAFE = "Caf\xe9"
_NFD_CAFE = "Cafe\u0301"


def _has_decomposed_name(directory="."):
    return any("\u0301" in name for name in os.listdir(directory))


def _filesystem_distinguishes_normalization_forms(directory):
    probe_dir = pathlib.Path(directory) / "nfc_probe"
    probe_dir.mkdir()
    try:
        (probe_dir / _NFC_CAFE).write_bytes(b"")
        (probe_dir / _NFD_CAFE).write_bytes(b"")
        return len(os.listdir(probe_dir)) == 2
    finally:
        shutil.rmtree(probe_dir)


def test_cli_encrypt_creates_nfc_names(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("data.txt").write_bytes(b"some data")

        # NFD output basename, with a premature cryptainer suffix in uppercase
        result = runner.invoke(
            cli, base_args + ["encrypt", "data.txt", "-o", _NFD_CAFE + ".CRYPT"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert _list_filenames(cryptainer_storage) == [_NFC_CAFE + ".crypt.json", _NFC_CAFE + ".crypt.json.payload"]

        # The overwrite check uses the NFC name, whatever the form of the given basename
        for output_basename in (_NFD_CAFE, _NFC_CAFE):
            result = runner.invoke(cli, base_args + ["encrypt", "data.txt", "-o", output_basename])
            assert result.exit_code == 2, result.stderr
            assert "%s.crypt.json' already exists" % _NFC_CAFE in result.stderr
        result = runner.invoke(
            cli, base_args + ["encrypt", "data.txt", "-o", _NFD_CAFE, "--force"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert len(_list_filenames(cryptainer_storage)) == 2

        # An NFD-named input file, read under its given name, without output basename
        nfd_input_name = _NFD_CAFE + ".txt"
        pathlib.Path(nfd_input_name).write_bytes(b"nfd named data")
        result = runner.invoke(cli, base_args + ["encrypt", nfd_input_name], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _NFC_CAFE + ".txt.crypt.json" in _list_filenames(cryptainer_storage)
        assert not _has_decomposed_name(cryptainer_storage)

        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", _NFC_CAFE + ".txt.crypt.json", "-o", "-"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert result.stdout_bytes == b"nfd named data"


@pytest.mark.skipif(sys.platform != "win32", reason="Alternate data streams exist on Windows only")
def test_cli_encrypt_refuses_colons_in_basenames_on_windows(tmp_path):
    # On NTFS, "name:stream" opens the alternate data stream "stream" of the file "name", creating it if needed
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("data.txt").write_bytes(b"some data")
        pathlib.Path(cryptainer_storage, "existing").write_bytes(b"previous")
        for output_basename in ("ab:c", "existing:c", "rec_20:43.crypt.json"):
            for file_format in ("json", "flightbox"):
                result = runner.invoke(
                    cli, base_args + ["encrypt", "data.txt", "-o", output_basename, "--format", file_format]
                )
                assert result.exit_code == 2, result.stderr
                assert "basename must be a file name, without path separators (nor colons, on Windows)" in (
                    result.stderr
                )
                assert _list_filenames(cryptainer_storage) == ["existing"]

        # A stream of an input file can be encrypted, but its name can't be the output basename
        with open("data.txt:stream", "wb") as stream:
            stream.write(b"stream data")
        result = runner.invoke(cli, base_args + ["encrypt", "data.txt:stream"])
        assert result.exit_code == 2, result.stderr
        assert "use -o" in result.stderr
        assert _list_filenames(cryptainer_storage) == ["existing"]
        result = runner.invoke(cli, base_args + ["encrypt", "data.txt:stream", "-o", "clip"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert sorted(_list_filenames(cryptainer_storage)) == ["clip.crypt.json", "clip.crypt.json.payload", "existing"]
        assert pathlib.Path(cryptainer_storage, "existing").read_bytes() == b"previous"


_OUTPUT_BASENAME_ERROR_TEXT = "basename must be a file name, without path separators (nor colons, on Windows)"


def _check_clean_usage_error(result, expected_text):
    assert result.exit_code == 2, (result.stderr, result.exc_info)
    assert isinstance(result.exception, SystemExit), result.exc_info  # Not a traceback
    assert expected_text in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_encrypt_refuses_nul_in_basenames(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("data.txt").write_bytes(b"some data")
        for file_format in ("json", "flightbox"):
            result = runner.invoke(cli, base_args + ["encrypt", "data.txt", "-o", "a\x00b", "--format", file_format])
            _check_clean_usage_error(result, _OUTPUT_BASENAME_ERROR_TEXT)
            assert _list_filenames(cryptainer_storage) == []


@pytest.mark.parametrize(
    "output_basename, extra_args",
    [
        ("", []),
        (".crypt", []),
        (".crypt.json", []),
        (".FLIGHTBOX", ["--format", "cbor"]),
        ("..crypt", []),
        ("...crypt.cbor", []),
    ],
)
def test_cli_encrypt_refuses_basenames_left_empty_by_suffix_removal(tmp_path, output_basename, extra_args):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("data.bin").write_bytes(b"some data")
        result = runner.invoke(cli, base_args + ["encrypt", "data.bin", "-o", output_basename] + extra_args)
        _check_clean_usage_error(result, _OUTPUT_BASENAME_ERROR_TEXT)
        assert _list_filenames(cryptainer_storage) == []  # Not named after the input file either


def test_cli_cryptainer_commands_check_the_names_they_are_given(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("data.bin").write_bytes(b"some data")
        result = runner.invoke(cli, base_args + ["encrypt", "data.bin", "-o", "x"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        # A real cryptainer in the parent of the storage directory, which "../x.crypt.json" would designate
        for name in ("x.crypt.json", "x.crypt.json.payload"):
            shutil.copyfile(cryptainer_storage / name, tmp_path / name)
        outside_snapshot = {name: (tmp_path / name).read_bytes() for name in ("x.crypt.json", "x.crypt.json.payload")}
        cwd_snapshot = _list_filenames()
        parent_snapshot = _list_filenames(tmp_path)

        for command in ("decrypt", "delete", "summarize", "validate"):
            result = runner.invoke(cli, base_args + ["cryptainer", command, "../x.crypt.json"])
            _check_clean_usage_error(result, "../x.crypt.json")
            assert _list_filenames() == cwd_snapshot  # No decrypted output
            assert _list_filenames(tmp_path) == parent_snapshot  # Nothing read into a file, nor deleted
            for name, content in outside_snapshot.items():
                assert (tmp_path / name).read_bytes() == content

        for command in ("decrypt", "delete", "summarize", "validate"):
            for name in (".", "..", "x\x00.crypt.json"):
                result = runner.invoke(cli, base_args + ["cryptainer", command, name])
                _check_clean_usage_error(result, "Cryptainer name must be a file name")

        if sys.platform == "win32":
            result = runner.invoke(cli, base_args + ["cryptainer", "validate", "ab:c.crypt.json"])
            _check_clean_usage_error(result, "ab:c.crypt.json")

        # A missing cryptainer is reported without a traceback
        for command in ("summarize", "validate"):
            result = runner.invoke(cli, base_args + ["cryptainer", command, "nope.crypt.json"])
            assert result.exit_code != 0, result.stderr
            assert isinstance(result.exception, SystemExit), result.exc_info
            assert "nope.crypt.json" in result.stderr
            assert "Traceback" not in result.stderr

        assert sorted(_list_filenames(cryptainer_storage)) == ["x.crypt.json", "x.crypt.json.payload"]


def test_cli_output_files_get_nfc_names(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    distinguishes_forms = _filesystem_distinguishes_normalization_forms(tmp_path)

    with runner.isolated_filesystem(temp_dir=tmp_path):
        pathlib.Path("data.txt").write_bytes(b"some data")
        result = runner.invoke(cli, base_args + ["encrypt", "data.txt", "-o", "clip"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr

        # The directory part of an output path designates an existing directory, and is kept as given
        os.mkdir("out")
        nfd_dir = "\xc9te\u0301"  # Partly decomposed, unlike its NFC form
        os.mkdir(nfd_dir)

        # cryptainer decrypt --output-file
        for output_dir in ("out", nfd_dir):
            result = runner.invoke(
                cli,
                base_args + ["cryptainer", "decrypt", "clip.crypt.json", "-o", os.path.join(output_dir, _NFD_CAFE + ".txt")],
                catch_exceptions=False,
            )
            assert result.exit_code == 0, result.stderr
            assert os.listdir(output_dir) == [_NFC_CAFE + ".txt"]
            assert pathlib.Path(output_dir, _NFC_CAFE + ".txt").read_bytes() == b"some data"
        if distinguishes_forms:
            assert sorted(os.listdir(".")) == sorted(["data.txt", "out", nfd_dir])  # No NFC directory created

        # The overwrite check uses the NFC name
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "clip.crypt.json", "-o", os.path.join("out", _NFD_CAFE + ".txt")]
        )
        assert result.exit_code == 2, result.stderr
        assert "already exists" in result.stderr

        # STDOUT is unaffected
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", "clip.crypt.json", "-o", "-"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert result.stdout_bytes == b"some data"

        # The default output name, derived from the given cryptainer name, is in NFC too
        result = runner.invoke(
            cli, base_args + ["encrypt", "data.txt", "-o", _NFC_CAFE + ".bin"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        result = runner.invoke(
            cli, base_args + ["cryptainer", "decrypt", _NFD_CAFE + ".bin.crypt.json"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path(_NFC_CAFE + ".bin").read_bytes() == b"some data"
        if distinguishes_forms:
            assert _NFD_CAFE + ".bin" not in os.listdir(".")

        # cryptoconf generate-simple --output-file
        for output_dir in ("out", nfd_dir):
            result = runner.invoke(
                cli,
                [
                    "cryptoconf",
                    "generate-simple",
                    "-o",
                    os.path.join(output_dir, _NFD_CAFE + ".CBOR"),
                    "add-payload-cipher-layer",
                    "--sym-cipher-algo",
                    "aes_eax",
                    "add-key-cipher-layer",
                    "--asym-cipher-algo",
                    "RSA_OAEP",
                    "--trustee-type",
                    "local_keyfactory",
                ],
                catch_exceptions=False,
            )
            assert result.exit_code == 0, result.stderr
            assert _NFC_CAFE + ".cbor" in os.listdir(output_dir)
            if distinguishes_forms:
                assert _NFD_CAFE + ".cbor" not in os.listdir(output_dir)

        # convert-format --output, and its default target derived from an NFD source name
        nfd_source = os.path.join("out", _NFD_CAFE + "-conf.json")
        dump_to_json_file(nfd_source, SIMPLE_CRYPTOCONF)
        result = _invoke_convert_format(
            runner, [nfd_source, "-o", os.path.join(nfd_dir, _NFD_CAFE + "-other.CBOR")], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        assert _NFC_CAFE + "-other.cbor" in os.listdir(nfd_dir)
        result = _invoke_convert_format(runner, [nfd_source], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _NFC_CAFE + "-conf.cbor" in os.listdir("out")
        if distinguishes_forms:  # Only the source, untouched, has an NFD name
            assert [name for name in os.listdir("out") if "\u0301" in name] == [_NFD_CAFE + "-conf.json"]

        # An unpacked flightbox file, whose default target names are derived from its NFD name
        result = runner.invoke(
            cli, base_args + ["encrypt", "data.txt", "-o", "packed", "--format", "flightbox"], catch_exceptions=False
        )
        assert result.exit_code == 0, result.stderr
        nfd_flightbox = os.path.join("out", _NFD_CAFE + ".flightbox")
        shutil.copyfile(os.path.join(cryptainer_storage, "packed.flightbox"), nfd_flightbox)
        result = _invoke_convert_format(runner, [nfd_flightbox], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _NFC_CAFE + ".crypt.cbor" in os.listdir("out")
        assert _NFC_CAFE + ".crypt.cbor.payload" in os.listdir("out")


def test_cli_cryptainer_commands_find_nfd_names(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    storage = CryptainerStorage(cryptainer_storage, keystore_pool=FilesystemKeystorePool(keystore_pool_path), default_cryptoconf=SIMPLE_CRYPTOCONF)
    storage.encrypt_file("clip", payload=b"nfd content", cryptainer_metadata=None)
    for suffix in ("", ".payload"):  # Renamed to NFD, as if copied from another system
        os.rename(cryptainer_storage / ("clip.crypt.json" + suffix), cryptainer_storage / (_NFD_CAFE + ".crypt.json" + suffix))

    nfc_name = _NFC_CAFE + ".crypt.json"
    with runner.isolated_filesystem(temp_dir=tmp_path):
        result = runner.invoke(cli, base_args + ["cryptainer", "list", "--format", "json"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert [entry["name"] for entry in load_from_json_str(result.stdout)] == [_NFD_CAFE + ".crypt.json"]

        for command in (["validate", nfc_name], ["summarize", nfc_name], ["decrypt", nfc_name, "-o", "-"]):
            result = runner.invoke(cli, base_args + ["cryptainer"] + command, catch_exceptions=False)
            assert result.exit_code == 0, (command, result.stderr)
        assert result.stdout_bytes == b"nfd content"

        result = runner.invoke(cli, base_args + ["cryptainer", "delete", nfc_name], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert _list_filenames(cryptainer_storage) == []


def test_cli_cryptainer_commands_with_ambiguous_names(tmp_path):
    if not _filesystem_distinguishes_normalization_forms(tmp_path):
        pytest.skip("This filesystem can't hold two names which differ only by their normalization form")
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    nfd_name = "E\u0301te\u0301.crypt.json"
    nfc_name = "\xc9t\xe9.crypt.json"
    mixed_name = "\xc9te\u0301.crypt.json"  # Matches neither name exactly
    storage = CryptainerStorage(cryptainer_storage, keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF)
    for name in (nfd_name, nfc_name):  # Renamed, since new names are in NFC
        storage.encrypt_file("clip", payload=b"content", cryptainer_metadata=None)
        for suffix in ("", ".payload"):
            os.rename(cryptainer_storage / ("clip.crypt.json" + suffix), cryptainer_storage / (name + suffix))
    filenames = _list_filenames(cryptainer_storage)
    assert len(filenames) == 4

    with runner.isolated_filesystem(temp_dir=tmp_path):
        for command in (["validate"], ["summarize"], ["delete"], ["decrypt", "-o", "-"]):
            result = runner.invoke(cli, base_args + ["cryptainer", command[0], mixed_name] + command[1:])
            assert result.exit_code in (1, 2), (command, result.stderr)
            assert "several ones in another Unicode normalization form" in result.stderr, (command, result.stderr)
            assert repr(nfd_name) in result.stderr and repr(nfc_name) in result.stderr
        assert _list_filenames(cryptainer_storage) == filenames


# --- Encryption limits (limit-cryptoconf-nesting-and-size) ---


def test_cli_cryptoconf_validate_applies_nesting_cap_and_warns_about_size(tmp_path):
    from test_wacryptolib_cryptainer import _get_alternating_nested_cryptoconf

    runner = _get_cli_runner()
    deep_cryptoconf_file = tmp_path / "deep_cryptoconf.json"
    dump_to_json_file(deep_cryptoconf_file, _get_alternating_nested_cryptoconf(9))

    result = runner.invoke(cli, ["cryptoconf", "validate", str(deep_cryptoconf_file)], catch_exceptions=False)
    assert result.exit_code == 2, result.stderr
    assert "deep_cryptoconf.json' is invalid" in result.stderr
    assert "nesting depth 9 exceeds the limit of 8" in result.stderr
    assert "Traceback" not in result.stderr

    for max_depth, expected_exit_code in [("9", 0), ("12", 0), ("8", 2), ("0", 2), ("abc", 2)]:
        result = runner.invoke(
            cli,
            ["cryptoconf", "validate", "--max-key-cipher-nesting-depth", max_depth, str(deep_cryptoconf_file)],
            catch_exceptions=False,
        )
        assert result.exit_code == expected_exit_code, (max_depth, result.stderr)
        assert "Traceback" not in result.stderr

    # Size estimates are logged, and a warning names the key ciphertext format exceeding the default bound
    rsa_layer = dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    for chain_length, is_json_above_bound in [(1, False), (4, True)]:
        cryptoconf_file = tmp_path / ("rsa_chain_%d.json" % chain_length)
        dump_to_json_file(
            cryptoconf_file,
            dict(
                payload_cipher_layers=[
                    dict(
                        payload_cipher_algo="AES_CBC",
                        key_cipher_layers=[rsa_layer] * chain_length,
                        payload_ciphertext_signatures=[],
                    )
                ]
            ),
        )
        result = runner.invoke(cli, ["-v", "DEBUG", "cryptoconf", "validate", str(cryptoconf_file)], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        assert "is valid" in result.stderr
        assert "estimated without metadata" in result.stderr and "WA-CBOR key ciphertexts (cbor), estimated" in result.stderr
        json_warning = "with Extended JSON key ciphertexts (json), its key ciphertexts would exceed the default bound"
        assert (json_warning in result.stderr) == is_json_above_bound
        assert "with WA-CBOR key ciphertexts (cbor), its key ciphertexts would exceed" not in result.stderr
    assert "total key ciphertext size of 4403 bytes with Extended JSON key ciphertexts" in runner.invoke(
        cli, ["-v", "DEBUG", "cryptoconf", "validate", str(tmp_path / "rsa_chain_1.json")]
    ).stderr


def test_cli_encrypt_applies_encryption_limits(tmp_path):
    from test_wacryptolib_cryptainer import _get_alternating_nested_cryptoconf

    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()
    deep_cryptoconf_file = tmp_path / "deep_cryptoconf.json"
    dump_to_json_file(deep_cryptoconf_file, _get_alternating_nested_cryptoconf(9, leaf_algo="ECIES_X25519"))
    invalid_cryptoconf_file = tmp_path / "invalid_cryptoconf.json"
    dump_to_json_file(invalid_cryptoconf_file, {})

    with runner.isolated_filesystem():
        pathlib.Path("report.txt").write_bytes(b"content")

        def _encrypt(*extra_args):
            return runner.invoke(cli, base_args + ["encrypt", "report.txt", "-o", "report"] + list(extra_args))

        for extra_args, expected_messages in [
            (
                ["-c", str(deep_cryptoconf_file)],
                ["deep_cryptoconf.json' is invalid", "depth 9 exceeds the limit of 8 (max_key_cipher_nesting_depth)"],
            ),
            (
                ["-c", str(deep_cryptoconf_file), "--format", "flightbox"],
                ["deep_cryptoconf.json' is invalid", "depth 9 exceeds the limit of 8"],
            ),
            (["-c", str(invalid_cryptoconf_file)], ["invalid_cryptoconf.json' is invalid", "payload_cipher_layers"]),
            (
                ["--max-total-key-ciphertext-size", "1000"],  # Default cryptoconf
                ["<example cryptoconf>' is invalid", "above the limit of 1000 (max_total_key_ciphertext_size)"],
            ),
            (["--max-key-cipher-nesting-depth", "0"], ["Invalid value for '--max-key-cipher-nesting-depth'"]),
            (["--max-total-key-ciphertext-size", "-5"], ["Invalid value for '--max-total-key-ciphertext-size'"]),
        ]:
            result = _encrypt(*extra_args)
            assert result.exit_code == 2, (extra_args, result.stderr)
            for expected_message in expected_messages:
                assert expected_message in result.stderr, (extra_args, result.stderr)
            assert "Traceback" not in result.stderr
            assert not any(cryptainer_storage.iterdir())

        # Raised limits
        result = _encrypt("-c", str(deep_cryptoconf_file), "--max-key-cipher-nesting-depth", "9")
        assert result.exit_code == 0, result.stderr
        assert sorted(path.name for path in cryptainer_storage.iterdir()) == [
            "report.crypt.json",
            "report.crypt.json.payload",
        ]
        result = runner.invoke(cli, base_args + ["cryptainer", "decrypt", "report.crypt.json", "-o", "decrypted.txt"])
        assert result.exit_code == 0, result.stderr
        assert pathlib.Path("decrypted.txt").read_bytes() == b"content"


# --- Strict Extended JSON reading (strict-extended-json-reading) ---


def test_cli_reads_cryptoconfs_and_converted_documents_strictly(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem():
        cryptoconf_text = dump_to_json_str(SIMPLE_CRYPTOCONF)
        duplicate_layers_text = '{"payload_cipher_layers": [], ' + cryptoconf_text[1:]
        pathlib.Path("conf.json").write_text(duplicate_layers_text, encoding="utf8")

        for command in [["cryptoconf", "validate", "conf.json"], ["cryptoconf", "summarize", "conf.json"]]:
            result = runner.invoke(cli, base_args + command)
            assert result.exit_code == 2, (command, result.stderr)
            assert "Couldn't load document file 'conf.json'" in result.stderr
            assert "Duplicate key 'payload_cipher_layers' in an Extended JSON object" in result.stderr
            assert "Traceback" not in result.stderr

        pathlib.Path("video.mp4").write_bytes(b"video content")
        pathlib.Path("nan_conf.json").write_text(
            cryptoconf_text[:-1] + ', "keychain_uid_float": NaN}', encoding="utf8"
        )
        result = runner.invoke(cli, base_args + ["encrypt", "video.mp4", "-c", "nan_conf.json"])
        assert result.exit_code == 2, result.stderr
        assert "Couldn't load document file 'nan_conf.json'" in result.stderr
        assert "Non-standard constant NaN in Extended JSON" in result.stderr
        assert "Traceback" not in result.stderr
        assert not any(cryptainer_storage.iterdir())

        pathlib.Path("meta.json").write_text('{"owner": "a", "devices": [{"id": 1, "id": 2}]}', encoding="utf8")
        result = runner.invoke(cli, base_args + ["convert-format", "meta.json", "-o", "meta.cbor"])
        assert result.exit_code == 1, result.stderr
        assert "Couldn't load document file 'meta.json'" in result.stderr
        assert "Duplicate key 'id' in an Extended JSON object" in result.stderr
        assert "Traceback" not in result.stderr
        assert not pathlib.Path("meta.cbor").exists()

        result = runner.invoke(cli, base_args + ["convert-format", "nan_conf.json"])
        assert result.exit_code == 1, result.stderr
        assert "Non-standard constant NaN" in result.stderr
        assert not pathlib.Path("nan_conf.cbor").exists()


def test_cli_cryptainer_commands_report_unparseable_cryptainers(tmp_path):
    base_args, keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    runner = _get_cli_runner()

    with runner.isolated_filesystem():
        pathlib.Path("data.txt").write_bytes(b"some data")
        result = runner.invoke(cli, base_args + ["encrypt", "data.txt", "-o", "x"], catch_exceptions=False)
        assert result.exit_code == 0, result.stderr
        cryptainer_path = cryptainer_storage / "x.crypt.json"
        cryptainer_text = cryptainer_path.read_text(encoding="utf8")
        cryptainer_uid = json.loads(cryptainer_text)["cryptainer_uid"]

        # Truncated cryptainer
        cryptainer_path.write_text(cryptainer_text[: len(cryptainer_text) // 2], encoding="utf8")
        result = runner.invoke(cli, base_args + ["cryptainer", "validate", "x.crypt.json"])
        assert result.exit_code == 2, result.stderr
        assert isinstance(result.exception, SystemExit)
        assert "Cryptainer file 'x.crypt.json' is invalid" in result.stderr
        assert "Traceback" not in result.stderr

        # Cryptainer whose root object holds cryptainer_uid twice
        cryptainer_path.write_text(
            '{"cryptainer_uid": %s, ' % json.dumps(cryptainer_uid) + cryptainer_text[1:], encoding="utf8"
        )
        for command, expected_message in [
            (["cryptainer", "validate", "x.crypt.json"], "Cryptainer file 'x.crypt.json' is invalid"),
            (["cryptainer", "summarize", "x.crypt.json"], "Couldn't load cryptainer 'x.crypt.json'"),
            (["cryptainer", "decrypt", "x.crypt.json", "-o", "decrypted.txt"], "x.crypt.json"),
        ]:
            result = runner.invoke(cli, base_args + command)
            assert result.exit_code != 0, (command, result.stdout)
            assert isinstance(result.exception, SystemExit), (command, result.exception)
            assert expected_message in result.stderr, (command, result.stderr)
            assert "Duplicate key 'cryptainer_uid' in an Extended JSON object" in result.stderr, command
            assert "Traceback" not in result.stderr
            assert "payload_cipher_layers" not in result.stdout  # No summary printed
        assert not pathlib.Path("decrypted.txt").exists()


# CRYPTOCONF STRUCTURE WARNINGS #


def _get_cryptoconf_with_rsa_oaep_layers(*key_cipher_layers):
    return dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=list(key_cipher_layers),
                payload_ciphertext_signatures=[],
            )
        ]
    )


def _get_rsa_oaep_layer():
    return dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)


def _get_same_key_shards_cryptoconf():
    return _get_cryptoconf_with_rsa_oaep_layers(
        dict(
            key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
            key_shared_secret_threshold=1,
            key_shared_secret_shards=[
                dict(key_cipher_layers=[_get_rsa_oaep_layer()]),
                dict(key_cipher_layers=[_get_rsa_oaep_layer()]),
            ],
        )
    )


def _get_structure_warning_lines(stderr, cryptoconf_file_name):
    return [
        line
        for line in stderr.splitlines()
        if "Cryptoconf file '%s': " % cryptoconf_file_name in line
        and ("only uses keys that" in line or "RSA_OAEP layers successively wrap" in line)
    ]


def test_cli_cryptoconf_structure_warnings(tmp_path):
    from wacryptolib.cli import SIMPLE_EXAMPLE_CRYPTOCONF

    runner = _get_cli_runner()
    same_key_path = tmp_path / "same_key.cryptoconf.json"
    dump_to_json_file(same_key_path, _get_same_key_shards_cryptoconf())
    chained_path = tmp_path / "chained.cryptoconf.cbor"
    chained_path.write_bytes(dump_to_cbor_bytes(_get_cryptoconf_with_rsa_oaep_layers(*[_get_rsa_oaep_layer()] * 3)))

    for cryptoconf_path, expected_parts in [
        (
            same_key_path,
            [
                "key_shared_secret_shards[1] of the shared secret at payload_cipher_layers[0].key_cipher_layers[0]",
                "key_shared_secret_shards[0]",
            ],
        ),
        (chained_path, ["3 RSA_OAEP layers", "recommended maximum of 2"]),
    ]:
        for command in ("validate", "summarize"):
            result = runner.invoke(cli, ["cryptoconf", command, str(cryptoconf_path)], catch_exceptions=False)
            assert result.exit_code == 0, result.stderr
            if command == "validate":
                assert "Cryptoconf file '%s' is valid" % cryptoconf_path in result.stderr
            else:
                assert "RSA_OAEP" in result.stdout  # The summary
            (warning_line,) = _get_structure_warning_lines(result.stderr, cryptoconf_path)
            assert warning_line.startswith("warning: ")
            for expected_part in expected_parts:
                assert expected_part in warning_line

    # An invalid cryptoconf whose shards share a key gives the validation error only
    invalid_cryptoconf = _get_same_key_shards_cryptoconf()
    invalid_cryptoconf["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_shared_secret_threshold"] = 3
    invalid_path = tmp_path / "invalid.cryptoconf.json"
    dump_to_json_file(invalid_path, invalid_cryptoconf)
    result = runner.invoke(cli, ["cryptoconf", "validate", str(invalid_path)])
    assert result.exit_code == 2
    assert "invalid.cryptoconf.json' is invalid" in result.stderr
    assert "only uses keys that" not in result.stderr
    result = runner.invoke(cli, ["cryptoconf", "summarize", str(invalid_path)])
    assert "only uses keys that" not in result.stderr  # "summarize" doesn't validate, and logs nothing more

    # The default cryptoconf of the CLI puts both shards on the same key, which "cryptoconf validate" reports
    default_path = tmp_path / "default.cryptoconf.json"
    dump_to_json_file(default_path, SIMPLE_EXAMPLE_CRYPTOCONF)
    result = runner.invoke(cli, ["cryptoconf", "validate", str(default_path)], catch_exceptions=False)
    assert result.exit_code == 0, result.stderr
    (warning_line,) = _get_structure_warning_lines(result.stderr, default_path)
    assert "key_shared_secret_shards[1] of the shared secret at payload_cipher_layers[0].key_cipher_layers[1]" in (
        warning_line
    )
    assert "RSA_OAEP key of the cryptainer's keychain of trustee local_keyfactory" in warning_line

    # But encryption with it, without a cryptoconf, keeps its single warning
    base_args, _keystore_pool_path, cryptainer_storage = _get_cli_base_args_for_folder_isolation(tmp_path)
    data_file = tmp_path / "data.txt"
    data_file.write_bytes(b"some data")
    result = runner.invoke(cli, base_args + ["encrypt", str(data_file), "-o", "data"], catch_exceptions=False)
    assert result.exit_code == 0, result.stderr
    assert "defaulting to simple and INSECURE example cryptoconf" in result.stderr
    assert "only uses keys that" not in result.stderr
    assert "RSA_OAEP layers successively wrap" not in result.stderr
    assert cryptainer_storage.joinpath("data.crypt.json").is_file()
