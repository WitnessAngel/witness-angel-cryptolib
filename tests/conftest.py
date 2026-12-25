import functools
import logging
from unittest.mock import patch

import pytest

logging.getLogger().setLevel(logging.DEBUG)

# Ensure that test scaffolding benefits from advanced assertions
pytest.register_assert_rewrite("wacryptolib.scaffolding")


@pytest.fixture(autouse=True, scope="session")
def monkeypatch_generate_keypair_for_tests():
    """
    Generation of RSA/DSA/ECC keys can be extremfly time-consuming, so we CACHE and
    reuse the same keys for most tests !
    """

    import wacryptolib.keygen

    original_generator = wacryptolib.keygen._do_generate_keypair
    wacryptolib.keygen.__original_do_generate_keypair = original_generator
    cached_generator = functools.lru_cache(maxsize=None)(original_generator)

    patcher = patch("wacryptolib.keygen._do_generate_keypair", cached_generator)
    wacryptolib.keygen.__original_do_generate_keypair_patcher = patcher  # To use stop()/start() in tests

    patcher.start()  # DO NOT use "with" statement here, else start/stop don't work anymore
    try:
        yield
    finally:  # Just for safety
        patcher.stop()


@pytest.fixture(autouse=True, scope="session")
def check_sanity_of_cryptainers_sealed_without_validation():
    """CryptainerEncryptor.encrypt_data() returns a ValidatedCryptainer without validating it, since a valid cryptoconf
    yields a valid cryptainer (finding CPY2-10 b, accepted): check that assumption on every cryptainer of the suite."""
    from wacryptolib.cryptainer import CryptainerEncryptor, ValidatedCryptainer, _validation, check_cryptainer_sanity

    original_encrypt_data = CryptainerEncryptor.encrypt_data
    original_validate_data_tree = _validation._validate_data_tree

    @functools.wraps(original_encrypt_data)
    def encrypt_data_and_check_sanity(self, *args, **kwargs):
        cryptainer = original_encrypt_data(self, *args, **kwargs)
        assert isinstance(cryptainer, ValidatedCryptainer), type(cryptainer)
        # With the original schema validation, so that the tests counting validations don't count this one
        with patch.object(_validation, "_validate_data_tree", original_validate_data_tree):
            check_cryptainer_sanity(cryptainer)  # Strict validation, inline payload required
        return cryptainer

    with patch.object(CryptainerEncryptor, "encrypt_data", encrypt_data_and_check_sanity):
        yield


@pytest.fixture(autouse=True, scope="session")
def check_compatibility_corpus_untouched():
    """The frozen compatibility/ corpus must never be modified by tests (keystore pools are used from copies)."""
    from _compatibility_corpus import snapshot_corpus

    snapshot_before = snapshot_corpus()
    yield
    snapshot_after = snapshot_corpus()
    changed_paths = sorted(set(snapshot_before.items()) ^ set(snapshot_after.items()))
    assert not changed_paths, "Tests modified the compatibility corpus: %s" % sorted({path for path, _ in changed_paths})


def get_error_entries_besides_unauthenticated_payload(operation_report) -> list:
    """Return the error entries of a decryption report, except the warning about a payload which nothing
    authenticates (e.g. an AES_CBC-only and unsigned cryptainer), checked by dedicated tests."""
    from wacryptolib.cryptainer import UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE

    return [
        entry
        for entry in operation_report.get_error_entries()
        if entry["entry_message"] != UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE
    ]


def import_crypto_backend(name):
    """Import a crypto backend module directly (bypassing the backend selector), or skip the test."""
    import importlib

    try:
        if name == "pycryptodome":
            from Crypto.Cipher import AES  # Its import loads native code
        return importlib.import_module("wacryptolib._crypto_backend." + name)
    except (ImportError, OSError) as exc:
        pytest.skip("%s crypto backend is unavailable (missing %s)" % (name, getattr(exc, "name", None) or exc))


@pytest.fixture(params=[pytest.param("pycryptodome", marks=pytest.mark.requires_pycryptodome), "fallback"])
def backend(request):
    return import_crypto_backend(request.param)


@pytest.fixture(scope="module")
def both_backends():
    return import_crypto_backend("pycryptodome"), import_crypto_backend("fallback")
