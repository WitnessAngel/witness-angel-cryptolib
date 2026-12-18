Cryptainer
==========

This module provides utilities to write and read encrypted cryptainers, which themselves use
encryption/signing keys from trustees.


Cryptainer object processing
++++++++++++++++++++++++++++++

.. autofunction:: wacryptolib.cryptainer.encrypt_payload_into_cryptainer

.. autofunction:: wacryptolib.cryptainer.decrypt_payload_from_cryptainer

.. autofunction:: wacryptolib.cryptainer.extract_metadata_from_cryptainer

.. autofunction:: wacryptolib.cryptainer.get_cryptoconf_summary

.. autoclass:: wacryptolib.cryptainer.CryptainerEncryptionPipeline

.. autofunction:: wacryptolib.cryptainer.encrypt_payload_and_stream_cryptainer_to_filesystem


Validation utilities
+++++++++++++++++++++++++

.. autofunction:: wacryptolib.cryptainer.check_cryptainer_sanity

.. autofunction:: wacryptolib.cryptainer.check_cryptoconf_sanity

.. autofunction:: wacryptolib.cryptainer.ensure_validated_cryptoconf

.. autofunction:: wacryptolib.cryptainer.ensure_validated_cryptainer


Filesystem operations
+++++++++++++++++++++++++

.. autofunction:: wacryptolib.cryptainer.dump_cryptainer_to_filesystem

.. autofunction:: wacryptolib.cryptainer.load_cryptainer_from_filesystem

.. autofunction:: wacryptolib.cryptainer.delete_cryptainer_from_filesystem

.. autofunction:: wacryptolib.cryptainer.get_cryptainer_size_on_filesystem


Flightbox files
+++++++++++++++++++++++++

.. autofunction:: wacryptolib.cryptainer.read_flightbox_file

.. autoclass:: wacryptolib.cryptainer.FlightboxFileContent
    :members:

.. autofunction:: wacryptolib.cryptainer.write_flightbox_file

.. autofunction:: wacryptolib.cryptainer.write_flightbox_file_to_stream

.. autofunction:: wacryptolib.cryptainer.copy_flightbox_file_ciphertext


Decryption reports
+++++++++++++++++++++++++

.. autoclass:: wacryptolib.cryptainer.OperationReport
    :members:

.. autoclass:: wacryptolib.cryptainer.DecryptionErrorType
    :members:
    :undoc-members:


Cryptainer storage system
++++++++++++++++++++++++++++

.. autoclass:: wacryptolib.cryptainer.ReadonlyCryptainerStorage

.. autoclass:: wacryptolib.cryptainer.CryptainerStorage


Trustee operations
+++++++++++++++++++++++++

.. autofunction:: wacryptolib.cryptainer.get_trustee_proxy

.. autofunction:: wacryptolib.cryptainer.gather_trustee_dependencies

.. autofunction:: wacryptolib.cryptainer.request_decryption_authorizations
