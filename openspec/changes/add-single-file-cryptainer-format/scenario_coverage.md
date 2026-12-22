# Scenario coverage of the spec deltas (task 9.2)

Date: 2026-12-22, on branch `dev`.

How this list was made: each `#### Scenario:` of the 7 delta specs under `specs/` (177 scenarios, including the ones
repeated by MODIFIED requirements) was compared with the body of the tests, looking for assertions which check its
WHEN and THEN; names alone were not trusted. The test names were checked with `pytest --collect-only` on the six
test modules below; the suites themselves were not run for this list (task 9.1 runs them). The scenarios needing
the `2026_flightbox_files` generation were first marked "pending 8.3/8.4"; they were updated, with the rows "Suffixes
of cryptainer fixtures" and "Scenarios of a shared-secret cryptainer", once tasks 8.3 and 8.4 added the generation
and its tests.

Statuses: **covered**, **partly** (a part of the WHEN/THEN has no assertion, given in the notes), **pending 8.3/8.4**,
**uncovered**.

Test modules, abbreviated in the tables:

| Prefix | Module |
|---|---|
| `FB::` | `tests/test_wacryptolib_flightbox_file.py` |
| `CLI::` | `tests/test_wacryptolib_cli.py` |
| `CR::` | `tests/test_wacryptolib_cryptainer.py` |
| `KCF::` | `tests/test_wacryptolib_key_ciphertext_format.py` |
| `CF::` | `tests/test_compatibility_fixtures.py` (fixture checks in `tests/_compatibility_corpus.py`) |
| `UT::` | `tests/test_wacryptolib_utilities.py` |

`FB::test_flightbox_file_test_vectors_of_specification` checks each hex vector of
`docs/specifications/flightbox_file_format.md` (vector names given in the notes as "vector `x`").

## cbor-document-format

| Requirement | Scenario | Covering tests | Notes |
|---|---|---|---|
| Document format detected from the content | Unrecognized first byte | `UT::test_document_format_detection` | **partly**: `abc`, a lone BOM and BOM + whitespace + `[` are tested, but not BOM + whitespace followed by `x`, and not through a CLI command reading STDIN |
| Flightbox files are not documents | Flightbox file read as a document | `FB::test_document_reading_refuses_flightbox_content`, `FB::test_document_reading_refuses_flightbox_name`, `FB::test_filesystem_recognition_by_content` | covered: renamed `x.cbor` (with and without explicit format), and content without a name as read from STDIN (`detect_document_format`, `load_from_document_bytes`); the CLI pipe itself is not run |
| Document file writing format | Explicit format contradicting the extension | `UT::test_document_file_api` | covered (`conf3.JSON` with CBOR, `conf3.cbor` with JSON; nothing written) |
| Document file format recognition | Corpus asset without format extension | `UT::test_document_format_detection`, `UT::test_document_file_api`, `CLI::test_cli_convert_format_of_simple_documents` | covered |
| Document file format recognition | Extension in another letter case | `UT::test_document_file_api`, `UT::test_recognized_extension_normalization` | covered |
| Document file format recognition | CBOR read from STDIN | `CLI::test_cli_cryptoconf_readers_accept_both_file_formats` | covered (`cryptoconf validate -`, `summarize -`, `encrypt -c -`) |
| Document file format recognition | Mislabeled file refused | `UT::test_document_file_api`, `UT::test_document_format_detection`, `CLI::test_cli_cryptoconf_readers_accept_both_file_formats` | covered |

## cli-format-conversion

| Requirement | Scenario | Covering tests | Notes |
|---|---|---|---|
| Flightbox file unpacked by convert-format | Unpacking to the two-file WA-CBOR layout | `CLI::test_cli_convert_format_unpacks_flightbox_files` | covered (bytes of the last document, payload = chunk contents, source unchanged) |
| Flightbox file unpacked by convert-format | Unpacking a finished file under its temporary name | `CLI::test_cli_convert_format_unpacks_flightbox_files` | covered (`clip.flightbox~`, `recording~`) |
| Flightbox file unpacked by convert-format | Unpacking to Extended JSON | `CLI::test_cli_convert_format_unpacks_flightbox_files` | covered (`-o y.crypt.JSON`, decrypted) |
| Flightbox file unpacked by convert-format | Inconsistent source refused | `CLI::test_cli_convert_format_unpacks_flightbox_files` | covered (error names `cryptainer_metadata`, directory unchanged) |
| Flightbox file unpacked by convert-format | Unfinished source refused | `CLI::test_cli_convert_format_unpacks_flightbox_files` | covered (`unfinished.flightbox~` and `cut.flightbox`) |
| Cryptainer packed into a flightbox file | Packing an offloaded cryptainer | `CLI::test_cli_convert_format_packs_flightbox_files` | covered (same bytes as `dump_cryptainer_to_filesystem()`, no payload file, sources unchanged, decrypts) |
| Cryptainer packed into a flightbox file | Packing through a temporary file | `CLI::test_cli_convert_format_packs_flightbox_files` | covered (renaming spied; target or `~` file appearing during the write is kept, nothing else left) |
| Cryptainer packed into a flightbox file | Packing an inline JSON cryptainer | `CLI::test_cli_convert_format_packs_flightbox_files` | covered (`inline.crypt.json -o Inline.FLIGHTBOX`) |
| Cryptainer packed into a flightbox file | Round trip | `CLI::test_cli_convert_format_packs_flightbox_files` | covered (`rt.crypt.cbor` and its payload identical to the originals) |
| Cryptainer packed into a flightbox file | Source is not a finished cryptainer | `CLI::test_cli_convert_format_packs_flightbox_files` | covered (cryptoconf, `STARTED` cryptainer, invalid cryptainer, flightbox file) |
| Cryptainer packed into a flightbox file | Missing source payload | `CLI::test_cli_convert_format_packs_flightbox_files` | covered |
| Encrypt to a flightbox file | Encrypt to a flightbox file | `CLI::test_cli_encrypt_to_flightbox_file` | covered |
| Encrypt to a flightbox file | Bundle flag | `CLI::test_cli_encrypt_to_flightbox_file` | covered (`-o bundled --format FlightBox --bundle`) |
| Cryptainer commands report flightbox findings | Decrypting an inconsistent file | `CLI::test_cli_cryptainer_commands_with_flightbox_files` | **partly**: the report holds the `FLIGHTBOX_FILE_ERROR` entry naming `cryptainer_metadata`, but the payload is written only with `--allow-errors`; without it the command exits 1 and writes nothing, which the test asserts. The scenario contradicts the code (see the summary) |
| Cryptainer commands report flightbox findings | Validating an inconsistent file | `CLI::test_cli_cryptainer_commands_with_flightbox_files` | covered |
| Cryptainer commands report flightbox findings | Validating a consistent file | `CLI::test_cli_cryptainer_commands_with_flightbox_files` | covered |
| Summary without the ciphertext | Summarizing a big recording | `CLI::test_cli_cryptainer_commands_with_flightbox_files` | covered, on a 3 MiB file instead of 1 GiB: bytes read by `list` and `summarize` counted below 64 KiB, summary equal to the one of the last document |
| Source and target formats of convert-format | Cryptainer to flightbox file | `CLI::test_cli_convert_format_packs_flightbox_files` | covered |
| Writing of the convert-format target | WA-CBOR target written by the default writer | `CLI::test_cli_convert_format_of_simple_documents` | covered (`-o OTHER.CBOR` gives the `dump_to_cbor_bytes()` bytes in `OTHER.cbor`) |
| Payload file of a packed or unpacked document | No payload file for a flightbox target | `CLI::test_cli_convert_format_packs_flightbox_files` | covered with an offloaded `x.crypt.cbor` source rather than `x.crypt.json` |
| File format of a generated cryptoconf | CBOR cryptoconf written to STDOUT | `CLI::test_cli_cryptoconf_generate_simple_with_file_format` | covered |
| Display format option of listing and viewing commands | Display format of a listing | `CLI::test_cli_format_option_is_long_only`, `CLI::test_cli_encrypt_with_file_format`, `CLI::test_cli_cryptainer_commands_with_flightbox_files` | **partly**: the JSON listing is tested, the `--help` texts of `cryptainer list` and `encrypt` are not |
| Cryptainer suffix stripped from the encrypt basename | Premature flightbox suffix stripped | `CLI::test_cli_encrypt_to_flightbox_file` | covered (`-o Clip.FLIGHTBOX --format cbor` gives `Clip.crypt.cbor`) |
| Default output name of cryptainer decrypt | Flightbox file decrypted | `CLI::test_cli_encrypt_to_flightbox_file` | covered (also `Other.FLIGHTBOX` gives `Other`) |
| convert-format command | Cryptoconf to CBOR | `CLI::test_cli_convert_format_of_simple_documents` | covered |
| convert-format command | Unknown target extension | `CLI::test_cli_convert_format_of_simple_documents` | covered |
| convert-format command | Target extension in another letter case | `CLI::test_cli_convert_format_of_simple_documents` | covered |
| convert-format command | Same-format normalization | `CLI::test_cli_convert_format_of_cryptainers` | covered (`old.crypt -o old.crypt.json`) |
| Derived target name | JSON cryptainer | `CLI::test_cli_convert_format_of_cryptainers` | covered |
| Derived target name | Legacy cryptainer | `CLI::test_cli_convert_format_of_cryptainers` | covered |
| Derived target name | Source extension in another letter case | `CLI::test_cli_convert_format_of_simple_documents` | covered |
| Derived target name | Corpus-style name | `CLI::test_cli_convert_format_of_simple_documents` | covered |
| Derived target name | Flightbox file | `CLI::test_cli_convert_format_unpacks_flightbox_files` | covered with `x.flightbox` (and `Upper.FlightBox`) |
| Offloaded payload is copied | Offloaded cryptainer converted | `CLI::test_cli_convert_format_of_cryptainers` | covered |
| Offloaded payload is copied | Missing source payload | `CLI::test_cli_convert_format_of_cryptainers` | covered |
| Output format option of writing commands | Encrypt to CBOR | `CLI::test_cli_encrypt_with_file_format` | covered |
| Output format option of writing commands | Encrypt default | `CLI::test_cli_encrypt_with_file_format` | covered |
| Output format option of writing commands | Cryptoconf format from extension | `CLI::test_cli_cryptoconf_generate_simple_with_file_format` | covered |
| Output format option of writing commands | Contradicting format | `CLI::test_cli_cryptoconf_generate_simple_with_file_format` | covered |
| Output format option of writing commands | Cryptoconf extension in another letter case | `CLI::test_cli_cryptoconf_generate_simple_with_file_format` | covered (`conf2.CBOR` gives `conf2.cbor`) |
| Output format option of writing commands | Cryptoconf as flightbox file refused | `CLI::test_cli_encrypt_to_flightbox_file` | covered (with `-o conf.json`; usage error, nothing written) |
| CLI reads both formats | CBOR cryptoconf validated | `CLI::test_cli_cryptoconf_readers_accept_both_file_formats` | covered |
| CLI reads both formats | Decrypt default output name | `CLI::test_cli_encrypt_with_file_format` | covered |
| CLI reads both formats | Premature suffix stripped | `CLI::test_cli_encrypt_strips_premature_cryptainer_suffixes` | covered |
| CLI reads both formats | Premature suffix in another letter case | `CLI::test_cli_encrypt_strips_premature_cryptainer_suffixes` | covered |
| Recognized extensions in typed names | Created file gets a lowercase extension | `CLI::test_cli_convert_format_of_simple_documents` | covered with `-o OTHER.CBOR` (directory listed, no `OTHER.CBOR`) |
| Recognized extensions in typed names | Decrypted output file gets a lowercase extension | `CLI::test_cli_typed_input_and_output_names_get_lowercase_extensions` | covered |
| Recognized extensions in typed names | Cryptainer name derived from a typed input name | `CLI::test_cli_typed_input_and_output_names_get_lowercase_extensions` | covered |
| Recognized extensions in typed names | Existing file opened as typed | `CLI::test_cli_cryptoconf_readers_accept_both_file_formats` | covered (`UPPER.JSON`) |
| Recognized extensions in typed names | Flightbox target in another letter case | `CLI::test_cli_convert_format_packs_flightbox_files` | covered with `inline.crypt.json -o Inline.FLIGHTBOX` |

## cli-overwrite-protection

| Requirement | Scenario | Covering tests | Notes |
|---|---|---|---|
| Output files protected from overwriting | Packing into an existing flightbox file is refused | `CLI::test_cli_convert_format_packs_flightbox_files` | covered |
| Output files protected from overwriting | A leftover unfinished recording blocks packing | `CLI::test_cli_convert_format_packs_flightbox_files` | covered (`new.flightbox~`) |
| Output files protected from overwriting | Unpacking over an existing payload file is refused | `CLI::test_cli_convert_format_unpacks_flightbox_files` | covered |
| Target files of encrypt | Encrypting over an existing flightbox file is refused | `CLI::test_cli_encrypt_refuses_overwriting_flightbox_files` | covered |
| Target files of encrypt | A leftover unfinished recording blocks encryption | `CLI::test_cli_encrypt_refuses_overwriting_flightbox_files` | covered |
| Cryptainers in another format do not block encrypt | A CBOR cryptainer does not block a flightbox file | `CLI::test_cli_encrypt_refuses_overwriting_flightbox_files` | covered |
| Existing output files are never overwritten by default | Decrypting next to the original file is refused | `CLI::test_cli_decrypt_refuses_overwriting_existing_files` | covered with `video.mp4.crypt.json` rather than a legacy `video.mp4.crypt` |
| Existing output files are never overwritten by default | Decrypting to an existing explicit output file is refused | `CLI::test_cli_decrypt_refuses_overwriting_existing_files` | covered |
| Existing output files are never overwritten by default | Encrypting over an existing cryptainer is refused | `CLI::test_cli_encrypt_refuses_overwriting_existing_cryptainers` | covered |
| Existing output files are never overwritten by default | Encrypting over an existing CBOR cryptainer is refused | `CLI::test_cli_encrypt_overwrite_checks_per_file_format` | covered |
| Existing output files are never overwritten by default | A leftover offloaded payload file blocks encryption | `CLI::test_cli_encrypt_refuses_overwriting_existing_cryptainers`, `CLI::test_cli_encrypt_overwrite_checks_per_file_format` | covered (with and without `--bundle`) |
| Existing output files are never overwritten by default | A cryptainer in another format does not block encryption | `CLI::test_cli_encrypt_overwrite_checks_per_file_format` | covered |
| Existing output files are never overwritten by default | Generating a cryptoconf into an existing file is refused | `CLI::test_cli_cryptoconf_generate_simple_refuses_overwriting_existing_file` | covered |
| Existing output files are never overwritten by default | Converting into an existing file is refused | `CLI::test_cli_convert_format_of_simple_documents` | covered |
| Existing output files are never overwritten by default | New output files are written as before | `CLI::test_cli_decrypt_refuses_overwriting_existing_files`, `CLI::test_cli_encrypt_with_file_format`, `CLI::test_cli_cryptoconf_generate_simple_with_file_format`, `CLI::test_cli_convert_format_of_simple_documents` | covered |

## compatibility-fixtures

| Requirement | Scenario | Covering tests | Notes |
|---|---|---|---|
| Flightbox file fixtures | Finished flightbox file decrypted | `CF::test_compatibility_fixture` (`cryptainers/2026_flightbox_files/0[1-4]_*.flightbox`), `CF::test_corpus_holds_flightbox_files` | covered (each success scenario compares the payload with the plaintext, and `check_flightbox_report_entries` asserts that the report holds no `FLIGHTBOX_FILE_ERROR` entry, the sidecars expecting no finding) |
| Flightbox file fixtures | Amended flightbox file | `CF::test_amended_flightbox_file_fixture_holds_added_signature`, `CF::test_compatibility_fixture` (`cryptainers/2026_flightbox_files/04_amended_signature_added.flightbox`) | covered (the signature struct added by the amendment is in the cryptainer loaded, absent from the tail; no finding) |
| Flightbox file fixtures | Unfinished flightbox file | `CF::test_compatibility_fixture` (`cryptainers/2026_flightbox_files/05_unfinished_cut_in_chunk.flightbox`, `06_unfinished_cut_in_tail.flightbox`), `CF::test_flightbox_file_fixtures_load_as_their_sidecars_state` | covered (state `STARTED`, `expected_ciphertext_size`, and the `expected_load_findings` warnings, from the reader and as report entries of the standard loader; decryption refused) |
| Equivalent two-file and flightbox fixtures | Pair equivalence | `CF::test_compatibility_fixture` (`cryptainers/2026_flightbox_files/02_one_call.flightbox`, `02_one_call.crypt.cbor`), `CF::test_flightbox_file_fixture_pair_converted_by_cli` | covered (equal cryptainers; each asset written in the layout of the other, with `dump_cryptainer_to_filesystem` and with `convert-format`, in a temporary directory, is byte-identical to the committed one; the corpus is unchanged) |
| Inconsistent and damaged flightbox fixtures | Inconsistent flightbox file decrypted with an error entry | `CF::test_inconsistent_flightbox_file_fixture_decrypted_with_error_entry`, `CF::test_compatibility_fixture` (`cryptainers/2026_flightbox_files/07_inconsistent_tail_metadata.flightbox`, and `08_` to `12_`) | covered (decrypted as the sidecar states, the `FLIGHTBOX_FILE_ERROR` entry of `cryptainer_metadata` first in the report) |
| Inconsistent and damaged flightbox fixtures | Flightbox file refused | `CF::test_compatibility_fixture` (`cryptainers/2026_flightbox_files/13_` to `15_`), `CF::test_flightbox_file_fixtures_load_as_their_sidecars_state`, `CF::test_cryptainer_sidecar_schema_flightbox_expectations` | covered (loading, with and without the ciphertext, raises `FlightboxFileError` with the `expected_rejection` text) |
| Cryptainer fixtures named by format and generation | Suffixes of cryptainer fixtures | `CF::test_cryptainer_fixtures_named_by_format_and_generation`, `CF::test_corpus_fixture_kinds_from_asset_names` | covered (`.crypt` in the generations before `2026_cbor_pairs`, i.e. `MIXED_CASE_GENERATIONS`; `.crypt.json` / `.crypt.cbor` from it on, matching `document_format`; `.flightbox` in `2026_flightbox_files`) |
| Cryptainer fixtures with WA-CBOR key ciphertexts | Coverage of WA-CBOR key ciphertexts | `CF::test_corpus_holds_cbor_key_ciphertexts` | covered |
| Decryption scenarios of cryptainer fixtures | Sidecar of a finished cryptainer | `CF::test_compatibility_fixture` (sidecar schema), `CF::test_cryptainer_sidecar_schema_flightbox_expectations` | covered |
| Threshold scenarios of shared-secret cryptainer fixtures | Scenarios of a shared-secret cryptainer | `CF::test_shared_secret_cryptainer_fixtures_have_threshold_scenarios`, `CF::test_compatibility_fixture` | covered, with one frozen exception: `cryptainers/2026_post_quantum/07_pq_hybrid_offloaded.crypt` has no below-threshold scenario and is listed in the test, frozen fixtures being never altered (its sibling `07_pq_hybrid_shamir_authenticators.crypt` has one); secrets whose unprotected local shards alone reach the threshold (the 1-of-2 secret of `2026_post_quantum/pq_hybrid_cryptainer.crypt`) cannot be below it, so they need no such scenario |
| Fixtures use the library's own wire formats | Cryptainer fixture loads with the standard loader | `CF::test_compatibility_fixture` (`cryptainers/*`) | covered (`check_cryptainer_fixture` uses `load_cryptainer_from_filesystem`) |
| Fixtures use the library's own wire formats | CBOR cryptainer fixture loads with the standard loader | `CF::test_compatibility_fixture` (`cryptainers/2026_cbor_pairs/*.crypt.cbor`, `cryptainers/2026_cbor_key_ciphertexts/*.crypt.cbor`) | covered |
| Fixtures use the library's own wire formats | Keystore pool fixture opens as a pool | `CF::test_compatibility_fixture` (`keystores/*`) | covered |
| Fixtures use the library's own wire formats | Flightbox file fixture loads with the standard loader | `CF::test_compatibility_fixture` (`cryptainers/2026_flightbox_files/*.flightbox`), `CF::test_flightbox_file_fixtures_load_as_their_sidecars_state` | covered (`load_cryptainer_from_filesystem`, without conversion; no payload file exists) |
| Cryptainer generations stay decryptable | Cryptainer passes validation | `CF::test_compatibility_fixture` (`cryptainers/*`), `CF::test_cryptainer_validation_restricted_to_finished_fixtures_loaded_without_error` | covered (validation only for finished fixtures without `expected_rejection` nor `ERROR` finding; the second test checks which fixtures this selects) |
| Cryptainer generations stay decryptable | Successful decryption scenario | `CF::test_compatibility_fixture` (`cryptainers/*`) | covered |
| Cryptainer generations stay decryptable | Below-threshold scenario | `CF::test_compatibility_fixture` (Shamir cryptainers) | covered |
| Cryptainer generations stay decryptable | Cryptainer metadata preserved | `CF::test_compatibility_fixture` (`cryptainers/*`) | covered |
| Cryptainer generations stay decryptable | WA-CBOR key ciphertexts decrypted | `CF::test_compatibility_fixture` (`cryptainers/2026_cbor_key_ciphertexts/*`) | covered (`check_key_ciphertext_formats` loads them with `load_from_cbor_bytes()`) |

## cryptainer-file-naming

| Requirement | Scenario | Covering tests | Notes |
|---|---|---|---|
| Flightbox file renamed at finalization | Recording in progress | `FB::test_pipeline_flightbox_head_on_disk_before_the_ciphertext`, `FB::test_flightbox_storage_recording_stream` | covered |
| Flightbox file renamed at finalization | Recording finalized | `FB::test_pipeline_flightbox_append_only_and_finalized` | covered |
| Flightbox file renamed at finalization | Existing file kept until finalization | `FB::test_pipeline_flightbox_existing_file_kept_until_finalization`, `FB::test_stream_shortcut_leaves_nothing_on_source_failure` | covered (the existing file holds arbitrary bytes, not a finished flightbox file) |
| Flightbox storage writes single files | Offloading disabled | `FB::test_flightbox_storage_writes_single_files[False]` | covered |
| Flightbox storage writes single files | Recording stream | `FB::test_flightbox_storage_recording_stream` | covered |
| Cryptainers written to an explicit path | Explicit flightbox path | `FB::test_filesystem_explicit_flightbox_path` | covered |
| Actual file names of cryptainers | Listed name and payload file of a mixed-case cryptainer | `CR::test_cryptainer_storage_listing_of_suffixes_in_another_letter_case` | covered with `C.Crypt.Cbor` |
| Cryptainer filenames by format | Explicit legacy path | `CR::test_filesystem_cryptainer_explicit_legacy_path` | covered |
| Cryptainer filenames by format | Default storage writes JSON cryptainers | `CR::test_cryptainer_storage_format_setting[None]` | covered |
| Cryptainer filenames by format | CBOR storage writes CBOR cryptainers | `CR::test_cryptainer_storage_format_setting[cbor]` | covered |
| Cryptainer filenames by format | Caller's basename kept as is | `CR::test_cryptainer_storage_format_setting` | covered with `Clip.MP4` |
| Cryptainer filenames by format | Flightbox storage writes flightbox files | `FB::test_flightbox_storage_writes_single_files` | covered |
| Letter case of cryptainer suffixes | Suffix in another letter case | `CR::test_cryptainer_storage_listing_of_suffixes_in_another_letter_case` | covered |
| Letter case of cryptainer suffixes | Flightbox suffix in another letter case | `FB::test_other_storages_read_flightbox_files`, `FB::test_filesystem_flightbox_suffix_in_any_letter_case` | covered (`d.FLIGHTBOX` listed and decrypted; `c.FLIGHTBOX` loaded) |
| Offloaded payload filename | CBOR cryptainer with offloaded payload | `CR::test_filesystem_cryptainer_formats_by_filename[x.crypt.cbor-cbor]` | covered |
| Offloaded payload filename | Temporary cryptainer payload | `CR::test_filesystem_cryptainer_formats_by_filename[x.crypt.json~-json]`, `CR::test_cryptainer_storage_format_setting` | covered |
| Offloaded payload filename | Stray payload file next to a flightbox file | `FB::test_filesystem_stray_payload_next_to_flightbox_file`, `FB::test_flightbox_storage_listing_and_properties` | covered |
| Temporary cryptainer filenames | Unfinished CBOR cryptainer listed | `CR::test_cryptainer_storage_format_setting[cbor]` | covered |
| Temporary cryptainer filenames | Unfinished flightbox file listed | `FB::test_flightbox_storage_recording_stream` | covered |
| Listing covers every cryptainer suffix | Mixed storage | `CR::test_cryptainer_storage_listing_of_mixed_storage` | covered |
| Listing covers every cryptainer suffix | Same basename in two formats | `CR::test_cryptainer_storage_same_basename_in_two_formats` | covered |
| Listing covers every cryptainer suffix | Storage with a flightbox file | `FB::test_flightbox_storage_listing_and_properties` | covered |
| Storage format setting | CBOR storage reads JSON cryptainers | `CR::test_cryptainer_storage_format_setting` | covered |
| Storage format setting | JSON storage reads flightbox files | `FB::test_other_storages_read_flightbox_files[None]` | covered |
| Warning on same basename in another format | Encrypting next to a legacy cryptainer | `CR::test_cryptainer_storage_warning_on_same_basename_in_another_format` | covered |
| Warning on same basename in another format | Encrypting a flightbox file next to a CBOR cryptainer | `FB::test_flightbox_storage_warning_on_same_basename_in_another_format` | covered |

## flightbox-file-format

| Requirement | Scenario | Covering tests | Notes |
|---|---|---|---|
| Layout of a flightbox file | Finished recording | `FB::test_pipeline_flightbox_append_only_and_finalized`, `FB::test_stream_shortcut_to_flightbox_file` | covered |
| Layout of a flightbox file | Unfinished recording | `FB::test_pipeline_flightbox_failure_with_recovery`, `FB::test_flightbox_storage_recording_stream` | covered: the temporary file of a stream which stopped after its chunks holds the head and complete chunks only (a killed process is simulated by a failed, unaborted stream) |
| Layout of a flightbox file | Empty payload with a stream cipher | `FB::test_stream_shortcut_empty_payload_with_stream_cipher` | covered |
| Label of the file | Label written first | `FB::test_one_call_round_trip_and_determinism`, `FB::test_pipeline_flightbox_head_on_disk_before_the_ciphertext` | covered (one call and streamed) |
| Label of the file | Other tag in the label | `FB::test_other_label_refused`; vector `other_label_tag` | covered |
| Documents of a flightbox file | Documents reusable as cryptainer files | `CLI::test_cli_convert_format_unpacks_flightbox_files` | covered (the unpacked `x.crypt.cbor` holds the tail bytes, its payload the chunk contents, and decrypts) |
| Documents of a flightbox file | Head holds the wrapped keys | `FB::test_one_call_round_trip_and_determinism`, `FB::test_pipeline_flightbox_head_on_disk_before_the_ciphertext` | covered |
| Ciphertext chunks | Chunk header | `FB::test_chunk_header_of_specification`, `FB::test_chunk_header_encoding`, `FB::test_one_call_chunk_sizes` | covered |
| Ciphertext chunks | Chunking does not matter | `FB::test_chunking_does_not_matter`, `FB::test_chunks_with_non_shortest_lengths_and_empty_chunks` | covered |
| Streamed writing is append-only | Head on disk before the ciphertext | `FB::test_pipeline_flightbox_head_on_disk_before_the_ciphertext` | covered |
| Streamed writing is append-only | Bytes already written never change | `FB::test_pipeline_flightbox_append_only_and_finalized` | covered |
| Head and tail are committed to the storage device | Head committed | `FB::test_pipeline_flightbox_commits_head_and_tail` | covered |
| Failed streamed writing | Failure with recovery asked | `FB::test_pipeline_flightbox_failure_with_recovery` | covered |
| Failed streamed writing | Failure without recovery asked | `FB::test_stream_shortcut_leaves_nothing_on_source_failure`, `FB::test_pipeline_flightbox_failure_without_recovery` | covered (the shortcut test starts with an existing `x.flightbox`, kept untouched) |
| Failed streamed writing | Failure while writing the head | `FB::test_pipeline_flightbox_failed_head_write`, `FB::test_one_call_failed_head_write` | covered |
| Writing a flightbox file in one call | Round trip | `FB::test_one_call_round_trip_and_determinism`, `FB::test_filesystem_explicit_flightbox_path` | covered |
| Writing a flightbox file in one call | Deterministic output | `FB::test_one_call_round_trip_and_determinism`, `FB::test_filesystem_explicit_flightbox_path` | covered |
| Writing a flightbox file in one call | Same documents as a streamed file | `FB::test_pipeline_flightbox_same_documents_as_one_call_dump` | covered |
| Writing a flightbox file in one call | Unfinished cryptainer refused | `FB::test_one_call_refuses_unfinished_cryptainer`, `FB::test_filesystem_refuses_unfinished_flightbox_dump` | covered |
| Item boundaries come from the CBOR structure | Truncated map holding a duplicate key | `FB::test_scan_truncated_map_holding_duplicate_key`, `FB::test_truncated_tail_holding_duplicate_key_is_cut`; vector `cut_map_with_duplicate_key` | covered |
| The scan of items bounds their nesting | Truncated map nested too deep | `FB::test_scan_nesting_depth_limit`; vector `document_too_deep` | covered |
| The last complete document is the cryptainer | Amended file | `FB::test_amended_file_returns_last_document`; vector `amended` | covered |
| The last complete document is the cryptainer | Head only | `FB::test_head_only_file`; vector `unfinished` | covered |
| Loading without the ciphertext | Metadata of a big recording | `FB::test_loading_without_ciphertext_reads_no_chunk_content`, `CLI::test_cli_cryptainer_commands_with_flightbox_files` | covered on 100 chunks of 1000 bytes (bytes read counted exactly) rather than 10,000 chunks of 1 MiB |
| Recognition of flightbox files | Name without recognized extension | `FB::test_filesystem_recognition_by_content` | covered |
| Recognition of flightbox files | Document under a flightbox name | `FB::test_filesystem_document_under_flightbox_name_refused` | covered |
| Files without a valid head are refused | Cut inside the head | `FB::test_cut_inside_head_refused`; vector `cut_in_head` | covered |
| Files without a valid head are refused | Chunk before the head | `FB::test_chunk_before_head_refused`; vector `chunk_before_head` | covered |
| Reading stops at the first invalid item | Garbage after the chunks of an interrupted recording | `FB::test_garbage_after_chunks_of_interrupted_recording`; vector `invalid_item_array` | covered |
| Reading stops at the first invalid item | Chunk after the tail | `FB::test_chunk_after_tail`; vector `chunk_after_tail` | covered |
| Invalid complete maps | Inline ciphertext in an amendment | `FB::test_inline_ciphertext_in_amendment`; vector `amendment_with_inline_ciphertext` | covered |
| Files cut during a write stay loadable | Cut inside a chunk | `FB::test_cut_inside_chunk`; vector `cut_in_chunk` | covered |
| Files cut during a write stay loadable | Cut inside the tail | `FB::test_cut_inside_tail`; vector `cut_in_tail` | covered |
| Unfinished cryptainer under a final name | Tail cut off a finished file | `FB::test_unfinished_cryptainer_under_final_name`; vector `tail_cut_off` | covered |
| Consistency check of the documents | Normal finalization | `FB::test_consistency_normal_finalization`, `FB::test_pipeline_flightbox_append_only_and_finalized` | covered |
| Consistency check of the documents | Metadata differs | `FB::test_consistency_metadata_differs`; vector `metadata_differs` | covered |
| Consistency check of the documents | NaN in the metadata | `FB::test_consistency_nan_in_metadata`; vector `nan_in_metadata` | covered |
| Consistency check of the documents | Integer and float | `FB::test_consistency_integer_and_float`; vector `integer_against_float` | covered |
| Consistency check of the documents | Tail in state STARTED | `FB::test_consistency_tail_in_state_started`; vector `two_started_documents` | covered (the vector checks that the second document is returned) |
| Late fields of the cryptainer | Late field name inside the metadata | `FB::test_consistency_late_field_name_inside_metadata`; vector `late_field_name_in_metadata` | covered |
| Late fields of the cryptainer | Wrapped key differs | `FB::test_consistency_wrapped_key_differs`; vector `key_ciphertext_differs` | covered |
| Amendments only add signatures | Signature added | `FB::test_consistency_amendment_adds_signature`; vector `amended` | covered |
| Amendments only add signatures | Signature replaced | `FB::test_consistency_amendment_replaces_signature`; vector `amendment_replaces_signature` | covered |
| Amendments only add signatures | MAC tags changed | `FB::test_consistency_amendment_changes_macs_and_digests`; vector `amendment_changes_macs` | covered |
| Findings reach the decryption report | Decryption of an inconsistent file | `FB::test_flightbox_storage_decryption_report`, `FB::test_storage_decryption_with_override_of_former_signature`, `FB::test_flightbox_findings_reach_the_operation_report` | covered |
| Findings reach the decryption report | Consistent file | `FB::test_flightbox_storage_decryption_report`, `FB::test_consistent_flightbox_file_gives_no_report_entry` | covered |
| Findings reach the decryption report | Unfinished file | `FB::test_flightbox_storage_unfinished_file` | covered |
| Load findings are always logged | Loading without a report | `FB::test_flightbox_findings_without_operation_report`, `FB::test_findings_are_logged` | covered |
| Load findings are always logged | Validation of an inconsistent file | `FB::test_flightbox_storage_decryption_report` | covered (`check_cryptainer_sanity()` raises `FlightboxFileError`, a `ValidationError`, naming `cryptainer_metadata`) |
| Normative specification of the format | Test vectors checked | `FB::test_flightbox_file_test_vectors_of_specification` | covered (42 vectors, and a check that an altered vector fails) |

## key-ciphertext-format

| Requirement | Scenario | Covering tests | Notes |
|---|---|---|---|
| Default key ciphertext format | Flightbox storage default | `KCF::test_flightbox_storage_key_ciphertext_format[None-cbor]`, `FB::test_flightbox_storage_writes_single_files` | covered |
| Errors before encryption with a key ciphertext format | Unknown key ciphertext format | `KCF::test_unknown_key_ciphertext_format_is_rejected_before_key_generation` | covered |
| Encryption with a chosen key ciphertext format | JSON mode unchanged | `KCF::test_encryption_api_defaults_and_cbor_mode`, `KCF::test_flightbox_json_mode_output_is_unchanged` | covered |
| Encryption with a chosen key ciphertext format | Storage default follows the file format | `KCF::test_cryptainer_storage_key_ciphertext_format[cbor-None-cbor-*]` | covered |
| Encryption with a chosen key ciphertext format | Smaller key ciphertexts | `KCF::test_cbor_key_ciphertexts_are_smaller`, `CF::test_corpus_holds_cbor_key_ciphertexts` | covered |
| CLI key ciphertext format option | CBOR file, default key ciphertext format | `CLI::test_cli_encrypt_with_key_ciphertext_format` | covered |
| CLI key ciphertext format option | JSON file with WA-CBOR key ciphertexts | `CLI::test_cli_encrypt_with_key_ciphertext_format` | covered (`mixed1.crypt.json`, decrypted) |
| CLI key ciphertext format option | Conversion keeps key ciphertexts | `CLI::test_cli_encrypt_with_key_ciphertext_format` | covered |
| CLI key ciphertext format option | Flightbox file, default key ciphertext format | `CLI::test_cli_encrypt_to_flightbox_file` | covered |
| CLI key ciphertext format option | Flightbox file with JSON key ciphertexts | `CLI::test_cli_encrypt_to_flightbox_file` | covered |

## Summary

| Spec | Scenarios | Covered | Partly | Pending 8.3/8.4 | Uncovered |
|---|---|---|---|---|---|
| cbor-document-format | 7 | 6 | 1 | 0 | 0 |
| cli-format-conversion | 50 | 48 | 2 | 0 | 0 |
| cli-overwrite-protection | 15 | 15 | 0 | 0 | 0 |
| compatibility-fixtures | 19 | 19 | 0 | 0 | 0 |
| cryptainer-file-naming | 26 | 26 | 0 | 0 | 0 |
| flightbox-file-format | 50 | 50 | 0 | 0 | 0 |
| key-ciphertext-format | 10 | 10 | 0 | 0 | 0 |
| **Total** | **177** | **174** | **3** | **0** | **0** |

Partly covered:

- cbor-document-format / Unrecognized first byte: no test of a BOM and JSON whitespace followed by `x`, nor of a CLI
  command reading it from STDIN.
- cli-format-conversion / Decrypting an inconsistent file: the scenario says the decrypted payload is written, but
  `cryptainer decrypt` refuses to write it when the report holds an error entry (exit status 1, "Decryption report has
  1 error(s), so the decrypted content was not written"), unless `--allow-errors` is given;
  `CLI::test_cli_cryptainer_commands_with_flightbox_files` asserts this. The spec delta (requirement "Cryptainer
  commands report flightbox findings", which says the command "SHALL still write the payload") or the code must change.
- cli-format-conversion / Display format of a listing: the `--help` texts of `cryptainer list` (display format) and
  `encrypt` (file format) are not checked.

Pending 8.3/8.4: none, the `2026_flightbox_files` generation and its tests covering the seven scenarios formerly
pending.

Uncovered: none.
