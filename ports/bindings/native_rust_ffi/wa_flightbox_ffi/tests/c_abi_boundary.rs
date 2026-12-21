// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Tests of the C ABI (task 3.2), calling the `extern "C"` functions as a C caller would: null arguments, lent output
//! lifetimes, every status, error locations, and panic containment. They also run under Miri
//! (`cargo +nightly miri test --features c-abi,test-support --test c_abi_boundary`), which checks the `unsafe` code
//! of the edge for undefined behaviour; the slowest ones are skipped there.

#![cfg(feature = "c-abi")]
#![allow(unsafe_code, clippy::undocumented_unsafe_blocks, missing_docs)]

use std::ffi::{CStr, c_char};
use std::ptr::{null, null_mut};

use wa_flightbox_ffi::c_abi::*;

/// A profile with an `ECIES_X25519` layer and an `AES_CBC` payload layer: cheap enough for Miri.
const LIGHT_PROFILE_SAMPLE: &str = "empty_plaintext_signatures";

fn sample(name: &str) -> Vec<u8> {
    wa_flightbox_backend_conformance::test_support::device_profile_sample(name)
}

/// Load a profile, returning the status, the handle and the location.
fn load_profile(bytes: &[u8], limits: WaFfiEncryptorLimits) -> (i32, *mut WaFfiProfile, String) {
    let mut profile = null_mut();
    let mut location = [0x55 as c_char; 256];
    let status = unsafe {
        wa_ffi_profile_load(
            bytes.as_ptr(),
            bytes.len(),
            limits,
            &mut profile,
            location.as_mut_ptr(),
            location.len(),
        )
    };
    let location = unsafe { CStr::from_ptr(location.as_ptr()) }
        .to_str()
        .unwrap()
        .to_owned();
    (status, profile, location)
}

fn light_profile() -> *mut WaFfiProfile {
    let (status, profile, _) = load_profile(&sample(LIGHT_PROFILE_SAMPLE), wa_ffi_default_encryptor_limits());
    assert_eq!(status, WA_FFI_STATUS_OK);
    profile
}

fn create_encryptor(profile: *const WaFfiProfile, offloaded: bool) -> *mut WaFfiEncryptor {
    let mut encryptor = null_mut();
    let status = unsafe {
        wa_ffi_encryptor_create(
            profile,
            null(),
            0,
            false,
            wa_ffi_default_encryptor_options(),
            offloaded,
            &mut encryptor,
            null_mut(),
            0,
        )
    };
    assert_eq!(status, WA_FFI_STATUS_OK);
    assert!(!encryptor.is_null());
    encryptor
}

/// Encrypt a chunk, returning the status and a copy of the lent bytes.
fn encrypt_chunk(encryptor: *const WaFfiEncryptor, chunk: &[u8]) -> (i32, Vec<u8>) {
    let mut output = null();
    let mut output_length = usize::MAX;
    let status = unsafe {
        wa_ffi_encryptor_encrypt_chunk(encryptor, chunk.as_ptr(), chunk.len(), &mut output, &mut output_length)
    };
    (status, unsafe { lent_bytes(output, output_length) }.to_vec())
}

/// The finish outputs, lent until release.
fn finish<'a>(encryptor: *const WaFfiEncryptor) -> (i32, &'a [u8], &'a [u8]) {
    let (mut remaining, mut remaining_length) = (null(), usize::MAX);
    let (mut cryptainer, mut cryptainer_length) = (null(), usize::MAX);
    let status = unsafe {
        wa_ffi_encryptor_finalize_cryptainer(
            encryptor,
            &mut remaining,
            &mut remaining_length,
            &mut cryptainer,
            &mut cryptainer_length,
        )
    };
    unsafe {
        (
            status,
            lent_bytes(remaining, remaining_length),
            lent_bytes(cryptainer, cryptainer_length),
        )
    }
}

/// The bytes of a lent pointer and length, checking that a length of 0 comes with a null pointer.
unsafe fn lent_bytes<'a>(pointer: *const u8, length: usize) -> &'a [u8] {
    if length == 0 {
        assert!(pointer.is_null());
        return &[];
    }
    assert!(!pointer.is_null());
    unsafe { std::slice::from_raw_parts(pointer, length) }
}

fn c_string(pointer: *const c_char) -> Option<String> {
    (!pointer.is_null()).then(|| unsafe { CStr::from_ptr(pointer) }.to_str().unwrap().to_owned())
}

#[test]
fn defaults_and_constants() {
    let limits = wa_ffi_default_encryptor_limits();
    assert_eq!(
        (
            limits.max_key_cipher_nesting_depth,
            limits.max_cbor_nesting_depth,
            limits.max_rsa_modulus_bits
        ),
        (8, 64, 4096)
    );
    let options = wa_ffi_default_encryptor_options();
    assert_eq!(options.document_format, WA_FFI_DOCUMENT_FORMAT_EXTENDED_JSON);
    assert_eq!(options.payload_processing_slice_size, 4096);
    assert_eq!(
        c_string(wa_ffi_document_format_cryptainer_suffix(
            WA_FFI_DOCUMENT_FORMAT_EXTENDED_JSON
        ))
        .as_deref(),
        Some(".crypt.json")
    );
    assert_eq!(
        c_string(wa_ffi_document_format_cryptainer_suffix(WA_FFI_DOCUMENT_FORMAT_CBOR)).as_deref(),
        Some(".crypt.cbor")
    );
    assert_eq!(c_string(wa_ffi_document_format_cryptainer_suffix(0)), None);
    assert_eq!(c_string(wa_ffi_document_format_cryptainer_suffix(3)), None);
    assert_eq!(c_string(wa_ffi_offloaded_payload_suffix()).as_deref(), Some(".payload"));
    let information: serde_json::Value = serde_json::from_str(&c_string(wa_ffi_build_information()).unwrap()).unwrap();
    assert_eq!(information["implementation"], "rust");
    assert_eq!(information["test_support"], cfg!(feature = "test-support"));
}

#[test]
fn status_names_and_descriptions_are_those_of_the_rust_library() {
    assert_eq!(
        c_string(wa_ffi_status_name(WA_FFI_STATUS_OK)).as_deref(),
        Some("WA_STATUS_OK")
    );
    assert_eq!(
        c_string(wa_ffi_status_description(WA_FFI_STATUS_OK)).as_deref(),
        Some("success")
    );
    for (index, kind) in wa_flightbox::ErrorKind::ALL.iter().enumerate() {
        let status = i32::try_from(index + 1).unwrap();
        assert_eq!(
            c_string(wa_ffi_status_name(status)).as_deref(),
            Some(kind.status_name())
        );
        assert_eq!(
            c_string(wa_ffi_status_description(status)).as_deref(),
            Some(kind.description())
        );
    }
    assert_eq!(
        c_string(wa_ffi_status_name(WA_FFI_STATUS_MISSING_PUBLIC_KEY)).as_deref(),
        Some("WA_STATUS_MISSING_PUBLIC_KEY")
    );
    for unknown in [-1, 18, i32::MAX, i32::MIN] {
        assert!(wa_ffi_status_name(unknown).is_null());
        assert!(wa_ffi_status_description(unknown).is_null());
    }
    // Static strings: the same pointer each time
    assert_eq!(wa_ffi_status_name(3), wa_ffi_status_name(3));
}

#[test]
fn null_arguments_give_the_invalid_argument_status() {
    let bytes = sample(LIGHT_PROFILE_SAMPLE);
    let limits = wa_ffi_default_encryptor_limits();
    let options = wa_ffi_default_encryptor_options();
    let mut profile = null_mut();
    let mut location = [0 as c_char; 8];
    unsafe {
        // Profile loading: null bytes with a length, a null output, a null location buffer with a capacity
        assert_eq!(
            wa_ffi_profile_load(null(), 1, limits, &mut profile, null_mut(), 0),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert!(profile.is_null());
        assert_eq!(
            wa_ffi_profile_load(bytes.as_ptr(), bytes.len(), limits, null_mut(), null_mut(), 0),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            wa_ffi_profile_load(bytes.as_ptr(), bytes.len(), limits, &mut profile, null_mut(), 8),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert!(profile.is_null());
        // (NULL, 0) is an empty input, not a null argument
        assert_eq!(
            wa_ffi_profile_load(null(), 0, limits, &mut profile, location.as_mut_ptr(), location.len()),
            WA_FFI_STATUS_DECODING_ERROR
        );
        // Releasing null handles does nothing
        wa_ffi_profile_release(null_mut());
        wa_ffi_encryptor_release(null_mut());
    }

    let profile = light_profile();
    let mut encryptor = null_mut();
    unsafe {
        assert_eq!(
            wa_ffi_encryptor_create(null(), null(), 0, false, options, true, &mut encryptor, null_mut(), 0),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            wa_ffi_encryptor_create(profile, null(), 0, false, options, true, null_mut(), null_mut(), 0),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            wa_ffi_encryptor_create(profile, null(), 1, true, options, true, &mut encryptor, null_mut(), 0),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        // Metadata bytes without has_metadata: inconsistent
        let metadata = [0xa0u8];
        assert_eq!(
            wa_ffi_encryptor_create(
                profile,
                metadata.as_ptr(),
                1,
                false,
                options,
                true,
                &mut encryptor,
                null_mut(),
                0
            ),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert!(encryptor.is_null());
    }

    let encryptor = create_encryptor(profile, true);
    let mut output = null();
    let mut output_length = 0;
    unsafe {
        assert_eq!(
            wa_ffi_encryptor_encrypt_chunk(null(), b"x".as_ptr(), 1, &mut output, &mut output_length),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        // Spec "Null arguments": no other effect, the encryptor keeps working
        assert_eq!(
            wa_ffi_encryptor_encrypt_chunk(encryptor, null(), 1, &mut output, &mut output_length),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            wa_ffi_encryptor_encrypt_chunk(encryptor, b"x".as_ptr(), 1, null_mut(), &mut output_length),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            wa_ffi_encryptor_encrypt_chunk(encryptor, b"x".as_ptr(), 1, &mut output, null_mut()),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        // A null pointer with a length of 0 is an empty chunk
        assert_eq!(
            wa_ffi_encryptor_encrypt_chunk(encryptor, null(), 0, &mut output, &mut output_length),
            WA_FFI_STATUS_OK
        );
        let (mut remaining, mut remaining_length, mut cryptainer, mut cryptainer_length) = (null(), 0, null(), 0);
        assert_eq!(
            wa_ffi_encryptor_finalize_cryptainer(
                null(),
                &mut remaining,
                &mut remaining_length,
                &mut cryptainer,
                &mut cryptainer_length
            ),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            wa_ffi_encryptor_finalize_cryptainer(
                encryptor,
                &mut remaining,
                &mut remaining_length,
                null_mut(),
                &mut cryptainer_length
            ),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(encrypt_chunk(encryptor, b"still open").0, WA_FFI_STATUS_OK);
    let (status, _, cryptainer) = finish(encryptor);
    assert_eq!(status, WA_FFI_STATUS_OK);
    assert!(!cryptainer.is_empty());
    unsafe {
        wa_ffi_encryptor_release(encryptor);
        wa_ffi_profile_release(profile);
    }
}

#[test]
fn lent_outputs_stay_valid_for_their_documented_lifetime() {
    let profile = light_profile();
    let encryptor = create_encryptor(profile, true);
    let chunk = [0x42u8; 100];
    let mut output = null();
    let mut output_length = 0;
    let mut payload_ciphertext = Vec::new();
    unsafe {
        assert_eq!(
            wa_ffi_encryptor_encrypt_chunk(encryptor, chunk.as_ptr(), chunk.len(), &mut output, &mut output_length),
            WA_FFI_STATUS_OK
        );
        // AES_CBC returns whole blocks: 96 of the 100 bytes
        assert_eq!(output_length, 96);
        // Valid after the call returned, until the next call
        payload_ciphertext.extend_from_slice(lent_bytes(output, output_length));
    }
    let (mut remaining, mut remaining_length, mut cryptainer, mut cryptainer_length) = (null(), 0, null(), 0);
    unsafe {
        assert_eq!(
            wa_ffi_encryptor_finalize_cryptainer(
                encryptor,
                &mut remaining,
                &mut remaining_length,
                &mut cryptainer,
                &mut cryptainer_length
            ),
            WA_FFI_STATUS_OK
        );
    }
    let remaining_copy = unsafe { lent_bytes(remaining, remaining_length) }.to_vec();
    assert_eq!(remaining_copy.len(), 16);
    // Calls refused after finish do not invalidate the finished outputs
    assert_eq!(encrypt_chunk(encryptor, b"late").0, WA_FFI_STATUS_WRONG_STATE);
    assert_eq!(finish(encryptor).0, WA_FFI_STATUS_WRONG_STATE);
    unsafe {
        assert_eq!(lent_bytes(remaining, remaining_length), &remaining_copy[..]);
        let cryptainer = lent_bytes(cryptainer, cryptainer_length);
        assert_eq!(cryptainer.first(), Some(&b'{'));
        assert!(std::str::from_utf8(cryptainer).is_ok());
        wa_ffi_encryptor_release(encryptor);
        wa_ffi_profile_release(profile);
    }
    payload_ciphertext.extend_from_slice(&remaining_copy);
    assert_eq!(payload_ciphertext.len(), 112);
}

#[test]
fn inline_encryptors_lend_no_payload_bytes() {
    let profile = light_profile();
    let encryptor = create_encryptor(profile, false);
    let (status, output) = encrypt_chunk(encryptor, &[7u8; 255]);
    assert_eq!((status, output.len()), (WA_FFI_STATUS_OK, 0));
    let (status, remaining, cryptainer) = finish(encryptor);
    assert_eq!((status, remaining.len()), (WA_FFI_STATUS_OK, 0));
    assert!(cryptainer.len() > 255);
    unsafe {
        wa_ffi_encryptor_release(encryptor);
        wa_ffi_profile_release(profile);
    }
}

#[test]
fn a_profile_released_before_its_encryptor() {
    let profile = light_profile();
    let encryptor = create_encryptor(profile, true);
    unsafe { wa_ffi_profile_release(profile) };
    assert_eq!(encrypt_chunk(encryptor, &[1u8; 4099]).0, WA_FFI_STATUS_OK);
    let (status, _, cryptainer) = finish(encryptor);
    assert_eq!(status, WA_FFI_STATUS_OK);
    assert!(!cryptainer.is_empty());
    unsafe { wa_ffi_encryptor_release(encryptor) };
}

#[test]
fn released_unfinished_encryptors_and_creation_errors() {
    let profile = light_profile();
    // Released open, with lent bytes outstanding, and after a failure
    let encryptor = create_encryptor(profile, true);
    assert_eq!(encrypt_chunk(encryptor, &[1u8; 64]).0, WA_FFI_STATUS_OK);
    unsafe { wa_ffi_encryptor_release(encryptor) };

    let mut encryptor = null_mut();
    let mut location = [0x55 as c_char; 16];
    let invalid_options = WaFfiEncryptorOptions {
        document_format: 9,
        payload_processing_slice_size: 4096,
    };
    let float_metadata = [0xa1u8, 0x61, b'r', 0xf9, 0x3e, 0x00];
    let failures = [
        (
            &[0xa0u8][..],
            true,
            wa_ffi_default_encryptor_options(),
            WA_FFI_STATUS_OK,
        ),
        (
            &[0x80u8][..],
            true,
            wa_ffi_default_encryptor_options(),
            WA_FFI_STATUS_INVALID_PROFILE,
        ),
        (
            &float_metadata[..],
            true,
            wa_ffi_default_encryptor_options(),
            WA_FFI_STATUS_UNSUPPORTED_TYPE,
        ),
        (
            &[][..],
            true,
            wa_ffi_default_encryptor_options(),
            WA_FFI_STATUS_DECODING_ERROR,
        ),
        (&[][..], false, invalid_options, WA_FFI_STATUS_INVALID_ARGUMENT),
    ];
    for (metadata, has_metadata, options, expected_status) in failures {
        let metadata_pointer = if has_metadata { metadata.as_ptr() } else { null() };
        let status = unsafe {
            wa_ffi_encryptor_create(
                profile,
                metadata_pointer,
                metadata.len(),
                has_metadata,
                options,
                true,
                &mut encryptor,
                location.as_mut_ptr(),
                location.len(),
            )
        };
        assert_eq!(status, expected_status);
        assert_eq!(encryptor.is_null(), expected_status != WA_FFI_STATUS_OK);
        assert_eq!(c_string(location.as_ptr()).as_deref(), Some(""));
        unsafe { wa_ffi_encryptor_release(encryptor) };
    }
    unsafe { wa_ffi_profile_release(profile) };
}

#[test]
fn error_locations_are_written_and_truncated() {
    let bytes = sample("format_version_2");
    let limits = wa_ffi_default_encryptor_limits();
    let (status, profile, location) = load_profile(&bytes, limits);
    assert_eq!(status, WA_FFI_STATUS_UNSUPPORTED_FORMAT);
    assert!(profile.is_null());
    assert_eq!(location, "device_profile_format");
    for (capacity, expected) in [
        (1, ""),
        (7, "device"),
        (22, "device_profile_format"),
        (40, "device_profile_format"),
    ] {
        let mut buffer = [0x55 as c_char; 40];
        let mut profile = null_mut();
        let status = unsafe {
            wa_ffi_profile_load(
                bytes.as_ptr(),
                bytes.len(),
                limits,
                &mut profile,
                buffer.as_mut_ptr(),
                capacity,
            )
        };
        assert_eq!(status, WA_FFI_STATUS_UNSUPPORTED_FORMAT);
        assert_eq!(c_string(buffer.as_ptr()).as_deref(), Some(expected));
        // Nothing written beyond the capacity
        assert!(buffer[capacity..].iter().all(|byte| *byte == 0x55));
    }
    // A capacity of 0 writes nothing
    let mut buffer = [0x55 as c_char; 4];
    let mut profile = null_mut();
    let status = unsafe {
        wa_ffi_profile_load(
            bytes.as_ptr(),
            bytes.len(),
            limits,
            &mut profile,
            buffer.as_mut_ptr(),
            0,
        )
    };
    assert_eq!(status, WA_FFI_STATUS_UNSUPPORTED_FORMAT);
    assert!(buffer.iter().all(|byte| *byte == 0x55));
    // Limits out of range are refused before the bytes are read
    let mut out_of_range = limits;
    out_of_range.max_cbor_nesting_depth = 65;
    assert_eq!(load_profile(b"\xff", out_of_range).0, WA_FFI_STATUS_INVALID_ARGUMENT);
}

/// The first bytes of every flightbox file: tag 55799, then tag "WACS" on "CBOR".
const FLIGHTBOX_FILE_LABEL: [u8; 12] = [0xd9, 0xd9, 0xf8, 0xda, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4f, 0x52];

fn cbor_options() -> WaFfiEncryptorOptions {
    WaFfiEncryptorOptions {
        document_format: WA_FFI_DOCUMENT_FORMAT_CBOR,
        ..wa_ffi_default_encryptor_options()
    }
}

/// Create a flightbox file encryptor with `options`: the status, the handle and a copy of the lent file head.
fn create_flightbox_file_encryptor(
    profile: *const WaFfiProfile,
    options: WaFfiEncryptorOptions,
) -> (i32, *mut WaFfiEncryptor, Vec<u8>) {
    let mut encryptor = null_mut();
    let (mut file_head, mut file_head_length) = (null(), usize::MAX);
    let status = unsafe {
        wa_ffi_encryptor_create_flightbox_file(
            profile,
            null(),
            0,
            false,
            options,
            &mut encryptor,
            &mut file_head,
            &mut file_head_length,
            null_mut(),
            0,
        )
    };
    (
        status,
        encryptor,
        unsafe { lent_bytes(file_head, file_head_length) }.to_vec(),
    )
}

/// Whether `output` is empty or exactly one CBOR byte string with the shortest header (design D3).
fn is_one_chunk_item(output: &[u8]) -> bool {
    let Some((&initial_byte, rest)) = output.split_first() else {
        return true;
    };
    let (header_length, content_length) = match initial_byte {
        0x40..=0x57 => (1, usize::from(initial_byte - 0x40)),
        0x58 if rest[0] >= 24 => (2, usize::from(rest[0])),
        0x59 => (3, usize::from(u16::from_be_bytes([rest[0], rest[1]]))),
        _ => return false,
    };
    content_length > 0 && output.len() == header_length + content_length
}

#[test]
fn flightbox_file_encryptors_lend_the_bytes_of_the_file() {
    assert_eq!(c_string(wa_ffi_flightbox_file_suffix()).as_deref(), Some(".flightbox"));
    assert_eq!(c_string(wa_ffi_temporary_file_suffix()).as_deref(), Some("~"));
    let profile = light_profile();
    let (status, encryptor, file_head) = create_flightbox_file_encryptor(profile, cbor_options());
    assert_eq!(status, WA_FFI_STATUS_OK);
    assert!(file_head.starts_with(&FLIGHTBOX_FILE_LABEL));
    for chunk in [&[0x42u8; 100][..], &[], &[0x17; 7], &[0x99; 300]] {
        let (status, output) = encrypt_chunk(encryptor, chunk);
        assert_eq!(status, WA_FFI_STATUS_OK);
        assert!(is_one_chunk_item(&output), "{output:?}");
    }
    let (status, remaining, cryptainer) = finish(encryptor);
    assert_eq!(status, WA_FFI_STATUS_OK);
    // The remaining file bytes: the last chunk item (the padded AES_CBC block), then the tail, which is the cryptainer
    assert_eq!(remaining.len(), 1 + 16 + cryptainer.len());
    assert!(is_one_chunk_item(&remaining[..17]));
    assert!(remaining.ends_with(cryptainer));
    // A WA-CBOR document: a map
    assert_eq!(cryptainer.first().map(|byte| byte >> 5), Some(5));
    unsafe {
        wa_ffi_encryptor_release(encryptor);
        wa_ffi_profile_release(profile);
    }
}

#[test]
fn flightbox_file_creations_refuse_invalid_arguments() {
    let profile = light_profile();
    // WA-CBOR only (design D6): Extended JSON, the default document format, is refused before any effect
    let unknown_format = WaFfiEncryptorOptions {
        document_format: 0,
        ..cbor_options()
    };
    for options in [wa_ffi_default_encryptor_options(), unknown_format] {
        let (status, encryptor, file_head) = create_flightbox_file_encryptor(profile, options);
        assert_eq!(status, WA_FFI_STATUS_INVALID_ARGUMENT);
        assert!(encryptor.is_null());
        assert!(file_head.is_empty());
    }
    let mut encryptor = null_mut();
    let (mut file_head, mut file_head_length) = (null(), 0);
    let mut location = [0x55 as c_char; 64];
    unsafe {
        let null_head_outputs: [(*mut *const u8, *mut usize); 2] =
            [(null_mut(), &mut file_head_length), (&mut file_head, null_mut())];
        for (file_head_out, file_head_length_out) in null_head_outputs {
            assert_eq!(
                wa_ffi_encryptor_create_flightbox_file(
                    profile,
                    null(),
                    0,
                    false,
                    cbor_options(),
                    &mut encryptor,
                    file_head_out,
                    file_head_length_out,
                    location.as_mut_ptr(),
                    location.len(),
                ),
                WA_FFI_STATUS_INVALID_ARGUMENT
            );
        }
        assert_eq!(
            wa_ffi_encryptor_create_flightbox_file(
                null(),
                null(),
                0,
                false,
                cbor_options(),
                &mut encryptor,
                &mut file_head,
                &mut file_head_length,
                null_mut(),
                0,
            ),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        assert!(encryptor.is_null());
        assert_eq!((file_head, file_head_length), (null(), 0));
        assert_eq!(
            wa_ffi_encryptor_create_flightbox_file(
                profile,
                null(),
                0,
                false,
                cbor_options(),
                null_mut(),
                &mut file_head,
                &mut file_head_length,
                null_mut(),
                0,
            ),
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        // Metadata that is not a map: no handle, no head
        let metadata = [0x80u8];
        assert_eq!(
            wa_ffi_encryptor_create_flightbox_file(
                profile,
                metadata.as_ptr(),
                metadata.len(),
                true,
                cbor_options(),
                &mut encryptor,
                &mut file_head,
                &mut file_head_length,
                location.as_mut_ptr(),
                location.len(),
            ),
            WA_FFI_STATUS_INVALID_PROFILE
        );
        assert!(encryptor.is_null());
        assert_eq!((file_head, file_head_length), (null(), 0));
        wa_ffi_profile_release(profile);
    }
}

/// Spec "Same verdicts as the Rust library" and "Missing public key": every profile sample of the shared vectors,
/// with the status and location of the Rust library.
#[test]
#[cfg_attr(
    miri,
    ignore = "loads 146 profiles, some with 8192-bit RSA keys: too slow under Miri"
)]
fn every_profile_sample_has_the_verdict_of_the_rust_library() {
    let samples = wa_flightbox_backend_conformance::test_support::vectors::device_profile_samples();
    let samples = samples.as_array().unwrap();
    let mut seen_statuses = std::collections::BTreeSet::new();
    for sample in samples {
        let name = sample["name"].as_str().unwrap();
        let bytes = wa_flightbox_backend_conformance::test_support::decode_hex(sample["cbor"].as_str().unwrap());
        let library_result =
            wa_flightbox::DeviceProfile::load_from_cbor(&bytes, &wa_flightbox::EncryptorLimits::default());
        let (status, profile, location) = load_profile(&bytes, wa_ffi_default_encryptor_limits());
        match library_result {
            Ok(_) => {
                assert_eq!(status, WA_FFI_STATUS_OK, "{name}");
                assert_eq!(location, "", "{name}");
            }
            Err(error) => {
                assert_eq!(
                    c_string(wa_ffi_status_name(status)).as_deref(),
                    Some(error.kind().status_name()),
                    "{name}"
                );
                assert_eq!(location, error.location(), "{name}");
                assert!(profile.is_null());
            }
        }
        seen_statuses.insert(status);
        if name == "missing_public_key_in_shard" {
            // Spec "Missing public key"
            assert_eq!(status, WA_FFI_STATUS_MISSING_PUBLIC_KEY);
            assert_eq!(
                location,
                "cryptoconf.payload_cipher_layers[1].key_cipher_layers[1].key_shared_secret_shards[1].key_cipher_layers[0]"
            );
        }
        unsafe { wa_ffi_profile_release(profile) };
    }
    assert!(seen_statuses.len() >= 8, "{seen_statuses:?}");
}

#[cfg(feature = "test-support")]
mod test_support_entry_points {
    use super::*;
    use wa_flightbox_ffi::c_abi::test_support::*;

    fn deterministic_encryptor(
        profile: *const WaFfiProfile,
        metadata: Option<&[u8]>,
        seed: u64,
    ) -> *mut WaFfiEncryptor {
        let mut encryptor = null_mut();
        let (pointer, length) = metadata.map_or((null(), 0), |bytes| (bytes.as_ptr(), bytes.len()));
        let status = unsafe {
            wa_ffi_test_encryptor_create_deterministic(
                profile,
                pointer,
                length,
                metadata.is_some(),
                WaFfiEncryptorOptions {
                    document_format: WA_FFI_DOCUMENT_FORMAT_CBOR,
                    payload_processing_slice_size: 4096,
                },
                true,
                seed,
                WA_FFI_TEST_DEFAULT_START_TIME,
                &mut encryptor,
                null_mut(),
                0,
            )
        };
        assert_eq!(status, WA_FFI_STATUS_OK);
        encryptor
    }

    fn run(profile: *const WaFfiProfile, seed: u64, payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let encryptor = deterministic_encryptor(profile, Some(&[0xa1, 0x61, b'k', 0x01]), seed);
        let mut payload_ciphertext = Vec::new();
        for chunk in payload.chunks(17) {
            let (status, output) = encrypt_chunk(encryptor, chunk);
            assert_eq!(status, WA_FFI_STATUS_OK);
            payload_ciphertext.extend_from_slice(&output);
        }
        let (status, remaining, cryptainer) = finish(encryptor);
        assert_eq!(status, WA_FFI_STATUS_OK);
        payload_ciphertext.extend_from_slice(remaining);
        let cryptainer = cryptainer.to_vec();
        unsafe { wa_ffi_encryptor_release(encryptor) };
        (cryptainer, payload_ciphertext)
    }

    #[test]
    fn deterministic_runs_are_identical() {
        let profile = light_profile();
        let payload = vec![3u8; 100];
        let first = run(profile, 5, &payload);
        assert_eq!(run(profile, 5, &payload), first);
        assert_ne!(run(profile, 6, &payload), first);
        unsafe { wa_ffi_profile_release(profile) };
    }

    /// `level_count` nested maps `{"a": {"a": ... {}}}`.
    fn nested_maps(level_count: usize) -> Vec<u8> {
        let mut cbor = [0xa1, 0x61, b'a'].repeat(level_count - 1);
        cbor.push(0xa0);
        cbor
    }

    /// The statuses of the decoding check, and of the creation of an encryptor, for the same metadata.
    fn check_and_creation_statuses(profile: *const WaFfiProfile, metadata: &[u8]) -> (i32, i32) {
        let check_status = unsafe { wa_ffi_test_check_metadata_decoding(profile, metadata.as_ptr(), metadata.len()) };
        let mut encryptor = null_mut();
        let creation_status = unsafe {
            wa_ffi_encryptor_create(
                profile,
                metadata.as_ptr(),
                metadata.len(),
                true,
                wa_ffi_default_encryptor_options(),
                false,
                &mut encryptor,
                null_mut(),
                0,
            )
        };
        unsafe { wa_ffi_encryptor_release(encryptor) };
        (check_status, creation_status)
    }

    #[test]
    fn the_metadata_decoding_check_tells_decoding_from_creation() {
        let profile = light_profile();
        for (metadata, expected_statuses) in [
            (nested_maps(63), (WA_FFI_STATUS_OK, WA_FFI_STATUS_OK)),
            (nested_maps(64), (WA_FFI_STATUS_OK, WA_FFI_STATUS_NESTING_TOO_DEEP)),
            (
                nested_maps(65),
                (WA_FFI_STATUS_NESTING_TOO_DEEP, WA_FFI_STATUS_NESTING_TOO_DEEP),
            ),
            (vec![0x80], (WA_FFI_STATUS_OK, WA_FFI_STATUS_INVALID_PROFILE)),
            (
                vec![0xa1, 0x61],
                (WA_FFI_STATUS_DECODING_ERROR, WA_FFI_STATUS_DECODING_ERROR),
            ),
        ] {
            assert_eq!(check_and_creation_statuses(profile, &metadata), expected_statuses);
        }
        unsafe {
            assert_eq!(
                wa_ffi_test_check_metadata_decoding(null(), [0xa0].as_ptr(), 1),
                WA_FFI_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(
                wa_ffi_test_check_metadata_decoding(profile, null(), 1),
                WA_FFI_STATUS_INVALID_ARGUMENT
            );
            // No bytes: not a document
            assert_eq!(
                wa_ffi_test_check_metadata_decoding(profile, null(), 0),
                WA_FFI_STATUS_DECODING_ERROR
            );
            wa_ffi_profile_release(profile);
        }
    }

    #[test]
    fn a_panic_is_contained_and_fails_the_encryptor() {
        let profile = light_profile();
        let encryptor = deterministic_encryptor(profile, None, 1);
        assert_eq!(
            unsafe { wa_ffi_test_encryptor_trigger_panic(encryptor) },
            WA_FFI_STATUS_INTERNAL_ERROR
        );
        assert_eq!(
            encrypt_chunk(encryptor, b"after the panic"),
            (WA_FFI_STATUS_WRONG_STATE, Vec::new())
        );
        assert_eq!(finish(encryptor).0, WA_FFI_STATUS_WRONG_STATE);
        assert_eq!(
            unsafe { wa_ffi_test_encryptor_trigger_panic(encryptor) },
            WA_FFI_STATUS_WRONG_STATE
        );
        assert_eq!(
            unsafe { wa_ffi_test_encryptor_trigger_panic(null()) },
            WA_FFI_STATUS_INVALID_ARGUMENT
        );
        unsafe {
            wa_ffi_encryptor_release(encryptor);
            wa_ffi_profile_release(profile);
        }
    }

    /// Spec "Outputs of a flightbox file encryptor": two chunks, then finalization, give the file of the Rust library.
    #[test]
    fn flightbox_file_outputs_are_the_file_of_the_rust_library() {
        use wa_flightbox::CryptainerEncryptor;
        use wa_flightbox_backend_conformance::test_support::DeterministicHooks;
        use wa_flightbox_backend_rustcrypto::RustCryptoBackend;

        let chunks: [&[u8]; 2] = [&[0x42; 100], &[0x17; 37]];
        let profile = light_profile();
        let mut encryptor = null_mut();
        let (mut file_head, mut file_head_length) = (null(), 0);
        let status = unsafe {
            wa_ffi_test_encryptor_create_flightbox_file_deterministic(
                profile,
                null(),
                0,
                false,
                cbor_options(),
                11,
                WA_FFI_TEST_DEFAULT_START_TIME,
                &mut encryptor,
                &mut file_head,
                &mut file_head_length,
                null_mut(),
                0,
            )
        };
        assert_eq!(status, WA_FFI_STATUS_OK);
        let mut file = unsafe { lent_bytes(file_head, file_head_length) }.to_vec();
        for chunk in chunks {
            let (status, output) = encrypt_chunk(encryptor, chunk);
            assert_eq!(status, WA_FFI_STATUS_OK);
            file.extend_from_slice(&output);
        }
        let (status, remaining, tail) = finish(encryptor);
        assert_eq!(status, WA_FFI_STATUS_OK);
        file.extend_from_slice(remaining);
        let tail = tail.to_vec();
        unsafe {
            wa_ffi_encryptor_release(encryptor);
            wa_ffi_profile_release(profile);
        }

        let device_profile = wa_flightbox::DeviceProfile::load_from_cbor(
            &sample(LIGHT_PROFILE_SAMPLE),
            &wa_flightbox::EncryptorLimits::default(),
        )
        .unwrap();
        let options = wa_flightbox::EncryptorOptions {
            document_format: wa_flightbox::DocumentFormat::Cbor,
            ..wa_flightbox::EncryptorOptions::default()
        };
        let mut hooks = DeterministicHooks::new(11);
        let mut library_file = Vec::new();
        let mut library_encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_flightbox_file(
            &device_profile,
            None,
            &options,
            &mut hooks,
            &mut library_file,
        )
        .unwrap();
        for chunk in chunks {
            library_encryptor.encrypt_chunk(chunk).unwrap();
        }
        library_encryptor.finalize_cryptainer().unwrap();
        assert_eq!(file, library_file);
        assert!(file.ends_with(&tail));
    }

    #[test]
    fn statuses_of_a_failed_chunk_call() {
        // A chunk call after a failed one: the wrong-state error and no bytes (spec "Chunk after a failure")
        let profile = light_profile();
        let encryptor = deterministic_encryptor(profile, None, 1);
        assert_eq!(
            unsafe { wa_ffi_test_encryptor_trigger_panic(encryptor) },
            WA_FFI_STATUS_INTERNAL_ERROR
        );
        let (status, output) = encrypt_chunk(encryptor, &[0u8; 64]);
        assert_eq!((status, output.len()), (WA_FFI_STATUS_WRONG_STATE, 0));
        unsafe {
            wa_ffi_encryptor_release(encryptor);
            wa_ffi_profile_release(profile);
        }
    }
}
