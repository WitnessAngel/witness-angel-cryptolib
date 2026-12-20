// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The live object counters of the test-support build, through the C ABI, in a test binary of its own: the counters
//! are process-wide, so no other test may create profiles or encryptors concurrently.

#![cfg(all(feature = "c-abi", feature = "test-support"))]
#![allow(unsafe_code, clippy::undocumented_unsafe_blocks, missing_docs)]

use std::ptr::{null, null_mut};

use wa_flightbox_ffi::c_abi::test_support::*;
use wa_flightbox_ffi::c_abi::*;

fn counts() -> (u64, u64) {
    (wa_ffi_test_live_profile_count(), wa_ffi_test_live_encryptor_count())
}

fn load_profile(bytes: &[u8]) -> (i32, *mut WaFfiProfile) {
    let mut profile = null_mut();
    let status = unsafe {
        wa_ffi_profile_load(
            bytes.as_ptr(),
            bytes.len(),
            wa_ffi_default_encryptor_limits(),
            &mut profile,
            null_mut(),
            0,
        )
    };
    (status, profile)
}

fn create_encryptor(
    profile: *const WaFfiProfile,
    metadata_cbor: &[u8],
    has_metadata: bool,
) -> (i32, *mut WaFfiEncryptor) {
    let mut encryptor = null_mut();
    let status = unsafe {
        wa_ffi_encryptor_create(
            profile,
            // Without metadata, the pointer must be null
            if has_metadata { metadata_cbor.as_ptr() } else { null() },
            metadata_cbor.len(),
            has_metadata,
            wa_ffi_default_encryptor_options(),
            true,
            &mut encryptor,
            null_mut(),
            0,
        )
    };
    (status, encryptor)
}

#[test]
fn every_profile_and_encryptor_is_counted_until_released() {
    let profile_cbor =
        wa_flightbox_backend_conformance::test_support::device_profile_sample("empty_plaintext_signatures");
    assert_eq!(counts(), (0, 0));

    // Failed loads and creations leave nothing alive
    assert_eq!(load_profile(&[0x80]).0, WA_FFI_STATUS_INVALID_PROFILE);
    assert_eq!(counts(), (0, 0));
    let (status, profile) = load_profile(&profile_cbor);
    assert_eq!(status, WA_FFI_STATUS_OK);
    let (_, second_profile) = load_profile(&profile_cbor);
    assert_eq!(counts(), (2, 0));
    assert_eq!(
        create_encryptor(profile, &[0xa0, 0x00], true).0,
        WA_FFI_STATUS_DECODING_ERROR
    );
    assert_eq!(counts(), (2, 0));

    // Encryptors in each state, released in each order relative to their profile
    let (_, open_encryptor) = create_encryptor(profile, &[], false);
    let (_, finished_encryptor) = create_encryptor(profile, &[0xa1, 0x61, 0x61, 0x01], true);
    let (_, failed_encryptor) = create_encryptor(second_profile, &[], false);
    assert_eq!(counts(), (2, 3));
    let mut remaining = null();
    let mut remaining_length = 0;
    let mut cryptainer = null();
    let mut cryptainer_length = 0;
    unsafe {
        assert_eq!(
            wa_ffi_encryptor_finalize_cryptainer(
                finished_encryptor,
                &mut remaining,
                &mut remaining_length,
                &mut cryptainer,
                &mut cryptainer_length
            ),
            WA_FFI_STATUS_OK
        );
        assert_eq!(
            wa_ffi_test_encryptor_trigger_panic(failed_encryptor),
            WA_FFI_STATUS_INTERNAL_ERROR
        );
        wa_ffi_profile_release(second_profile);
        assert_eq!(counts(), (1, 3));
        wa_ffi_encryptor_release(failed_encryptor);
        wa_ffi_encryptor_release(finished_encryptor);
        assert_eq!(counts(), (1, 1));
        wa_ffi_profile_release(profile);
        wa_ffi_encryptor_release(open_encryptor);
        // Releasing null does nothing
        wa_ffi_encryptor_release(null_mut());
        wa_ffi_profile_release(null_mut());
    }
    assert_eq!(counts(), (0, 0));
}
