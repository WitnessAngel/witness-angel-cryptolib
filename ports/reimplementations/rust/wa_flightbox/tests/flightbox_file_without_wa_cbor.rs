// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! A build with Extended JSON only (`cargo test -p wa_flightbox --no-default-features --features extended-json
//! --test flightbox_file_without_wa_cbor`) refuses every flightbox file creation, whatever its document format
//! option, before any random draw and any write (section 11.1 of the flightbox file format specification).
//!
//! This file is empty when WA-CBOR is enabled, and the build without any format is covered by
//! `build_without_document_format.rs`.

#![cfg(all(feature = "extended-json", not(feature = "wa-cbor")))]

use wa_flightbox::{CryptainerEncryptor, DeviceProfile, DocumentFormat, EncryptorLimits, EncryptorOptions, ErrorKind};
use wa_flightbox_backend_conformance::test_support::{DeterministicHooks, device_profile_sample};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;

#[test]
fn flightbox_file_creation_is_an_unsupported_feature() {
    let device_profile = DeviceProfile::load_from_cbor(
        &device_profile_sample("minimal_rsa_authenticator"),
        &EncryptorLimits::default(),
    )
    .unwrap();
    for document_format in [
        DocumentFormat::BuildDefault,
        DocumentFormat::ExtendedJson,
        DocumentFormat::Cbor,
    ] {
        let options = EncryptorOptions {
            document_format,
            ..EncryptorOptions::default()
        };
        let mut hooks = DeterministicHooks::new(1);
        let mut flightbox_file = Vec::new();
        let error = CryptainerEncryptor::<RustCryptoBackend, _>::create_flightbox_file(
            &device_profile,
            None,
            &options,
            &mut hooks,
            &mut flightbox_file,
        )
        .err()
        .expect("a refused creation");
        assert_eq!(error.kind(), ErrorKind::UnsupportedFeature, "{document_format:?}");
        assert_eq!(hooks.random_call_count, 0, "no random draw");
        assert!(flightbox_file.is_empty(), "nothing written");
    }
}
