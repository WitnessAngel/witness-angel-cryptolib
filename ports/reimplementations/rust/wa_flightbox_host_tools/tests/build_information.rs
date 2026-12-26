// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The version and the build information of the library over the crypto backend of this build, under each cargo
//! feature combination of the host tools, and the `build-info` subcommand of the test driver, which prints the same
//! fields (capability flightbox-encryptor-api, requirement "Version and build information").

use wa_flightbox::crypto_backend::CryptoBackend;
use wa_flightbox::{DocumentFormat, VERSION, build_information};
use wa_flightbox_host_tools::{ToolBackend, enabled_document_format_names};

#[test]
fn the_build_information_names_this_build() {
    let information = build_information::<ToolBackend>();
    assert_eq!(information.implementation, "rust");
    assert_eq!(information.version, VERSION);
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION")); // One workspace version
    let expected_backend = if cfg!(feature = "backend-rustcrypto") {
        "RUSTCRYPTO"
    } else {
        "WOLFCRYPT"
    };
    assert_eq!(information.backend, expected_backend);
    assert_eq!(ToolBackend::NAME, expected_backend);
    assert_eq!(information.document_formats, enabled_document_format_names().as_slice());
    assert_eq!(
        information.document_formats.contains(&"json"),
        DocumentFormat::ExtendedJson.is_enabled()
    );
    assert_eq!(
        information.document_formats.contains(&"cbor"),
        DocumentFormat::Cbor.is_enabled()
    );
    assert!(!information.test_support);
}

// The test driver is only built with the test-driver feature (required-features): without it, cargo still names its
// path, where no file exists, or the binary of an earlier build of another source
#[cfg(feature = "test-driver")]
#[test]
fn the_test_driver_prints_the_build_information() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_wa_flightbox_test_driver"))
        .arg("build-info")
        .output()
        .unwrap();
    assert!(output.status.success());
    let printed = String::from_utf8(output.stdout).unwrap();
    let information = build_information::<ToolBackend>();
    let formats: Vec<String> = information
        .document_formats
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect();
    for expected_field in [
        "\"implementation\": \"rust\"".to_owned(),
        format!("\"version\": \"{VERSION}\""),
        format!("\"backend\": \"{}\"", information.backend),
        format!("\"document_formats\": [{}]", formats.join(", ")),
        "\"test_support\": false".to_owned(),
        "\"status\": \"WA_STATUS_OK\"".to_owned(),
    ] {
        assert!(printed.contains(&expected_field), "{expected_field} not in {printed}");
    }
}
