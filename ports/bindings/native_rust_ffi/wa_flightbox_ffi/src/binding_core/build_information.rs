// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The build information of the native library: one static JSON object, built at compile time from the enabled
//! cargo features. Its keys are those of the build information of every flightbox implementation (capability
//! flightbox-encryptor-api): `implementation` is `rust`, the native library being the Rust implementation, and
//! `native_library_version` repeats `version`, so that the Java and Swift bindings keep it when they report their own
//! implementation and version over these fields. A test-support build reports `"test_support": true` and carries
//! the marker string, which the release checks of `build_native_libraries.sh` look for (design D8): being part of
//! this string, which an exported function returns, the marker survives linking and stripping.

#[cfg(all(feature = "c-abi", feature = "jni"))]
macro_rules! edge_names {
    () => {
        r#""c_abi","jni""#
    };
}
#[cfg(all(feature = "c-abi", not(feature = "jni")))]
macro_rules! edge_names {
    () => {
        r#""c_abi""#
    };
}
#[cfg(all(not(feature = "c-abi"), feature = "jni"))]
macro_rules! edge_names {
    () => {
        r#""jni""#
    };
}
#[cfg(not(any(feature = "c-abi", feature = "jni")))]
macro_rules! edge_names {
    () => {
        ""
    };
}

#[cfg(feature = "test-support")]
macro_rules! test_support_fields {
    () => {
        r#""test_support":true,"test_support_marker":"WA_FLIGHTBOX_FFI_TEST_SUPPORT_BUILD""#
    };
}
#[cfg(not(feature = "test-support"))]
macro_rules! test_support_fields {
    () => {
        r#""test_support":false"#
    };
}

macro_rules! build_information_json {
    () => {
        concat!(
            r#"{"implementation":"rust","version":""#,
            env!("CARGO_PKG_VERSION"),
            r#"","native_library_version":""#,
            env!("CARGO_PKG_VERSION"),
            r#"","backend":"RUSTCRYPTO","document_formats":["json","cbor"],"edges":["#,
            edge_names!(),
            "],",
            test_support_fields!(),
            "}"
        )
    };
}

/// The build information, e.g. `{"implementation":"rust","version":"0.1.0","native_library_version":"0.1.0",
/// "backend":"RUSTCRYPTO","document_formats":["json","cbor"],"edges":["c_abi"],"test_support":false}`.
pub const BUILD_INFORMATION: &str = build_information_json!();

/// [`BUILD_INFORMATION`] followed by a NUL byte, for the C ABI.
pub const BUILD_INFORMATION_NUL_TERMINATED: &str = concat!(build_information_json!(), "\0");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_build_information_is_a_json_object_of_the_enabled_features() {
        let information: serde_json::Value = serde_json::from_str(BUILD_INFORMATION).unwrap();
        assert_eq!(information["implementation"], "rust");
        assert!(information.get("library").is_none());
        assert_eq!(information["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(information["native_library_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(information["backend"], "RUSTCRYPTO");
        assert_eq!(information["document_formats"], serde_json::json!(["json", "cbor"]));
        assert_eq!(information["test_support"], cfg!(feature = "test-support"));
        let edges = information["edges"].as_array().unwrap();
        assert_eq!(edges.contains(&"c_abi".into()), cfg!(feature = "c-abi"));
        assert_eq!(edges.contains(&"jni".into()), cfg!(feature = "jni"));
        assert_eq!(
            BUILD_INFORMATION.contains("WA_FLIGHTBOX_FFI_TEST_SUPPORT_BUILD"),
            cfg!(feature = "test-support")
        );
        assert_eq!(
            BUILD_INFORMATION_NUL_TERMINATED.strip_suffix('\0'),
            Some(BUILD_INFORMATION)
        );
    }
}
