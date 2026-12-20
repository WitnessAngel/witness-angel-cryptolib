// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The build information of the module, one static JSON object with the keys of the build information of every
//! flightbox implementation (capability flightbox-encryptor-api): `implementation` is `rust` and
//! `native_library_version` repeats `version`, the TypeScript layer reporting its own implementation and version
//! over these fields while keeping the version of the module. A test build reports `"test_support": true`.

use alloc::string::String;

use wasm_bindgen::prelude::wasm_bindgen;

#[cfg(feature = "test-support")]
macro_rules! test_support_field {
    () => {
        r#""test_support":true"#
    };
}
#[cfg(not(feature = "test-support"))]
macro_rules! test_support_field {
    () => {
        r#""test_support":false"#
    };
}

/// The build information, e.g. `{"implementation":"rust","version":"0.1.0","native_library_version":"0.1.0",
/// "backend":"RUSTCRYPTO","document_formats":["json","cbor"],"test_support":false}`: the backend and both document
/// formats are always compiled in (design D7 of add-typescript-flightbox-wasm-bindings).
pub const BUILD_INFORMATION: &str = concat!(
    r#"{"implementation":"rust","version":""#,
    env!("CARGO_PKG_VERSION"),
    r#"","native_library_version":""#,
    env!("CARGO_PKG_VERSION"),
    r#"","backend":"RUSTCRYPTO","document_formats":["json","cbor"],"#,
    test_support_field!(),
    "}"
);

/// [`BUILD_INFORMATION`], read by `getBuildInformation()` of the TypeScript layer.
#[wasm_bindgen]
pub fn build_information() -> String {
    String::from(BUILD_INFORMATION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryptor::Backend;
    use wa_flightbox::crypto_backend::CryptoBackend;

    #[test]
    fn the_build_information_matches_the_library() {
        let information: serde_json::Value = serde_json::from_str(BUILD_INFORMATION).unwrap();
        let library = wa_flightbox::build_information::<Backend>();
        assert_eq!(information["implementation"], "rust");
        assert_eq!(information["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(information["native_library_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(information["backend"], Backend::NAME);
        assert_eq!(information["backend"], library.backend);
        let formats: Vec<&str> = information["document_formats"]
            .as_array()
            .unwrap()
            .iter()
            .map(|format| format.as_str().unwrap())
            .collect();
        assert_eq!(formats, library.document_formats);
        assert_eq!(information["test_support"], cfg!(feature = "test-support"));
        assert_eq!(information.as_object().unwrap().len(), 6);
    }
}
