// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The version and the build information of the library, with the fields common to every flightbox implementation
//! (capability flightbox-encryptor-api, requirement "Version and build information").

use crate::crypto_backend::CryptoBackend;

/// The version of the library, from its Cargo package.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The names of the document formats compiled in, as in build information.
const ENABLED_DOCUMENT_FORMAT_NAMES: &[&str] = &[
    #[cfg(feature = "extended-json")]
    "json",
    #[cfg(feature = "wa-cbor")]
    "cbor",
];

/// What a build of the library holds. Its fields are named like the keys of the build information of the other
/// flightbox implementations, which give it as JSON (`implementation`, `version`, `backend`, `document_formats`,
/// `test_support`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildInformation {
    /// `"rust"`.
    pub implementation: &'static str,
    /// [`VERSION`].
    pub version: &'static str,
    /// The name of the crypto backend ([`CryptoBackend::NAME`]), such as `RUSTCRYPTO`.
    pub backend: &'static str,
    /// The document formats compiled in, among `"json"` (Extended JSON) and `"cbor"` (WA-CBOR), in this order.
    pub document_formats: &'static [&'static str],
    /// Whether test-only entry points are compiled in: always false, the deterministic hooks of the tests being in
    /// the conformance crate.
    pub test_support: bool,
}

/// The build information of the library over the crypto backend `B`.
pub fn build_information<B: CryptoBackend>() -> BuildInformation {
    BuildInformation {
        implementation: "rust",
        version: VERSION,
        backend: B::NAME,
        document_formats: ENABLED_DOCUMENT_FORMAT_NAMES,
        test_support: false,
    }
}
