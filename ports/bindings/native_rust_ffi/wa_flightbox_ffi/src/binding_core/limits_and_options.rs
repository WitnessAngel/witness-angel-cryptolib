// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Limits and options (spec "Limits and options"), given by the edges as plain integers and checked by the Rust
//! library: limits when they are built, before any profile is loaded, and options at creation, before any random
//! draw.

use wa_flightbox::{DocumentFormat, EncryptorLimits, EncryptorOptions};

use crate::binding_core::status::{BindingError, Status};

/// The document format code of relaxed Extended JSON (`.crypt.json`), the default.
pub const DOCUMENT_FORMAT_EXTENDED_JSON: u32 = 1;
/// The document format code of WA-CBOR (`.crypt.cbor`).
pub const DOCUMENT_FORMAT_CBOR: u32 = 2;

/// The three limits of `EncryptorLimits`, as the edges carry them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitValues {
    /// Key cipher nesting depth, 1..=64 (default 8).
    pub max_key_cipher_nesting_depth: u32,
    /// CBOR item nesting depth, 8..=64 (default 64), for profiles and metadata.
    pub max_cbor_nesting_depth: u32,
    /// Largest RSA modulus in bits, a multiple of 8 in 2048..=8192 (default 4096).
    pub max_rsa_modulus_bits: u32,
}

impl Default for LimitValues {
    fn default() -> Self {
        let limits = EncryptorLimits::default();
        Self {
            max_key_cipher_nesting_depth: saturating_u32(limits.max_key_cipher_nesting_depth()),
            max_cbor_nesting_depth: saturating_u32(limits.max_cbor_nesting_depth()),
            max_rsa_modulus_bits: saturating_u32(limits.max_rsa_modulus_bits()),
        }
    }
}

impl LimitValues {
    /// The limits of the Rust library, the invalid-argument error outside its ranges.
    pub fn to_encryptor_limits(self) -> Result<EncryptorLimits, BindingError> {
        Ok(EncryptorLimits::new(
            to_usize(self.max_key_cipher_nesting_depth)?,
            to_usize(self.max_cbor_nesting_depth)?,
            to_usize(self.max_rsa_modulus_bits)?,
        )?)
    }
}

/// The two options of `EncryptorOptions`, as the edges carry them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionValues {
    /// [`DOCUMENT_FORMAT_EXTENDED_JSON`] (default) or [`DOCUMENT_FORMAT_CBOR`].
    pub document_format: u32,
    /// Size of the internal processing slices, a multiple of 16 of at least 16 (default 4096).
    pub payload_processing_slice_size: u32,
}

impl Default for OptionValues {
    fn default() -> Self {
        Self {
            document_format: DOCUMENT_FORMAT_EXTENDED_JSON,
            payload_processing_slice_size: saturating_u32(EncryptorOptions::DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE),
        }
    }
}

impl OptionValues {
    /// The options of the Rust library. An unknown format code is the invalid-argument error; the slice size is
    /// checked by the library at creation.
    pub fn to_encryptor_options(self) -> Result<EncryptorOptions, BindingError> {
        Ok(EncryptorOptions {
            document_format: document_format_of_code(self.document_format)?,
            payload_processing_slice_size: to_usize(self.payload_processing_slice_size)?,
        })
    }
}

/// The document format of a format code: never the build default, which no edge can select.
pub fn document_format_of_code(code: u32) -> Result<DocumentFormat, BindingError> {
    match code {
        DOCUMENT_FORMAT_EXTENDED_JSON => Ok(DocumentFormat::ExtendedJson),
        DOCUMENT_FORMAT_CBOR => Ok(DocumentFormat::Cbor),
        _ => Err(BindingError::new(Status::InvalidArgument)),
    }
}

/// The lowercase cryptainer file suffix of a format code (`.crypt.json` or `.crypt.cbor`), `None` for an unknown
/// code.
pub fn cryptainer_suffix_of_code(code: u32) -> Option<&'static str> {
    document_format_of_code(code).ok()?.cryptainer_suffix()
}

fn to_usize(value: u32) -> Result<usize, BindingError> {
    usize::try_from(value).map_err(|_| BindingError::new(Status::InvalidArgument))
}

fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_those_of_the_library() {
        let limits = LimitValues::default();
        assert_eq!(
            (
                limits.max_key_cipher_nesting_depth,
                limits.max_cbor_nesting_depth,
                limits.max_rsa_modulus_bits
            ),
            (8, 64, 4096)
        );
        assert_eq!(limits.to_encryptor_limits().unwrap(), EncryptorLimits::default());
        let options = OptionValues::default();
        assert_eq!(
            (options.document_format, options.payload_processing_slice_size),
            (1, 4096)
        );
        let library_options = options.to_encryptor_options().unwrap();
        assert_eq!(library_options.document_format, DocumentFormat::ExtendedJson);
        assert_eq!(library_options.payload_processing_slice_size, 4096);
    }

    #[test]
    fn out_of_range_limits_and_formats_are_refused() {
        for (key_depth, cbor_depth, rsa_bits) in [(0, 64, 4096), (65, 64, 4096), (8, 65, 4096), (8, 7, 4096)]
            .into_iter()
            .chain([(8, 64, 2040), (8, 64, 4100), (8, 64, 8200), (u32::MAX, 64, 4096)])
        {
            let limits = LimitValues {
                max_key_cipher_nesting_depth: key_depth,
                max_cbor_nesting_depth: cbor_depth,
                max_rsa_modulus_bits: rsa_bits,
            };
            assert_eq!(
                limits.to_encryptor_limits().unwrap_err().status(),
                Status::InvalidArgument,
                "{limits:?}"
            );
        }
        let custom = LimitValues {
            max_key_cipher_nesting_depth: 1,
            max_cbor_nesting_depth: 8,
            max_rsa_modulus_bits: 8192,
        };
        assert_eq!(custom.to_encryptor_limits().unwrap().max_rsa_modulus_bits(), 8192);
        for code in [0, 3, u32::MAX] {
            let options = OptionValues {
                document_format: code,
                ..OptionValues::default()
            };
            assert_eq!(
                options.to_encryptor_options().unwrap_err().status(),
                Status::InvalidArgument
            );
            assert_eq!(cryptainer_suffix_of_code(code), None);
        }
        assert_eq!(
            cryptainer_suffix_of_code(DOCUMENT_FORMAT_EXTENDED_JSON),
            Some(".crypt.json")
        );
        assert_eq!(cryptainer_suffix_of_code(DOCUMENT_FORMAT_CBOR), Some(".crypt.cbor"));
    }
}
