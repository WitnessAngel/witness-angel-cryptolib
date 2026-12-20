// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Cryptainer metadata at the boundary (design D12): WA-CBOR bytes, decoded by the Rust library within the device
//! profile sub-profile and the CBOR nesting limit of the profile. The other rules (a map at the top, the nesting
//! limit at the depth of metadata in cryptainers) are applied by the library at creation, before any random draw.

use wa_flightbox::{Value, decode_document_from_cbor};

use crate::binding_core::loaded_profile::LoadedProfile;
use crate::binding_core::status::BindingError;

/// The metadata tree of WA-CBOR bytes, `None` for no metadata. Errors: decoding error (also for an Extended JSON
/// keyword map), unsupported type, nesting too deep, out of memory.
pub fn decode_metadata(profile: &LoadedProfile, metadata_cbor: Option<&[u8]>) -> Result<Option<Value>, BindingError> {
    metadata_cbor
        .map(|bytes| decode_document_from_cbor(bytes, profile.limits()))
        .transpose()
        .map_err(BindingError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding_core::limits_and_options::LimitValues;
    use crate::binding_core::status::Status;
    use wa_flightbox_backend_conformance::test_support::device_profile_sample;

    fn profile(max_cbor_nesting_depth: u32) -> LoadedProfile {
        let limits = LimitValues {
            max_cbor_nesting_depth,
            ..LimitValues::default()
        };
        LoadedProfile::load(&device_profile_sample("corpus_2026_current_01"), limits).unwrap()
    }

    /// `depth` nested arrays around an empty map.
    fn nested_arrays(depth: usize) -> Vec<u8> {
        let mut cbor = vec![0x81; depth];
        cbor.push(0xa0);
        cbor
    }

    #[test]
    fn valid_metadata_is_decoded() {
        // {"k": h'01', "u": 37(h'00112233445566778899aabbccddeeff')}
        let mut cbor = vec![0xa2, 0x61, b'k', 0x41, 0x01, 0x61, b'u', 0xd8, 0x25, 0x50];
        cbor.extend(0u8..16);
        let metadata = decode_metadata(&profile(64), Some(&cbor)).unwrap().unwrap();
        assert_eq!(metadata.get("k").and_then(Value::as_bytes), Some(&[1u8][..]));
        assert_eq!(
            metadata.get("u").and_then(Value::as_uuid).map(|uuid| uuid[15]),
            Some(15)
        );
        assert_eq!(decode_metadata(&profile(64), None).unwrap(), None);
    }

    #[test]
    fn a_non_map_top_level_is_decoded_then_refused_at_creation() {
        // An array is a document of the sub-profile: the library refuses it as metadata at creation
        let metadata = decode_metadata(&profile(64), Some(&[0x80])).unwrap().unwrap();
        assert!(metadata.as_array().is_some());
        // A bare integer is not a document
        assert_eq!(
            decode_metadata(&profile(64), Some(&[0x01])).unwrap_err().status(),
            Status::DecodingError
        );
    }

    #[test]
    fn invalid_metadata_is_refused() {
        // {"$uuid": "0123"}: invalid WA-CBOR for the decoder of the Rust library (whose documentation states the
        // invalid-profile error), as for the C library and the Rust test driver
        let keyword_map = [0xa1, 0x65, b'$', b'u', b'u', b'i', b'd', 0x64, b'0', b'1', b'2', b'3'];
        assert_eq!(
            decode_metadata(&profile(64), Some(&keyword_map)).unwrap_err().status(),
            Status::DecodingError
        );
        // {"ratio": 1.5}
        let float = [0xa1, 0x65, b'r', b'a', b't', b'i', b'o', 0xf9, 0x3e, 0x00];
        assert_eq!(
            decode_metadata(&profile(64), Some(&float)).unwrap_err().status(),
            Status::UnsupportedType
        );
        assert_eq!(
            decode_metadata(&profile(64), Some(&[])).unwrap_err().status(),
            Status::DecodingError
        );
        // The limit of the profile applies
        assert!(decode_metadata(&profile(16), Some(&nested_arrays(15))).is_ok());
        assert_eq!(
            decode_metadata(&profile(16), Some(&nested_arrays(16)))
                .unwrap_err()
                .status(),
            Status::NestingTooDeep
        );
    }
}
