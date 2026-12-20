// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Device profiles (spec "Encryptor operations over the Rust library"): loaded once, immutable, usable from any
//! thread. An encryptor copies what it needs of its profile at creation and keeps no reference to it, so that
//! releasing a profile never affects the encryptors created from it.

use wa_flightbox::{DeviceProfile, EncryptorLimits};

use crate::binding_core::limits_and_options::LimitValues;
use crate::binding_core::status::BindingError;

/// A loaded device profile.
#[derive(Debug)]
pub struct LoadedProfile {
    device_profile: DeviceProfile,
    #[cfg(feature = "test-support")]
    _live_object: crate::binding_core::live_object_counters::LiveObject,
}

impl LoadedProfile {
    /// Load a profile from its WA-CBOR bytes with the given limits, which are checked before the bytes are read.
    /// Profiles hold public keys only: their bytes are not wiped.
    pub fn load(profile_cbor: &[u8], limits: LimitValues) -> Result<Self, BindingError> {
        let limits = limits.to_encryptor_limits()?;
        let device_profile = DeviceProfile::load_from_cbor(profile_cbor, &limits)?;
        Ok(Self {
            device_profile,
            #[cfg(feature = "test-support")]
            _live_object: crate::binding_core::live_object_counters::LiveObject::profile(),
        })
    }

    /// The profile of the Rust library.
    pub fn device_profile(&self) -> &DeviceProfile {
        &self.device_profile
    }

    /// The limits the profile was loaded with, which also bound the metadata of its encryptors.
    pub fn limits(&self) -> &EncryptorLimits {
        self.device_profile.limits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding_core::status::Status;
    use wa_flightbox_backend_conformance::test_support::device_profile_sample;

    #[test]
    fn profiles_are_loaded_with_their_limits() {
        let bytes = device_profile_sample("corpus_2026_current_01");
        let profile = LoadedProfile::load(&bytes, LimitValues::default()).unwrap();
        assert_eq!(profile.limits(), &EncryptorLimits::default());
        assert_eq!(profile.device_profile().trustee_public_key_count(), 1);
        let custom = LimitValues {
            max_cbor_nesting_depth: 32,
            ..LimitValues::default()
        };
        assert_eq!(
            LoadedProfile::load(&bytes, custom)
                .unwrap()
                .limits()
                .max_cbor_nesting_depth(),
            32
        );
    }

    #[test]
    fn limits_are_checked_before_the_bytes() {
        let limits = LimitValues {
            max_cbor_nesting_depth: 65,
            ..LimitValues::default()
        };
        // Invalid bytes: the limits are refused first
        let error = LoadedProfile::load(b"\xff", limits).unwrap_err();
        assert_eq!(error.status(), Status::InvalidArgument);
        assert_eq!(
            LoadedProfile::load(b"\xff", LimitValues::default())
                .unwrap_err()
                .status(),
            Status::DecodingError
        );
    }

    #[test]
    fn errors_keep_their_location() {
        let bytes = device_profile_sample("format_version_2");
        let error = LoadedProfile::load(&bytes, LimitValues::default()).unwrap_err();
        assert_eq!(error.status(), Status::UnsupportedFormat);
        assert_eq!(error.location(), "device_profile_format");
        let bytes = device_profile_sample("corpus_2026_current_01");
        let error = LoadedProfile::load(&bytes[..bytes.len() - 1], LimitValues::default()).unwrap_err();
        assert_eq!(error.status(), Status::DecodingError);
        assert_eq!(error.location(), "");
    }
}
