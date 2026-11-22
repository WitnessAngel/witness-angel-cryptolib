// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Device profiles (design D2): loaded once, immutable, shared by the encryptors created from them through an
//! `Rc`, so that closing a profile does not invalidate its encryptors.

use alloc::rc::Rc;

use wa_flightbox::{DeviceProfile, EncryptorLimits, ErrorKind};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use crate::errors::WasmError;
use crate::javascript_bytes::{copy_from_javascript_array, expect_uint8_array};

/// The limits of the Rust library from the three numbers given by the TypeScript layer (which checks them first).
pub fn build_limits(
    key_cipher_nesting_depth: u32,
    cbor_nesting_depth: u32,
    rsa_modulus_max_bits: u32,
) -> Result<EncryptorLimits, WasmError> {
    let convert = |value: u32| usize::try_from(value).map_err(|_| WasmError::new(ErrorKind::InvalidArgument));
    Ok(EncryptorLimits::new(
        convert(key_cipher_nesting_depth)?,
        convert(cbor_nesting_depth)?,
        convert(rsa_modulus_max_bits)?,
    )?)
}

/// Load a profile from its WA-CBOR bytes, already in linear memory.
pub fn load_profile_from_bytes(
    bytes: &[u8],
    key_cipher_nesting_depth: u32,
    cbor_nesting_depth: u32,
    rsa_modulus_max_bits: u32,
) -> Result<Rc<DeviceProfile>, WasmError> {
    let limits = build_limits(key_cipher_nesting_depth, cbor_nesting_depth, rsa_modulus_max_bits)?;
    // Profiles hold public keys only: their bytes are not wiped
    Ok(Rc::new(DeviceProfile::load_from_cbor(bytes, &limits)?))
}

/// A loaded device profile.
#[wasm_bindgen]
pub struct WasmProfile {
    profile: Option<Rc<DeviceProfile>>,
}

impl WasmProfile {
    /// The loaded profile, or the wrong-state error once closed.
    pub fn shared_profile(&self) -> Result<Rc<DeviceProfile>, WasmError> {
        self.profile.clone().ok_or(WasmError::new(ErrorKind::WrongState))
    }

    /// A profile object over an already loaded profile.
    pub fn from_profile(profile: Rc<DeviceProfile>) -> Self {
        Self { profile: Some(profile) }
    }
}

#[wasm_bindgen]
impl WasmProfile {
    /// Load a profile from WA-CBOR bytes (a `Uint8Array`, copied), with the three limits of `EncryptorLimits`.
    pub fn load(
        bytes: JsValue,
        key_cipher_nesting_depth: u32,
        cbor_nesting_depth: u32,
        rsa_modulus_max_bits: u32,
    ) -> Result<WasmProfile, WasmError> {
        // The limits first, before the bytes are even copied
        build_limits(key_cipher_nesting_depth, cbor_nesting_depth, rsa_modulus_max_bits)?;
        let bytes = copy_from_javascript_array(&expect_uint8_array(bytes)?)?;
        let profile = load_profile_from_bytes(
            &bytes,
            key_cipher_nesting_depth,
            cbor_nesting_depth,
            rsa_modulus_max_bits,
        )?;
        Ok(Self::from_profile(profile))
    }

    /// The CBOR nesting depth the profile was loaded with, which bounds metadata too.
    #[wasm_bindgen(getter)]
    pub fn cbor_nesting_depth(&self) -> Result<u32, WasmError> {
        let depth = self.shared_profile()?.limits().max_cbor_nesting_depth();
        u32::try_from(depth).map_err(|_| WasmError::new(ErrorKind::InternalError))
    }

    /// Release the profile: encryptors created from it keep their own reference. Idempotent.
    pub fn close(&mut self) {
        self.profile = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wa_flightbox_backend_conformance::test_support::device_profile_sample;

    #[test]
    fn limits_are_those_of_the_library() {
        assert!(build_limits(8, 64, 4096).is_ok());
        assert_eq!(
            build_limits(8, 65, 4096).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            build_limits(0, 64, 4096).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            build_limits(8, 64, 4100).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn a_profile_survives_its_closing() {
        let bytes = device_profile_sample("corpus_2026_current_01");
        let mut profile = WasmProfile::from_profile(load_profile_from_bytes(&bytes, 8, 64, 4096).unwrap());
        let kept = profile.shared_profile().unwrap();
        profile.close();
        profile.close();
        assert_eq!(profile.shared_profile().unwrap_err().kind(), ErrorKind::WrongState);
        assert_eq!(kept.trustee_public_key_count(), 1);
    }
}
