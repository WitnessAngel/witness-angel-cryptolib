// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Test builds only (cargo feature `test-support`, design D8, spec "Test-only deterministic randomness"): creation
//! with the deterministic generator and incrementing clock of the C and Rust test drivers, from a seed and a start
//! time. The edges expose it as `wa_ffi_test_*` functions and as the natives of `NativeTestSupportBridge`.

use wa_flightbox_backend_conformance::test_support::DeterministicHooks;

use crate::binding_core::encryptor::{CryptainerLayout, Encryptor};
use crate::binding_core::limits_and_options::OptionValues;
use crate::binding_core::loaded_profile::LoadedProfile;
use crate::binding_core::status::BindingError;

pub use crate::binding_core::live_object_counters::{live_encryptor_count, live_profile_count};

/// The marker string of test-support builds, kept by the compiler; the build information also holds it.
#[used]
pub static TEST_SUPPORT_MARKER: [u8; 35] = *b"WA_FLIGHTBOX_FFI_TEST_SUPPORT_BUILD";

/// The default start time of the test drivers, 2026-01-01T00:00:00Z in 1/10000 s.
pub const DEFAULT_START_TIME: u64 = DeterministicHooks::DEFAULT_TIME;

fn deterministic_hooks(seed: u64, start_time: u64) -> DeterministicHooks {
    let mut hooks = DeterministicHooks::new(seed);
    hooks.unix_time_in_ten_thousandths_of_second = Some(start_time);
    hooks
}

/// [`Encryptor::create`] with the hooks of the Rust test driver's `encrypt-cryptainer` for `--seed seed --time
/// start_time`, which give the same bytes. The encryptor keeps the number of random calls of its creation
/// ([`Encryptor::random_call_count`]), the `random_call_count` of that driver, as the chunk calls and finalization
/// draw nothing. A failed creation returns no count: its errors come before the first draw, except those of the
/// crypto backend and a flightbox file head over 16 MiB, which no valid loaded profile and decodable metadata gives
/// (this generator cannot fail).
pub fn create_deterministic_encryptor(
    profile: &LoadedProfile,
    metadata_cbor: Option<&[u8]>,
    options: OptionValues,
    layout: CryptainerLayout,
    seed: u64,
    start_time: u64,
) -> Result<Encryptor, BindingError> {
    let mut hooks = deterministic_hooks(seed, start_time);
    let mut encryptor = Encryptor::create_with_hooks(profile, metadata_cbor, options, layout, &mut hooks)?;
    encryptor.set_random_call_count(hooks.random_call_count);
    Ok(encryptor)
}

/// Every random output of at least 12 bytes that [`create_deterministic_encryptor`] draws for these arguments,
/// for the search of secrets in outputs (spec "Only public data returned").
pub fn deterministic_random_draws(
    profile: &LoadedProfile,
    metadata_cbor: Option<&[u8]>,
    options: OptionValues,
    layout: CryptainerLayout,
    seed: u64,
    start_time: u64,
) -> Result<Vec<Vec<u8>>, BindingError> {
    let mut hooks = deterministic_hooks(seed, start_time);
    hooks.recorded_outputs = Some(Vec::new());
    Encryptor::create_with_hooks(profile, metadata_cbor, options, layout, &mut hooks)?;
    Ok(hooks.recorded_outputs.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding_core::limits_and_options::{DOCUMENT_FORMAT_CBOR, LimitValues};
    use wa_flightbox_backend_conformance::test_support::device_profile_sample;

    fn random_call_count_of_driver(profile: &LoadedProfile, layout: CryptainerLayout, options: OptionValues) -> u64 {
        let mut hooks = deterministic_hooks(7, DEFAULT_START_TIME);
        Encryptor::create_with_hooks(profile, None, options, layout, &mut hooks).unwrap();
        hooks.random_call_count
    }

    #[test]
    fn deterministic_encryptors_keep_the_random_calls_of_their_creation() {
        let profile =
            LoadedProfile::load(&device_profile_sample("corpus_2026_current_01"), LimitValues::default()).unwrap();
        let options = OptionValues {
            document_format: DOCUMENT_FORMAT_CBOR,
            ..OptionValues::default()
        };
        let mut counts = Vec::new();
        for layout in [
            CryptainerLayout::Inline,
            CryptainerLayout::Offloaded,
            CryptainerLayout::FlightboxFile,
        ] {
            let encryptor =
                create_deterministic_encryptor(&profile, None, options, layout, 7, DEFAULT_START_TIME).unwrap();
            let count = encryptor.random_call_count();
            assert!(count > 0);
            assert_eq!(count, random_call_count_of_driver(&profile, layout, options));
            // The chunk calls and finalization draw nothing, and the count stays readable once finished
            encryptor
                .encrypt_chunk_in_place(b"payload", |_| Ok::<_, BindingError>(()))
                .unwrap();
            encryptor.finalize_cryptainer(|_| Ok::<_, BindingError>(())).unwrap();
            assert_eq!(encryptor.random_call_count(), count);
            counts.push(count);
        }
        // A flightbox file draws as an offloaded cryptainer (section 11.1 of the format specification)
        assert_eq!(counts[1], counts[2]);
        // The operating-system creation has no count
        let encryptor = Encryptor::create(&profile, None, options, CryptainerLayout::Offloaded).unwrap();
        assert_eq!(encryptor.random_call_count(), 0);
    }
}
