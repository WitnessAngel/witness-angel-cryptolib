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
/// start_time`, which give the same bytes.
pub fn create_deterministic_encryptor(
    profile: &LoadedProfile,
    metadata_cbor: Option<&[u8]>,
    options: OptionValues,
    layout: CryptainerLayout,
    seed: u64,
    start_time: u64,
) -> Result<Encryptor, BindingError> {
    let mut hooks = deterministic_hooks(seed, start_time);
    Encryptor::create_with_hooks(profile, metadata_cbor, options, layout, &mut hooks)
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
