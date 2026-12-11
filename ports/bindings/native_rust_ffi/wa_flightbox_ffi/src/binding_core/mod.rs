// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The safe binding core (design D5): profiles, encryptors, the operating-system hooks, the error mapping and the
//! metadata decoding, over the public API of the Rust library. Both edges call it; it holds no `unsafe` code.

pub mod build_information;
pub mod encryptor;
pub mod limits_and_options;
#[cfg(feature = "test-support")]
pub mod live_object_counters;
pub mod loaded_profile;
pub mod metadata_decoding;
pub mod operating_system_hooks;
pub mod status;
#[cfg(feature = "test-support")]
pub mod test_support;
