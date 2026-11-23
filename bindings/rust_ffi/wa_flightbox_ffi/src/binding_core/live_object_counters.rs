// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Test builds only (cargo feature `test-support`, design D8): the numbers of native profiles and encryptors alive
//! in the process, for the reclamation tests of the language layers.

use std::sync::atomic::{AtomicU64, Ordering};

static LIVE_PROFILE_COUNT: AtomicU64 = AtomicU64::new(0);
static LIVE_ENCRYPTOR_COUNT: AtomicU64 = AtomicU64::new(0);

/// Counted from its creation to its drop, as a field of the object it counts.
#[derive(Debug)]
pub struct LiveObject {
    counter: &'static AtomicU64,
}

impl LiveObject {
    /// The count of a profile.
    pub fn profile() -> Self {
        Self::counted_by(&LIVE_PROFILE_COUNT)
    }

    /// The count of an encryptor.
    pub fn encryptor() -> Self {
        Self::counted_by(&LIVE_ENCRYPTOR_COUNT)
    }

    fn counted_by(counter: &'static AtomicU64) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self { counter }
    }
}

impl Drop for LiveObject {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The number of native profiles not yet released.
pub fn live_profile_count() -> u64 {
    LIVE_PROFILE_COUNT.load(Ordering::SeqCst)
}

/// The number of native encryptors not yet released, in any state.
pub fn live_encryptor_count() -> u64 {
    LIVE_ENCRYPTOR_COUNT.load(Ordering::SeqCst)
}
