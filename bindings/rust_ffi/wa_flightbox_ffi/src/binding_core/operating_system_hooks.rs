// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The platform hooks of every build (design D8): the cryptographically secure generator of the operating system
//! through `getrandom`, and the system wall clock. Nothing in the release interfaces takes randomness, a seed or a
//! clock.

use std::time::{SystemTime, UNIX_EPOCH};

use wa_flightbox::{PlatformHooks, RandomFailure};

/// The generator and the clock of the operating system, created for one encryptor creation and dropped after it.
#[derive(Clone, Copy, Debug, Default)]
pub struct OperatingSystemHooks;

impl PlatformHooks for OperatingSystemHooks {
    fn fill_random(&mut self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        // No fallback to any other source: a failure aborts the creation with the randomness error
        getrandom::fill(buffer).map_err(|_| RandomFailure)
    }

    fn unix_time_in_ten_thousandths_of_second(&mut self) -> Option<u64> {
        unix_time_in_ten_thousandths_of_second(SystemTime::now())
    }
}

/// A time as the Rust library takes it, in units of 1/10000 s since the Unix epoch, floored; `None` before the epoch
/// or beyond the range of `u64`.
pub fn unix_time_in_ten_thousandths_of_second(time: SystemTime) -> Option<u64> {
    let elapsed = time.duration_since(UNIX_EPOCH).ok()?;
    elapsed
        .as_secs()
        .checked_mul(10_000)?
        .checked_add(u64::from(elapsed.subsec_nanos() / 100_000))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn times_are_converted() {
        let time = UNIX_EPOCH + Duration::new(1_767_225_600, 123_456_789);
        assert_eq!(unix_time_in_ten_thousandths_of_second(time), Some(17_672_256_001_234));
        assert_eq!(unix_time_in_ten_thousandths_of_second(UNIX_EPOCH), Some(0));
        assert_eq!(
            unix_time_in_ten_thousandths_of_second(UNIX_EPOCH - Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn the_generator_fills_buffers() {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        OperatingSystemHooks.fill_random(&mut first).unwrap();
        OperatingSystemHooks.fill_random(&mut second).unwrap();
        assert_ne!(first, second);
        assert!(OperatingSystemHooks.unix_time_in_ten_thousandths_of_second().is_some());
    }
}
