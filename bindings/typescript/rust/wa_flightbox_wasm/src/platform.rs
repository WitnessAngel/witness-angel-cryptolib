// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Platform hooks of release builds (design D4): `crypto.getRandomValues` through `getrandom` and its `wasm_js`
//! backend, and the clock from `Date.now()`. Nothing in the release interface takes randomness, a seed or a clock.

use wa_flightbox::{PlatformHooks, RandomFailure};

/// The cryptographically secure generator and the wall clock of the JavaScript platform.
#[derive(Clone, Copy, Debug, Default)]
pub struct JavaScriptPlatformHooks;

impl PlatformHooks for JavaScriptPlatformHooks {
    fn fill_random(&mut self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        // No fallback to any other source: a failure aborts the creation with the randomness error
        getrandom::fill(buffer).map_err(|_| RandomFailure)
    }

    fn unix_time_in_ten_thousandths_of_second(&mut self) -> Option<u64> {
        unix_time_in_ten_thousandths_of_second()
    }
}

/// `Date.now()` in units of 1/10000 s, `None` when it is not a finite non-negative number.
#[cfg(target_family = "wasm")]
pub fn unix_time_in_ten_thousandths_of_second() -> Option<u64> {
    #[wasm_bindgen::prelude::wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_namespace = Date, js_name = now, catch)]
        fn date_now() -> Result<f64, wasm_bindgen::JsValue>;
    }
    convert_milliseconds(date_now().ok()?)
}

/// The system clock, for the host-target unit tests (`SystemTime::now()` panics on `wasm32-unknown-unknown`).
#[cfg(not(target_family = "wasm"))]
pub fn unix_time_in_ten_thousandths_of_second() -> Option<u64> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    convert_milliseconds(elapsed.as_secs_f64() * 1000.0)
}

/// Milliseconds as a JavaScript number, to 1/10000 s, floored.
pub fn convert_milliseconds(milliseconds: f64) -> Option<u64> {
    let ten_thousandths = (milliseconds * 10.0).floor();
    // 2^64 is exactly representable; anything at or above it, negative, or not finite has no u64 value
    if ten_thousandths.is_finite() && (0.0..18_446_744_073_709_551_616.0).contains(&ten_thousandths) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(ten_thousandths as u64)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milliseconds_are_converted_and_checked() {
        assert_eq!(convert_milliseconds(1_767_225_600_000.0), Some(17_672_256_000_000));
        assert_eq!(convert_milliseconds(1.23456), Some(12));
        assert_eq!(convert_milliseconds(f64::NAN), None);
        assert_eq!(convert_milliseconds(f64::INFINITY), None);
        assert_eq!(convert_milliseconds(-1.0), None);
        assert!(
            JavaScriptPlatformHooks
                .unix_time_in_ten_thousandths_of_second()
                .is_some()
        );
        let mut buffer = [0u8; 32];
        JavaScriptPlatformHooks.fill_random(&mut buffer).unwrap();
        assert_ne!(buffer, [0u8; 32]);
    }
}
