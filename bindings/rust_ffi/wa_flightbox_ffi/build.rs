// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Refuses any panic strategy other than unwinding (design D9): both edges catch panics at the boundary and report
//! the internal error, which `panic = "abort"` would turn into a process abort.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let panic_strategy = std::env::var("CARGO_CFG_PANIC").unwrap_or_default();
    if panic_strategy != "unwind" {
        panic!(
            "wa_flightbox_ffi must be built with panic = \"unwind\" (found {panic_strategy:?}): the C ABI and the JNI \
             edge catch panics at the boundary"
        );
    }
}
