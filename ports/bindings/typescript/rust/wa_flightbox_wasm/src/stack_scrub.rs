// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Overwriting the unused part of the WebAssembly shadow stack (task 5.6, design D8).
//!
//! The library and its backend move secrets through stack frames (cipher states, `Result` values, key and nonce
//! arrays) without wiping the slots they leave. Those frames lie below the stack pointer once the call returns, so
//! they cannot be reached by the code that owns the secret; the only way to remove them is to walk over the same
//! memory with a deeper frame of zeros, after the secrets are dropped.

use zeroize::Zeroize;

/// How deep below the current frame the zeros go. The shadow stack of the module is 1 MiB, of which the calls from
/// JavaScript use a few tens of KiB; the largest residues found lay within 40 KiB of its top.
const SCRUBBED_BYTES: usize = 256 * 1024;

/// Overwrite with zeros the `SCRUBBED_BYTES` below the frame of the caller. Call it after the secrets of the
/// current operation are dropped, from a function exported to JavaScript or one it calls.
#[inline(never)]
pub fn scrub_unused_stack() {
    let mut area = [0u8; SCRUBBED_BYTES];
    // Volatile writes: the array is never read, so plain stores would be removed
    area.zeroize();
    core::hint::black_box(&area);
}
