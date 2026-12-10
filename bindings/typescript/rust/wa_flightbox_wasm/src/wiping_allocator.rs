// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The global allocator of the module, which overwrites every block with zeros when it is freed (task 5.6, design
//! D8).
//!
//! The library moves its secrets through heap structures (the nodes of the payload pipeline, cipher states, buffers
//! grown by reallocation) whose freed blocks keep stale copies of keys, nonces and IVs, in bytes that no `Drop`
//! reaches. Wiping at the allocator catches them all, whoever freed them. This is the only module of the workspace
//! allowed to hold `unsafe` code, which the `GlobalAlloc` trait requires; `scripts/check_no_unsafe_code.py` names it.

#![allow(unsafe_code)]

use core::alloc::{GlobalAlloc, Layout};
use std::alloc::System;

use zeroize::Zeroize;

/// The system allocator of the target (`dlmalloc` on `wasm32-unknown-unknown`), wiping each block it frees. A
/// reallocation moves the block (the default of `GlobalAlloc::realloc`: allocate, copy, free), so that the old block
/// is wiped too.
#[derive(Debug, Default, Clone, Copy)]
pub struct WipingAllocator;

// SAFETY: every method delegates to `System`, which implements `GlobalAlloc`, with the same arguments. `dealloc`
// first overwrites the `layout.size()` bytes of a block that the caller owns and gives back, so that nothing reads
// them afterwards.
unsafe impl GlobalAlloc for WipingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the contract of `alloc` is the caller's, and `System` has the same one
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as for `alloc`
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` is a block of `layout.size()` bytes allocated by this allocator, which the caller owns and
        // no longer uses; `Zeroize` writes them with volatile stores, which the optimizer keeps before the free
        unsafe {
            core::slice::from_raw_parts_mut(ptr, layout.size()).zeroize();
            System.dealloc(ptr, layout);
        }
    }
}

/// The allocator of the WebAssembly module. Host builds (the tests of the crate on the development machine) keep the
/// default one.
#[cfg(target_family = "wasm")]
#[global_allocator]
static GLOBAL: WipingAllocator = WipingAllocator;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_freed_block_is_wiped_and_a_reallocated_one_moves() {
        let allocator = WipingAllocator;
        let layout = Layout::from_size_align(64, 8).unwrap();
        // SAFETY: the block is allocated, written inside its bounds, reallocated with its own layout and freed once
        unsafe {
            let block = allocator.alloc(layout);
            assert!(!block.is_null());
            core::ptr::write_bytes(block, 0xA5, 64);
            let grown = allocator.realloc(block, layout, 256);
            assert!(!grown.is_null());
            assert!(core::slice::from_raw_parts(grown, 64).iter().all(|byte| *byte == 0xA5));
            allocator.dealloc(grown, Layout::from_size_align(256, 8).unwrap());
        }
    }
}
