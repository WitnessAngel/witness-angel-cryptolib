// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Secret hygiene of the binding core under a scanning global allocator (task 2.8, design D16): no block released
//! while an encryptor is used and released holds key bytes or chunk bytes, whatever state the encryptor is released
//! in (open, finished, failed after a failed delivery, poisoned by a panic), for copied and in-place chunks.
//!
//! Key bytes are the first 16 bytes of every random output of 32 bytes or more of the creation (symkeys, Shamir
//! coefficients, X25519 scalars, ML-KEM coins, OAEP seeds), raw and as the base64 text that Extended JSON holds,
//! recorded by a first deterministic run. Chunk bytes are 16-byte pieces of the plaintext. The allocator, modelled on
//! `wa_flightbox/tests/allocator_robustness.rs`, only tracks the thread that asked for it. This test binary is not
//! shipped; its `unsafe` code is the allocator itself.

#![cfg(feature = "test-support")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};

use wa_flightbox_backend_conformance::test_support::device_profile_sample;
use wa_flightbox_ffi::binding_core::encryptor::{CopiedChunkSource, CryptainerLayout, Encryptor};
use wa_flightbox_ffi::binding_core::limits_and_options::{LimitValues, OptionValues};
use wa_flightbox_ffi::binding_core::loaded_profile::LoadedProfile;
use wa_flightbox_ffi::binding_core::status::{BindingError, Status};
use wa_flightbox_ffi::binding_core::test_support::{
    DEFAULT_START_TIME, create_deterministic_encryptor, deterministic_random_draws,
};

thread_local! {
    static IS_TRACKING: Cell<bool> = const { Cell::new(false) };
    /// Patterns searched in every released block
    static SECRET_PATTERNS: Cell<&'static [Vec<u8>]> = const { Cell::new(&[]) };
    static RELEASED_SECRET_COUNT: Cell<usize> = const { Cell::new(0) };
    static SCANNED_BLOCK_COUNT: Cell<usize> = const { Cell::new(0) };
    static LIVE_BYTES: Cell<isize> = const { Cell::new(0) };
}

struct ScanningAllocator;

fn contains(block: &[u8], pattern: &[u8]) -> bool {
    !pattern.is_empty() && block.windows(pattern.len()).any(|window| window == pattern)
}

// SAFETY: every call is forwarded to the system allocator with the layout it was given; the bookkeeping only
// touches thread-local cells without destructors, and reads the block being released, which is still valid.
unsafe impl GlobalAlloc for ScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if IS_TRACKING.get() {
            LIVE_BYTES.set(LIVE_BYTES.get() + layout.size() as isize);
            // Zeroed blocks: a released block only holds what the tracked run wrote to it
            // SAFETY: the layout is the caller's, forwarded unchanged, under the contract of `GlobalAlloc::alloc`
            return unsafe { System.alloc_zeroed(layout) };
        }
        // SAFETY: the layout is the caller's, forwarded unchanged, under the contract of `GlobalAlloc::alloc`
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if IS_TRACKING.get() {
            LIVE_BYTES.set(LIVE_BYTES.get() - layout.size() as isize);
            let patterns = SECRET_PATTERNS.get();
            // SAFETY: the block is still allocated, with `layout.size()` bytes, until the call below
            let block = unsafe { core::slice::from_raw_parts(pointer, layout.size()) };
            SCANNED_BLOCK_COUNT.set(SCANNED_BLOCK_COUNT.get() + 1);
            if patterns.iter().any(|pattern| contains(block, pattern)) {
                RELEASED_SECRET_COUNT.set(RELEASED_SECRET_COUNT.get() + 1);
            }
        }
        // SAFETY: the block was allocated by `System` in `alloc` above with this layout, which the caller passes back
        unsafe { System.dealloc(pointer, layout) }
    }
    // The default `realloc` allocates, copies and releases through the two functions above: a block moved by a
    // growing `Vec` is scanned like any released block
}

#[global_allocator]
static ALLOCATOR: ScanningAllocator = ScanningAllocator;

#[derive(Debug)]
struct Tracking {
    released_secret_count: usize,
    scanned_block_count: usize,
    leaked_bytes: isize,
}

fn track<T>(patterns: &'static [Vec<u8>], workload: impl FnOnce() -> T) -> (T, Tracking) {
    RELEASED_SECRET_COUNT.set(0);
    SCANNED_BLOCK_COUNT.set(0);
    LIVE_BYTES.set(0);
    SECRET_PATTERNS.set(patterns);
    IS_TRACKING.set(true);
    let result = workload();
    IS_TRACKING.set(false);
    SECRET_PATTERNS.set(&[]);
    let tracking = Tracking {
        released_secret_count: RELEASED_SECRET_COUNT.get(),
        scanned_block_count: SCANNED_BLOCK_COUNT.get(),
        leaked_bytes: LIVE_BYTES.get(),
    };
    (result, tracking)
}

fn encode_base64(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    assert!(bytes.len().is_multiple_of(3));
    bytes
        .chunks(3)
        .flat_map(|triple| {
            let group = u32::from(triple[0]) << 16 | u32::from(triple[1]) << 8 | u32::from(triple[2]);
            [18, 12, 6, 0].map(|shift| ALPHABET[(group >> shift) as usize & 63])
        })
        .collect()
}

/// A plaintext of distinct 16-byte pieces, none of them all zeros.
fn plaintext(length: usize) -> Vec<u8> {
    (0..length as u32)
        .map(|index| (index.wrapping_mul(131) ^ (index >> 8).wrapping_mul(29)) as u8 | 1)
        .collect()
}

/// The patterns of the key bytes of a creation and of the chunk bytes of the plaintext.
fn secret_patterns(random_draws: &[Vec<u8>], plaintext: &[u8]) -> &'static [Vec<u8>] {
    let mut patterns = Vec::new();
    for output in random_draws.iter().filter(|output| output.len() >= 32) {
        patterns.push(output[..16].to_vec());
        patterns.push(encode_base64(&output[..15]));
    }
    assert!(!patterns.is_empty());
    for offset in (0..plaintext.len().saturating_sub(16)).step_by(8191) {
        patterns.push(plaintext[offset..offset + 16].to_vec());
    }
    Box::leak(patterns.into_boxed_slice())
}

/// A copied chunk that counts the delivered bytes without allocating, and can refuse its delivery.
struct CountingSliceSource<'a> {
    chunk: &'a [u8],
    delivered_byte_count: &'a mut usize,
    refuses_delivery: bool,
}

impl CopiedChunkSource for CountingSliceSource<'_> {
    type Output = ();
    type Error = BindingError;

    fn copy_window(&mut self, offset: usize, window: &mut [u8]) -> Result<(), BindingError> {
        window.copy_from_slice(&self.chunk[offset..offset + window.len()]);
        Ok(())
    }

    fn deliver(&mut self, payload_ciphertext: &[u8]) -> Result<(), BindingError> {
        if self.refuses_delivery {
            return Err(BindingError::new(Status::SinkWriteFailure));
        }
        *self.delivered_byte_count += payload_ciphertext.len();
        Ok(())
    }
}

/// The states an encryptor is released in.
#[derive(Clone, Copy, Debug)]
enum ReleaseState {
    /// Released open, after chunks of both kinds
    Open,
    /// Released after finishing and reading the outputs
    Finished,
    /// Released after a refused delivery of a copied chunk
    FailedDelivery,
    /// Released after a panic while it was locked
    Poisoned,
}

const SEED: u64 = 0x5e_ed0f_2026;
const SAMPLE_NAMES: [&str; 3] = [
    "nested_all_layer_kinds",
    "minimal_rsa_authenticator",
    "corpus_2026_cbor_key_ciphertexts_04",
];

/// Use an encryptor through both chunk kinds and release it in `release_state`.
fn use_and_release(encryptor: Encryptor, plaintext: &[u8], release_state: ReleaseState) {
    let mut delivered_byte_count = 0usize;
    let (in_place_part, copied_part) = plaintext.split_at(plaintext.len() / 3);
    encryptor
        .encrypt_chunk_in_place(in_place_part, |payload_ciphertext| {
            delivered_byte_count += payload_ciphertext.len();
            Ok::<(), BindingError>(())
        })
        .unwrap();
    let mut source = CountingSliceSource {
        chunk: copied_part,
        delivered_byte_count: &mut delivered_byte_count,
        refuses_delivery: matches!(release_state, ReleaseState::FailedDelivery),
    };
    let copied_outcome = encryptor.encrypt_copied_chunk(copied_part.len(), &mut source);
    match release_state {
        ReleaseState::Open => copied_outcome.unwrap(),
        ReleaseState::Finished => {
            copied_outcome.unwrap();
            encryptor
                .finalize_cryptainer(|finished_outputs| {
                    delivered_byte_count += finished_outputs.remaining_payload_ciphertext().len();
                    Ok::<usize, BindingError>(finished_outputs.cryptainer_document().len())
                })
                .unwrap();
        }
        ReleaseState::FailedDelivery => {
            assert_eq!(copied_outcome.unwrap_err().status(), Status::SinkWriteFailure);
        }
        ReleaseState::Poisoned => {
            copied_outcome.unwrap();
            let panicked = catch_unwind(AssertUnwindSafe(|| encryptor.panic_while_locked()));
            assert!(panicked.is_err());
        }
    }
    drop(encryptor);
}

#[test]
fn the_scanning_allocator_sees_unwiped_chunk_bytes() {
    // The check of the checker: a vector released with a chunk piece inside is noticed, a wiped one is not
    let plaintext = plaintext(100);
    let patterns: &'static [Vec<u8>] = Box::leak(vec![plaintext[20..36].to_vec()].into_boxed_slice());
    let ((), tracking) = track(patterns, || drop(plaintext.clone()));
    assert_eq!((tracking.released_secret_count, tracking.scanned_block_count), (1, 1));
    let ((), tracking) = track(patterns, || plaintext.clone().fill(0));
    assert_eq!((tracking.released_secret_count, tracking.scanned_block_count), (0, 1));
}

#[test]
fn no_released_block_holds_key_or_chunk_bytes_in_any_release_state() {
    // Large enough for the copied part to span several 64 KiB windows
    let plaintext = plaintext(150_000);
    for sample_name in SAMPLE_NAMES {
        let profile = LoadedProfile::load(&device_profile_sample(sample_name), LimitValues::default()).unwrap();
        for document_format in [1, 2] {
            let options = OptionValues {
                document_format,
                ..OptionValues::default()
            };
            for layout in [
                CryptainerLayout::Inline,
                CryptainerLayout::Offloaded,
                CryptainerLayout::FlightboxFile,
            ] {
                // A flightbox file is WA-CBOR only
                if layout == CryptainerLayout::FlightboxFile && document_format != 2 {
                    continue;
                }
                let random_draws =
                    deterministic_random_draws(&profile, None, options, layout, SEED, DEFAULT_START_TIME).unwrap();
                let patterns = secret_patterns(&random_draws, &plaintext);
                for release_state in [
                    ReleaseState::Open,
                    ReleaseState::Finished,
                    ReleaseState::FailedDelivery,
                    ReleaseState::Poisoned,
                ] {
                    let ((), tracking) = track(patterns, || {
                        let encryptor =
                            create_deterministic_encryptor(&profile, None, options, layout, SEED, DEFAULT_START_TIME)
                                .unwrap();
                        use_and_release(encryptor, &plaintext, release_state);
                    });
                    let context =
                        format!("{sample_name}, format {document_format}, {layout:?}, {release_state:?}: {tracking:?}");
                    assert!(tracking.scanned_block_count > 20, "{context}");
                    assert_eq!(tracking.released_secret_count, 0, "{context}");
                    // The panic machinery may keep a few bytes for the rest of the thread's life
                    if !matches!(release_state, ReleaseState::Poisoned) {
                        assert_eq!(tracking.leaked_bytes, 0, "{context}");
                    }
                }
            }
        }
    }
}
