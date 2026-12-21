// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The overhead of the binding core on chunk encryption (task 3.11, design D10): offloaded encryptors fed 64 MiB in
//! chunks of 4 KiB, 64 KiB and 1 MiB,
//! - through the Rust library directly, its payload sink reading each output in place, as a file writer would;
//! - through `Encryptor::encrypt_chunk_in_place`, the path of the C ABI and of direct `ByteBuffer`s, the payload
//!   ciphertext lent to a delivery that reads its length;
//! - through `Encryptor::encrypt_copied_chunk`, the path of Java arrays, each chunk copied in 64 KiB windows into the
//!   scratch buffer, which is wiped after the call.
//!
//! Run with `cargo bench --bench chunk_encryption_overhead` (the bench profile, that is the release one). Each figure
//! is the best of several runs; the overhead is relative to the library directly.

use std::hint::black_box;
use std::time::{Duration, Instant};

use wa_flightbox::{CryptainerEncryptor, DeviceProfile, EncryptorLimits, EncryptorOptions, OutputSink, SinkError};
use wa_flightbox_backend_conformance::test_support::{DeterministicHooks, device_profile_sample};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;
use wa_flightbox_ffi::binding_core::encryptor::{CopiedChunkSource, CryptainerLayout, Encryptor};
use wa_flightbox_ffi::binding_core::limits_and_options::{LimitValues, OptionValues};
use wa_flightbox_ffi::binding_core::loaded_profile::LoadedProfile;
use wa_flightbox_ffi::binding_core::status::BindingError;

const PAYLOAD_LENGTH: usize = 64 << 20;
const CHUNK_LENGTHS: [usize; 3] = [4 << 10, 64 << 10, 1 << 20];
const RUN_COUNT: usize = 7;
const SAMPLE_NAMES: [&str; 2] = ["empty_plaintext_signatures", "nested_all_layer_kinds"];

/// The sink of the direct runs, consuming each output where it is: the lowest cost a caller can have.
struct CountingSink(usize);

impl OutputSink for CountingSink {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.0 += black_box(bytes).len();
        Ok(())
    }
}

struct SliceSource<'a> {
    chunk: &'a [u8],
    delivered_byte_count: usize,
}

impl CopiedChunkSource for SliceSource<'_> {
    type Output = ();
    type Error = BindingError;

    fn copy_window(&mut self, offset: usize, window: &mut [u8]) -> Result<(), BindingError> {
        window.copy_from_slice(&self.chunk[offset..offset + window.len()]);
        Ok(())
    }

    fn deliver(&mut self, payload_ciphertext: &[u8]) -> Result<(), BindingError> {
        self.delivered_byte_count += black_box(payload_ciphertext).len();
        Ok(())
    }
}

fn run_library_directly(device_profile: &DeviceProfile, payload: &[u8], chunk_length: usize) -> Duration {
    let mut hooks = DeterministicHooks::new(7);
    let start = Instant::now();
    {
        let mut encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_offloaded(
            device_profile,
            None,
            &EncryptorOptions::default(),
            &mut hooks,
            CountingSink(0),
        )
        .unwrap();
        for chunk in payload.chunks(chunk_length) {
            encryptor.encrypt_chunk(chunk).unwrap();
        }
        black_box(encryptor.finalize_cryptainer().unwrap());
    }
    start.elapsed()
}

fn run_in_place(profile: &LoadedProfile, payload: &[u8], chunk_length: usize) -> Duration {
    let start = Instant::now();
    let encryptor = Encryptor::create(profile, None, OptionValues::default(), CryptainerLayout::Offloaded).unwrap();
    for chunk in payload.chunks(chunk_length) {
        encryptor
            .encrypt_chunk_in_place(chunk, |payload_ciphertext| {
                Ok::<usize, BindingError>(black_box(payload_ciphertext).len())
            })
            .unwrap();
    }
    encryptor
        .finalize_cryptainer(|finished| Ok::<usize, BindingError>(finished.cryptainer_document().len()))
        .unwrap();
    start.elapsed()
}

fn run_copied(profile: &LoadedProfile, payload: &[u8], chunk_length: usize) -> Duration {
    let start = Instant::now();
    let encryptor = Encryptor::create(profile, None, OptionValues::default(), CryptainerLayout::Offloaded).unwrap();
    for chunk in payload.chunks(chunk_length) {
        let mut source = SliceSource {
            chunk,
            delivered_byte_count: 0,
        };
        encryptor.encrypt_copied_chunk(chunk.len(), &mut source).unwrap();
        black_box(source.delivered_byte_count);
    }
    encryptor
        .finalize_cryptainer(|finished| Ok::<usize, BindingError>(finished.cryptainer_document().len()))
        .unwrap();
    start.elapsed()
}

fn best_of(mut run: impl FnMut() -> Duration) -> Duration {
    (0..RUN_COUNT).map(|_| run()).min().unwrap()
}

fn throughput(duration: Duration) -> f64 {
    PAYLOAD_LENGTH as f64 / duration.as_secs_f64() / (1 << 20) as f64
}

fn main() {
    let payload: Vec<u8> = (0..PAYLOAD_LENGTH as u32)
        .map(|index| (index.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    println!(
        "payload of {} MiB, best of {RUN_COUNT} runs, MiB/s and overhead against the library directly",
        PAYLOAD_LENGTH >> 20
    );
    for sample_name in SAMPLE_NAMES {
        let profile_cbor = device_profile_sample(sample_name);
        let device_profile = DeviceProfile::load_from_cbor(&profile_cbor, &EncryptorLimits::default()).unwrap();
        let profile = LoadedProfile::load(&profile_cbor, LimitValues::default()).unwrap();
        for chunk_length in CHUNK_LENGTHS {
            let direct = best_of(|| run_library_directly(&device_profile, &payload, chunk_length));
            let in_place = best_of(|| run_in_place(&profile, &payload, chunk_length));
            let copied = best_of(|| run_copied(&profile, &payload, chunk_length));
            let overhead = |duration: Duration| (duration.as_secs_f64() / direct.as_secs_f64() - 1.0) * 100.0;
            println!(
                "{sample_name:28} chunk {:>5} KiB: library {:8.1}, in place {:8.1} ({:+5.1} %), copied {:8.1} ({:+5.1} %)",
                chunk_length >> 10,
                throughput(direct),
                throughput(in_place),
                overhead(in_place),
                throughput(copied),
                overhead(copied),
            );
        }
    }
}
