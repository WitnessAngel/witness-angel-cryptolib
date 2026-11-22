// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Reference of the test "4 GiB and 17 bytes" (design D9, task 5.10), built for the host: it streams a generated
//! payload (byte `i` is `(i * 7 + i / 65521) mod 256`) through an offloaded encryptor of the Rust library under the
//! deterministic generator of the test drivers, and prints the SHA-256 digests of the payload ciphertext and of the
//! cryptainer as JSON. Nothing is written to disk. The Node.js test does the same through the WebAssembly module.
//!
//! ```text
//! large_payload_reference [--profile-sample NAME | --profile-file PATH] [--length N] [--chunk-size N] [--format json|cbor]
//!                         [--seed N] [--time T]
//! ```
//!
//! The build script gives `--profile-file` with the golden profile `synthetic_all_payload_algos`, whose layers are
//! `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305`: no device profile sample has the three.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Instant;

use sha2::{Digest, Sha256};
use wa_flightbox::{
    CryptainerEncryptor, DeviceProfile, DocumentFormat, EncryptorLimits, EncryptorOptions, OutputSink, SinkError,
};
use wa_flightbox_backend_conformance::test_support::{DeterministicHooks, device_profile_sample, encode_hex};
use wa_flightbox_backend_rustcrypto::RustCryptoBackend;

/// A sink that only hashes what it receives.
struct HashingSink {
    hasher: Sha256,
    length: u64,
}

impl OutputSink for HashingSink {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.hasher.update(bytes);
        self.length += bytes.len() as u64;
        Ok(())
    }
}

/// Byte `index` of the generated payload.
fn payload_byte(index: u64) -> u8 {
    (index.wrapping_mul(7).wrapping_add(index / 65521) % 256) as u8
}

struct Arguments {
    profile_sample: String,
    profile_file: Option<String>,
    length: u64,
    chunk_size: usize,
    document_format: DocumentFormat,
    seed: u64,
    time: u64,
}

fn parse_arguments() -> Result<Arguments, String> {
    let mut arguments = Arguments {
        profile_sample: String::from("corpus_2026_cbor_key_ciphertexts_05"),
        profile_file: None,
        length: (1u64 << 32) + 17,
        chunk_size: 1024 * 1024,
        document_format: DocumentFormat::Cbor,
        seed: 1,
        time: DeterministicHooks::DEFAULT_TIME,
    };
    let mut items = std::env::args().skip(1);
    while let Some(name) = items.next() {
        let value = items.next().ok_or_else(|| format!("missing value of {name}"))?;
        let invalid = |_| format!("invalid value of {name}: {value}");
        match name.as_str() {
            "--profile-sample" => arguments.profile_sample = value.clone(),
            "--profile-file" => arguments.profile_file = Some(value.clone()),
            "--length" => arguments.length = value.parse().map_err(invalid)?,
            "--chunk-size" => arguments.chunk_size = value.parse().map_err(invalid)?,
            "--seed" => arguments.seed = value.parse().map_err(invalid)?,
            "--time" => arguments.time = value.parse().map_err(invalid)?,
            "--format" => {
                arguments.document_format = match value.as_str() {
                    "json" => DocumentFormat::ExtendedJson,
                    "cbor" => DocumentFormat::Cbor,
                    _ => return Err(format!("invalid value of {name}: {value}")),
                }
            }
            _ => return Err(format!("unknown option {name}")),
        }
    }
    if arguments.chunk_size == 0 {
        return Err(String::from("the chunk size must be positive"));
    }
    Ok(arguments)
}

fn main() -> ExitCode {
    let arguments = match parse_arguments() {
        Ok(arguments) => arguments,
        Err(message) => {
            eprintln!("Error: {message}");
            return ExitCode::from(2);
        }
    };
    let started = Instant::now();
    let profile_cbor = match &arguments.profile_file {
        Some(path) => match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("Error: cannot read {path}: {error}");
                return ExitCode::from(2);
            }
        },
        None => device_profile_sample(&arguments.profile_sample),
    };
    let profile =
        DeviceProfile::load_from_cbor(&profile_cbor, &EncryptorLimits::default()).expect("a valid device profile");
    let options = EncryptorOptions {
        document_format: arguments.document_format,
        ..EncryptorOptions::default()
    };
    let mut hooks = DeterministicHooks::new(arguments.seed);
    hooks.unix_time_in_ten_thousandths_of_second = Some(arguments.time);
    let mut payload_sink = HashingSink {
        hasher: Sha256::new(),
        length: 0,
    };
    let mut encryptor = CryptainerEncryptor::<RustCryptoBackend, _>::create_offloaded(
        &profile,
        None,
        &options,
        &mut hooks,
        &mut payload_sink,
    )
    .expect("an encryptor");
    let mut chunk = vec![0u8; arguments.chunk_size];
    let mut offset = 0u64;
    while offset < arguments.length {
        let length = (arguments.length - offset).min(arguments.chunk_size as u64) as usize;
        for (position, byte) in chunk[..length].iter_mut().enumerate() {
            *byte = payload_byte(offset + position as u64);
        }
        encryptor
            .encrypt_payload_chunk(&chunk[..length])
            .expect("an encrypted chunk");
        offset += length as u64;
    }
    let mut cryptainer_sink = HashingSink {
        hasher: Sha256::new(),
        length: 0,
    };
    encryptor
        .finalize()
        .expect("a finished cryptainer")
        .write_cryptainer(&mut cryptainer_sink)
        .expect("a written cryptainer");
    println!(
        "{{\"payload_length\": {}, \"payload_ciphertext_length\": {}, \"payload_ciphertext_sha256\": \"{}\", \
         \"cryptainer_length\": {}, \"cryptainer_sha256\": \"{}\", \"seconds\": {:.1}}}",
        arguments.length,
        payload_sink.length,
        encode_hex(&payload_sink.hasher.finalize()),
        cryptainer_sink.length,
        encode_hex(&cryptainer_sink.hasher.finalize()),
        started.elapsed().as_secs_f64()
    );
    ExitCode::SUCCESS
}
