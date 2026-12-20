// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Helpers of the `wasm-bindgen-test` suites, run under Node.js by `wasm-bindgen-test-runner`. Each file of
//! `tests/` is a module of its own, run in a fresh instance.

#![allow(dead_code, unreachable_pub, missing_docs)]

pub mod memory_bound;

use js_sys::Uint8Array;
use wa_flightbox_wasm::encryptor::{WasmEncryptor, WasmFinished};
use wa_flightbox_wasm::errors::WasmError;
use wa_flightbox_wasm::metadata::WasmMetadataBuilder;
use wa_flightbox_wasm::profile::WasmProfile;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

#[wasm_bindgen(inline_js = r#"
export function environment_variable(name) {
    const process = globalThis.process;
    const value = process && process.env ? process.env[name] : undefined;
    return value === undefined ? undefined : String(value);
}
export function read_text_file(path) {
    return globalThis.process.getBuiltinModule("node:fs").readFileSync(path, "utf8");
}
export function write_text_file(path, text) {
    globalThis.process.getBuiltinModule("node:fs").writeFileSync(path, text, "utf8");
}
export function memory_bytes(memory) {
    return new Uint8Array(memory.buffer);
}
export function memory_size(memory) {
    return memory.buffer.byteLength;
}
export function count_occurrences(haystack, needle) {
    let count = 0;
    if (needle.length === 0) {
        return 0;
    }
    const first = needle[0];
    const last = haystack.length - needle.length;
    outer: for (let index = haystack.indexOf(first); index !== -1 && index <= last; index = haystack.indexOf(first, index + 1)) {
        for (let offset = 1; offset < needle.length; offset++) {
            if (haystack[index + offset] !== needle[offset]) {
                continue outer;
            }
        }
        count++;
    }
    return count;
}
export function pattern_array(length, seed) {
    const array = new Uint8Array(length);
    let state = (seed >>> 0) || 1;
    for (let index = 0; index < length; index++) {
        state = (Math.imul(state, 1103515245) + 12345) >>> 0;
        array[index] = state >>> 24;
    }
    return array;
}
export function throwing_random_generator() {
    const crypto = globalThis.crypto;
    const original = Object.getOwnPropertyDescriptor(crypto, "getRandomValues");
    Object.defineProperty(crypto, "getRandomValues", {
        configurable: true,
        writable: true,
        value: () => { throw new Error("generator unavailable"); },
    });
    return () => {
        if (original) {
            Object.defineProperty(crypto, "getRandomValues", original);
        } else {
            delete crypto.getRandomValues;
        }
    };
}
export function call(restore) {
    restore();
}
export function now_milliseconds() {
    return Date.now();
}
"#)]
extern "C" {
    /// `process.env[name]`, `None` when unset or outside Node.js.
    pub fn environment_variable(name: &str) -> Option<String>;
    /// The content of a text file (Node.js only).
    pub fn read_text_file(path: &str) -> String;
    /// Write a text file (Node.js only).
    pub fn write_text_file(path: &str, text: &str);
    /// A view of the whole linear memory, outside of it.
    pub fn memory_bytes(memory: &JsValue) -> Uint8Array;
    /// The size of linear memory, in bytes.
    pub fn memory_size(memory: &JsValue) -> f64;
    /// The number of occurrences of `needle` in `haystack`, searched in JavaScript.
    pub fn count_occurrences(haystack: &Uint8Array, needle: &Uint8Array) -> u32;
    /// A JavaScript array of pseudo-random bytes, never in linear memory.
    pub fn pattern_array(length: u32, seed: u32) -> Uint8Array;
    /// Replace `crypto.getRandomValues` by a throwing function; the returned function restores it.
    pub fn throwing_random_generator() -> JsValue;
    /// Call a JavaScript function without arguments.
    pub fn call(function: &JsValue);
    /// `Date.now()`.
    pub fn now_milliseconds() -> f64;
}

/// The device profile sample `name` of the Rust workspace's test vectors, as a JavaScript array.
pub fn sample_array(name: &str) -> Uint8Array {
    Uint8Array::from(wa_flightbox_backend_conformance::test_support::device_profile_sample(name).as_slice())
}

/// The profile sample `name`, loaded with the default limits.
pub fn load_sample(name: &str) -> WasmProfile {
    WasmProfile::load(sample_array(name).into(), 8, 64, 4096).unwrap()
}

/// The error of a result, with a readable panic otherwise.
pub fn error_of<T>(result: Result<T, WasmError>) -> WasmError {
    match result {
        Ok(_) => panic!("an error was expected"),
        Err(error) => error,
    }
}

/// Every output of a run: the concatenated payload ciphertext and the cryptainer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutputs {
    pub payload_ciphertext: Vec<u8>,
    pub cryptainer: Vec<u8>,
}

/// Feed `payload` to `encryptor` in chunks of the given sizes (cycled; 0 means the whole rest), then finalize.
pub fn run_encryptor(mut encryptor: WasmEncryptor, payload: &Uint8Array, chunk_sizes: &[u32]) -> RunOutputs {
    let mut payload_ciphertext = Vec::new();
    let total = payload.length();
    let mut begin = 0u32;
    let mut size_index = 0usize;
    loop {
        let size = chunk_sizes[size_index % chunk_sizes.len()];
        size_index += 1;
        let end = if size == 0 { total } else { (begin + size).min(total) };
        let output = encryptor.encrypt_chunk(payload.subarray(begin, end).into()).unwrap();
        payload_ciphertext.extend_from_slice(&output.to_vec());
        begin = end;
        if begin >= total {
            break;
        }
    }
    let finished: WasmFinished = encryptor.finalize_cryptainer().unwrap();
    payload_ciphertext.extend_from_slice(&finished.remaining_payload_ciphertext().unwrap().to_vec());
    let cryptainer = finished.cryptainer().unwrap().to_vec();
    encryptor.close();
    RunOutputs {
        payload_ciphertext,
        cryptainer,
    }
}

/// A builder holding no metadata.
pub fn no_metadata() -> WasmMetadataBuilder {
    WasmMetadataBuilder::new()
}
