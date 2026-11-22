// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Byte transfers between JavaScript arrays and linear memory (design D2, "Catching imports"). Every JavaScript
//! function called here is imported with `catch`: an exception (a `RangeError` when an array cannot be allocated)
//! becomes an `Err`, never an exception unwinding through Rust frames, which would leave the borrow flag of the
//! exported object set and its state half-updated.

use alloc::vec::Vec;

use js_sys::Uint8Array;
use wa_flightbox::ErrorKind;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::{JsCast, JsValue};

use crate::errors::WasmError;

#[wasm_bindgen]
extern "C" {
    /// `Uint8Array`, with the methods used here imported with `catch` (those of `js_sys` are not)
    #[wasm_bindgen(js_name = Uint8Array)]
    type CheckedUint8Array;

    /// `new Uint8Array(length)`
    #[wasm_bindgen(constructor, js_class = "Uint8Array", catch)]
    fn new(length: u32) -> Result<CheckedUint8Array, JsValue>;

    /// `array.subarray(begin, end)`
    #[wasm_bindgen(method, js_class = "Uint8Array", catch)]
    fn subarray(this: &CheckedUint8Array, begin: u32, end: u32) -> Result<Uint8Array, JsValue>;

    /// `array.set(source, offset)`, `source` being a view of linear memory for the duration of the call
    #[wasm_bindgen(method, js_class = "Uint8Array", js_name = set, catch)]
    fn set_from_linear_memory(this: &CheckedUint8Array, source: &[u8], offset: u32) -> Result<(), JsValue>;

    /// `Uint8Array.prototype.set.call(target, source)`, `target` being a view of linear memory
    #[wasm_bindgen(js_namespace = ["Uint8Array", "prototype", "set"], js_name = call, catch)]
    fn set_into_linear_memory(target: &mut [u8], source: &Uint8Array) -> Result<(), JsValue>;
}

fn checked(array: &Uint8Array) -> &CheckedUint8Array {
    array.unchecked_ref::<CheckedUint8Array>()
}

/// The argument as a `Uint8Array` (an `instanceof` check, which Node.js `Buffer`s pass), or the invalid-argument
/// error: never the empty slice that wasm-bindgen would pass for another type given to a `&[u8]` parameter.
pub fn expect_uint8_array(value: JsValue) -> Result<Uint8Array, WasmError> {
    value
        .dyn_into::<Uint8Array>()
        .map_err(|_| WasmError::new(ErrorKind::InvalidArgument))
}

fn to_u32(length: usize) -> Result<u32, WasmError> {
    u32::try_from(length).map_err(|_| WasmError::new(ErrorKind::OutOfMemory))
}

/// A new JavaScript array of `length` zero bytes, outside linear memory.
pub fn new_javascript_array(length: usize) -> Result<Uint8Array, WasmError> {
    CheckedUint8Array::new(to_u32(length)?)
        .map(JsCast::unchecked_into::<Uint8Array>)
        .map_err(WasmError::from_javascript_exception)
}

/// A view of `array[begin..end]`, sharing its buffer.
pub fn javascript_subarray(array: &Uint8Array, begin: usize, end: usize) -> Result<Uint8Array, WasmError> {
    checked(array)
        .subarray(to_u32(begin)?, to_u32(end)?)
        .map_err(WasmError::from_javascript_exception)
}

/// Copy `bytes` into `array` at `offset` (one copy, out of linear memory).
pub fn write_into_javascript_array(array: &Uint8Array, offset: usize, bytes: &[u8]) -> Result<(), WasmError> {
    if bytes.is_empty() {
        return Ok(());
    }
    checked(array)
        .set_from_linear_memory(bytes, to_u32(offset)?)
        .map_err(WasmError::from_javascript_exception)
}

/// Copy `array[begin..begin + destination.len()]` into `destination` (one copy, into linear memory).
pub fn read_from_javascript_array(array: &Uint8Array, begin: usize, destination: &mut [u8]) -> Result<(), WasmError> {
    if destination.is_empty() {
        return Ok(());
    }
    let end = begin
        .checked_add(destination.len())
        .ok_or(WasmError::new(ErrorKind::InvalidArgument))?;
    let piece = javascript_subarray(array, begin, end)?;
    if usize::try_from(piece.length()).ok() != Some(destination.len()) {
        // The array was shorter than announced: its buffer was detached or resized during the call
        return Err(WasmError::new(ErrorKind::InvalidArgument));
    }
    set_into_linear_memory(destination, &piece).map_err(WasmError::from_javascript_exception)
}

/// A JavaScript array holding a copy of `bytes`.
pub fn copy_to_new_javascript_array(bytes: &[u8]) -> Result<Uint8Array, WasmError> {
    let array = new_javascript_array(bytes.len())?;
    write_into_javascript_array(&array, 0, bytes)?;
    Ok(array)
}

/// The whole content of a JavaScript array, copied into a new vector reserved fallibly.
pub fn copy_from_javascript_array(array: &Uint8Array) -> Result<Vec<u8>, WasmError> {
    let length = usize::try_from(array.length()).map_err(|_| WasmError::new(ErrorKind::OutOfMemory))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| WasmError::new(ErrorKind::OutOfMemory))?;
    bytes.resize(length, 0);
    read_from_javascript_array(array, 0, &mut bytes)?;
    Ok(bytes)
}
