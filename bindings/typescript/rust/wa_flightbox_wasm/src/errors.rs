// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Errors across the boundary (design D2): every fallible export returns `Result<_, WasmError>`, which the glue
//! throws as a `WasmError` object; the TypeScript layer turns it into a `FlightboxError`.

use alloc::string::String;

use wa_flightbox::{Error, ErrorKind};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

/// Every category of the library, in the order of `ErrorKind::ALL`: the array type fixes their count, so a
/// category added to the library breaks this build until the bindings are updated. (`ErrorKind` is
/// `#[non_exhaustive]`, so a `match` over it outside its crate needs a wildcard arm, which would hide a new
/// category: the count check replaces the exhaustive `match` of design D2.)
pub const ERROR_KINDS: [ErrorKind; 17] = ErrorKind::ALL;

/// The index of `kind` in [`ERROR_KINDS`]; a category unknown to this build (impossible while the array type
/// above compiles) is reported as the internal error.
pub fn error_kind_index(kind: ErrorKind) -> u32 {
    let index = ERROR_KINDS
        .iter()
        .position(|candidate| *candidate == kind)
        .or_else(|| {
            ERROR_KINDS
                .iter()
                .position(|candidate| *candidate == ErrorKind::InternalError)
        })
        .unwrap_or(ERROR_KINDS.len().saturating_sub(1));
    u32::try_from(index).unwrap_or(u32::MAX)
}

/// The category of an index of [`ERROR_KINDS`], the internal error for anything else.
pub fn error_kind_of_index(index: u32) -> ErrorKind {
    usize::try_from(index)
        .ok()
        .and_then(|index| ERROR_KINDS.get(index).copied())
        .unwrap_or(ErrorKind::InternalError)
}

/// An error of the module: a category of the Rust library, its location, and the JavaScript exception that caused
/// it, if any (a `RangeError` when a returned array cannot be allocated, for instance).
#[wasm_bindgen]
#[derive(Debug)]
pub struct WasmError {
    kind_index: u32,
    location: String,
    cause: Option<JsValue>,
}

impl WasmError {
    /// An error of the category `kind`, without location.
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind_index: error_kind_index(kind),
            location: String::new(),
            cause: None,
        }
    }

    /// An error caused by a JavaScript exception: out of memory for a `RangeError` (the engine could not allocate
    /// an array), the internal error otherwise.
    pub fn from_javascript_exception(exception: JsValue) -> Self {
        let kind = if is_range_error(&exception) {
            ErrorKind::OutOfMemory
        } else {
            ErrorKind::InternalError
        };
        Self {
            kind_index: error_kind_index(kind),
            location: String::new(),
            cause: Some(exception),
        }
    }

    /// The category of the error.
    pub fn kind(&self) -> ErrorKind {
        error_kind_of_index(self.kind_index)
    }

    /// The location of the error, empty when there is none.
    pub fn location_text(&self) -> &str {
        &self.location
    }
}

#[cfg(target_family = "wasm")]
fn is_range_error(exception: &JsValue) -> bool {
    use wasm_bindgen::JsCast;
    exception.is_instance_of::<js_sys::RangeError>()
}

#[cfg(not(target_family = "wasm"))]
fn is_range_error(_exception: &JsValue) -> bool {
    false
}

impl From<Error> for WasmError {
    fn from(error: Error) -> Self {
        Self {
            kind_index: error_kind_index(error.kind()),
            location: String::from(error.location()),
            cause: None,
        }
    }
}

impl From<ErrorKind> for WasmError {
    fn from(kind: ErrorKind) -> Self {
        Self::new(kind)
    }
}

#[wasm_bindgen]
impl WasmError {
    /// The index of the category in `ErrorKind::ALL` (and in `error_kind_status_names()`).
    #[wasm_bindgen(getter)]
    pub fn kind_index(&self) -> u32 {
        self.kind_index
    }

    /// The status name of the category, as printed by the C and Rust host tools (`WA_STATUS_...`).
    #[wasm_bindgen(getter)]
    pub fn status_name(&self) -> String {
        String::from(self.kind().status_name())
    }

    /// The description of the category, from the Rust library.
    #[wasm_bindgen(getter)]
    pub fn description(&self) -> String {
        String::from(self.kind().description())
    }

    /// The location of the fault in a device profile or in metadata, empty when there is none.
    #[wasm_bindgen(getter)]
    pub fn location(&self) -> String {
        self.location.clone()
    }

    /// Always false: a terminated instance is detected by the TypeScript layer, never reported by Rust code.
    #[wasm_bindgen(getter)]
    pub fn instance_terminated(&self) -> bool {
        false
    }

    /// The JavaScript exception that caused the error, `undefined` when there is none.
    #[wasm_bindgen(getter)]
    pub fn cause(&self) -> JsValue {
        self.cause.clone().unwrap_or(JsValue::UNDEFINED)
    }
}

/// The status names of every category, in the order of the kind indices: the TypeScript layer generates its
/// `FlightboxErrorKind` union from them at build time, and checks them at initialization.
#[wasm_bindgen]
pub fn error_kind_status_names() -> alloc::vec::Vec<String> {
    ERROR_KINDS
        .iter()
        .map(|kind| String::from(kind.status_name()))
        .collect()
}

/// The descriptions of every category, in the order of the kind indices, for the errors that the TypeScript layer
/// raises itself (argument checks, a terminated instance).
#[wasm_bindgen]
pub fn error_kind_descriptions() -> alloc::vec::Vec<String> {
    ERROR_KINDS
        .iter()
        .map(|kind| String::from(kind.description()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn every_category_has_a_distinct_index_with_the_library_names() {
        let mut indices = Vec::new();
        for kind in ErrorKind::ALL {
            let error = WasmError::from(Error::with_location(kind, "cryptoconf.x".into()));
            assert_eq!(error.kind(), kind);
            assert_eq!(error.status_name(), kind.status_name());
            assert_eq!(error.description(), kind.description());
            assert_eq!(error.location(), "cryptoconf.x");
            assert!(!error.instance_terminated());
            indices.push(error.kind_index());
        }
        let mut sorted = indices.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 17);
        assert_eq!(indices, (0..17).collect::<Vec<u32>>());
        assert_eq!(error_kind_of_index(17), ErrorKind::InternalError);
        assert_eq!(error_kind_status_names().len(), 17);
        assert_eq!(error_kind_status_names()[8], "WA_STATUS_MISSING_PUBLIC_KEY");
        assert_eq!(WasmError::new(ErrorKind::OutOfMemory).location(), "");
    }
}
