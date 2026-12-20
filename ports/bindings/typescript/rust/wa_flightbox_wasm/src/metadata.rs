// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Cryptainer metadata (design D2 and D6): a stack machine that the TypeScript layer drives while it walks a
//! JavaScript value tree, building a `Value` of the Rust library, or WA-CBOR bytes decoded by the library. The
//! encoding, the canonical key order, the duplicate key refusal and the Extended JSON keyword rule all stay in
//! the Rust library: this module only assembles the tree.

use alloc::string::String;
use alloc::vec::Vec;

use js_sys::Uint8Array;

use wa_flightbox::{
    DocumentFormat, EncryptorLimits, ErrorKind, Map, UUID_SIZE, Value, WA_CBOR_MAXIMUM_NESTING_DEPTH,
    decode_document_from_cbor, write_document,
};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use crate::errors::WasmError;
use crate::javascript_bytes::{copy_from_javascript_array, copy_to_new_javascript_array, expect_uint8_array};

/// An open container of the tree being built.
#[derive(Debug)]
enum Frame {
    Map {
        map: Map,
        remaining_entries: usize,
        pending_key: Option<String>,
    },
    Array {
        items: Vec<Value>,
        remaining_items: usize,
    },
}

/// The state of a metadata builder.
#[derive(Debug, Default)]
enum BuilderState {
    /// No metadata given
    #[default]
    Empty,
    /// A tree under construction
    Building(Vec<Frame>),
    /// A complete tree
    Complete(Value),
    /// WA-CBOR bytes, decoded when an encryptor is created
    Cbor(Vec<u8>),
    /// A call failed: the builder refuses everything
    Failed,
}

/// The JavaScript-free part of [`WasmMetadataBuilder`].
#[derive(Debug, Default)]
pub struct MetadataTreeBuilder {
    state: BuilderState,
}

fn invalid_argument() -> WasmError {
    WasmError::new(ErrorKind::InvalidArgument)
}

impl MetadataTreeBuilder {
    /// A builder holding no metadata.
    pub fn new() -> Self {
        Self::default()
    }

    /// Run `operation`, moving to the failed state on error.
    fn guarded(&mut self, operation: impl FnOnce(&mut BuilderState) -> Result<(), WasmError>) -> Result<(), WasmError> {
        if matches!(self.state, BuilderState::Failed) {
            return Err(WasmError::new(ErrorKind::WrongState));
        }
        let result = operation(&mut self.state);
        if result.is_err() {
            self.state = BuilderState::Failed;
        }
        result
    }

    /// Add a complete value at the current position: the root, an array item, or the value of the pending key.
    fn add_value(state: &mut BuilderState, value: Value) -> Result<(), WasmError> {
        match state {
            BuilderState::Empty => {
                *state = BuilderState::Complete(value);
                Ok(())
            }
            BuilderState::Building(frames) => match frames.last_mut() {
                Some(Frame::Map {
                    map,
                    remaining_entries,
                    pending_key,
                }) => {
                    let key = pending_key.take().ok_or_else(invalid_argument)?;
                    *remaining_entries = remaining_entries.checked_sub(1).ok_or_else(invalid_argument)?;
                    // Refuses a duplicate key, with the invalid-argument error
                    map.insert(key, value)?;
                    Ok(())
                }
                Some(Frame::Array { items, remaining_items }) => {
                    *remaining_items = remaining_items.checked_sub(1).ok_or_else(invalid_argument)?;
                    items
                        .try_reserve(1)
                        .map_err(|_| WasmError::new(ErrorKind::OutOfMemory))?;
                    items.push(value);
                    Ok(())
                }
                None => Err(WasmError::new(ErrorKind::InternalError)),
            },
            BuilderState::Complete(_) | BuilderState::Cbor(_) | BuilderState::Failed => Err(invalid_argument()),
        }
    }

    /// Open a container, after checking that a value can go at the current position.
    fn open(state: &mut BuilderState, frame: Frame) -> Result<(), WasmError> {
        match state {
            BuilderState::Empty => {
                *state = BuilderState::Building(alloc::vec![frame]);
                Ok(())
            }
            BuilderState::Building(frames) => {
                let position_is_free = match frames.last() {
                    Some(Frame::Map {
                        remaining_entries,
                        pending_key,
                        ..
                    }) => pending_key.is_some() && *remaining_entries > 0,
                    Some(Frame::Array { remaining_items, .. }) => *remaining_items > 0,
                    None => false,
                };
                if !position_is_free {
                    return Err(invalid_argument());
                }
                // WA-CBOR documents never nest deeper: the library applies the profile's own limit afterwards
                if frames.len() >= WA_CBOR_MAXIMUM_NESTING_DEPTH {
                    return Err(WasmError::new(ErrorKind::NestingTooDeep));
                }
                frames
                    .try_reserve(1)
                    .map_err(|_| WasmError::new(ErrorKind::OutOfMemory))?;
                frames.push(frame);
                Ok(())
            }
            BuilderState::Complete(_) | BuilderState::Cbor(_) | BuilderState::Failed => Err(invalid_argument()),
        }
    }

    /// Open a map of `entry_count` entries.
    pub fn begin_map(&mut self, entry_count: u32) -> Result<(), WasmError> {
        let remaining_entries = usize::try_from(entry_count).map_err(|_| invalid_argument())?;
        self.guarded(|state| {
            Self::open(
                state,
                Frame::Map {
                    map: Map::new(),
                    remaining_entries,
                    pending_key: None,
                },
            )
        })
    }

    /// Open an array of `item_count` items.
    pub fn begin_array(&mut self, item_count: u32) -> Result<(), WasmError> {
        let remaining_items = usize::try_from(item_count).map_err(|_| invalid_argument())?;
        self.guarded(|state| {
            Self::open(
                state,
                Frame::Array {
                    items: Vec::new(),
                    remaining_items,
                },
            )
        })
    }

    /// Close the innermost container, which must have received all its entries or items.
    pub fn end(&mut self) -> Result<(), WasmError> {
        self.guarded(|state| {
            let BuilderState::Building(frames) = state else {
                return Err(invalid_argument());
            };
            let value = match frames.pop() {
                Some(Frame::Map {
                    map,
                    remaining_entries: 0,
                    pending_key: None,
                }) => Value::Map(map),
                Some(Frame::Array {
                    items,
                    remaining_items: 0,
                }) => Value::Array(items),
                _ => return Err(invalid_argument()),
            };
            if frames.is_empty() {
                *state = BuilderState::Empty;
            }
            Self::add_value(state, value)
        })
    }

    /// Give the key of the next map entry.
    pub fn key(&mut self, key: String) -> Result<(), WasmError> {
        self.guarded(|state| {
            let BuilderState::Building(frames) = state else {
                return Err(invalid_argument());
            };
            match frames.last_mut() {
                Some(Frame::Map {
                    map,
                    remaining_entries,
                    pending_key,
                }) if pending_key.is_none() && *remaining_entries > 0 => {
                    if map.contains_key(&key) {
                        return Err(invalid_argument());
                    }
                    *pending_key = Some(key);
                    Ok(())
                }
                _ => Err(invalid_argument()),
            }
        })
    }

    /// Add a value (a scalar, or a container built elsewhere) at the current position.
    pub fn value(&mut self, value: Value) -> Result<(), WasmError> {
        self.guarded(|state| Self::add_value(state, value))
    }

    /// Use WA-CBOR bytes as the metadata, instead of a tree: only on a builder that holds nothing yet.
    pub fn set_cbor(&mut self, cbor: Vec<u8>) -> Result<(), WasmError> {
        self.guarded(|state| match state {
            BuilderState::Empty => {
                *state = BuilderState::Cbor(cbor);
                Ok(())
            }
            _ => Err(invalid_argument()),
        })
    }

    /// The metadata for an encryptor whose profile has `limits`: `None` when none was given; the invalid-argument
    /// error for an incomplete tree; the decoding errors of the library for WA-CBOR bytes.
    pub fn metadata(&self, limits: &EncryptorLimits) -> Result<Option<Value>, WasmError> {
        match &self.state {
            BuilderState::Empty => Ok(None),
            BuilderState::Complete(value) => Ok(Some(value.clone())),
            BuilderState::Cbor(cbor) => Ok(Some(decode_document_from_cbor(cbor, limits)?)),
            BuilderState::Building(_) => Err(invalid_argument()),
            BuilderState::Failed => Err(WasmError::new(ErrorKind::WrongState)),
        }
    }

    /// The WA-CBOR bytes of the metadata, for a `CryptainerMetadata` of the TypeScript layer: the encoding of a
    /// complete tree, or a copy of the WA-CBOR bytes given. Either is checked as an encryptor creation would check
    /// it under the default limits: decoded by the library (the decoding errors, also for an Extended JSON keyword
    /// map), and a map at the top (the invalid-profile error). The nesting limit of the profile is applied when an
    /// encryptor is created. The invalid-argument error when no metadata or an incomplete tree was given.
    pub fn to_cbor(&self) -> Result<Vec<u8>, WasmError> {
        let cbor = match &self.state {
            BuilderState::Complete(value) => {
                let mut cbor = Vec::new();
                write_document(value, DocumentFormat::Cbor, &mut cbor)?;
                cbor
            }
            BuilderState::Cbor(cbor) => {
                let mut copy = Vec::new();
                copy.try_reserve_exact(cbor.len())
                    .map_err(|_| WasmError::new(ErrorKind::OutOfMemory))?;
                copy.extend_from_slice(cbor);
                copy
            }
            BuilderState::Empty | BuilderState::Building(_) => return Err(invalid_argument()),
            BuilderState::Failed => return Err(WasmError::new(ErrorKind::WrongState)),
        };
        let decoded = decode_document_from_cbor(&cbor, &EncryptorLimits::default())?;
        if decoded.as_map().is_none() {
            return Err(WasmError::new(ErrorKind::InvalidProfile));
        }
        Ok(cbor)
    }
}

/// Builds the metadata of a cryptainer, either from a tree walked by the TypeScript layer or from WA-CBOR bytes.
#[wasm_bindgen]
#[derive(Debug, Default)]
pub struct WasmMetadataBuilder {
    builder: MetadataTreeBuilder,
}

impl WasmMetadataBuilder {
    /// The JavaScript-free builder.
    pub fn tree_builder(&self) -> &MetadataTreeBuilder {
        &self.builder
    }
}

#[wasm_bindgen]
impl WasmMetadataBuilder {
    /// A builder holding no metadata: given as is to an encryptor, it means no metadata.
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmMetadataBuilder {
        Self::default()
    }

    /// Open a map of `entry_count` entries.
    pub fn begin_map(&mut self, entry_count: u32) -> Result<(), WasmError> {
        self.builder.begin_map(entry_count)
    }

    /// Open an array of `item_count` items.
    pub fn begin_array(&mut self, item_count: u32) -> Result<(), WasmError> {
        self.builder.begin_array(item_count)
    }

    /// Close the innermost map or array.
    pub fn end(&mut self) -> Result<(), WasmError> {
        self.builder.end()
    }

    /// The key of the next map entry.
    pub fn key(&mut self, key: String) -> Result<(), WasmError> {
        self.builder.key(key)
    }

    /// A text value.
    pub fn text(&mut self, text: String) -> Result<(), WasmError> {
        self.builder.value(Value::Text(text))
    }

    /// A signed 64-bit integer value (a `bigint` on the JavaScript side).
    pub fn integer(&mut self, integer: i64) -> Result<(), WasmError> {
        self.builder.value(Value::Integer(integer))
    }

    /// A byte string value, copied from a `Uint8Array`.
    pub fn bytes(&mut self, bytes: JsValue) -> Result<(), WasmError> {
        let bytes = copy_from_javascript_array(&expect_uint8_array(bytes)?)?;
        self.builder.value(Value::Bytes(bytes))
    }

    /// A UUID value, from a `Uint8Array` of 16 bytes in network order.
    pub fn uuid(&mut self, bytes: JsValue) -> Result<(), WasmError> {
        let bytes = copy_from_javascript_array(&expect_uint8_array(bytes)?)?;
        let uuid = <[u8; UUID_SIZE]>::try_from(bytes.as_slice()).map_err(|_| invalid_argument())?;
        self.builder.value(Value::Uuid(uuid))
    }

    /// A boolean value.
    pub fn boolean(&mut self, boolean: bool) -> Result<(), WasmError> {
        self.builder.value(Value::Bool(boolean))
    }

    /// The null value.
    pub fn null(&mut self) -> Result<(), WasmError> {
        self.builder.value(Value::Null)
    }

    /// Use WA-CBOR bytes (a `Uint8Array`, copied) as the metadata, decoded with the profile's limits when an
    /// encryptor is created.
    pub fn set_cbor(&mut self, cbor: JsValue) -> Result<(), WasmError> {
        let cbor = copy_from_javascript_array(&expect_uint8_array(cbor)?)?;
        self.builder.set_cbor(cbor)
    }

    /// The checked WA-CBOR bytes of the metadata, in a new array (see [`MetadataTreeBuilder::to_cbor`]).
    pub fn to_cbor(&self) -> Result<Uint8Array, WasmError> {
        copy_to_new_javascript_array(&self.builder.to_cbor()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind_of<T: core::fmt::Debug>(result: Result<T, WasmError>) -> ErrorKind {
        result.unwrap_err().kind()
    }

    #[test]
    fn nested_maps_and_arrays_are_built() {
        let mut builder = MetadataTreeBuilder::new();
        assert_eq!(builder.metadata(&EncryptorLimits::default()).unwrap(), None);
        builder.begin_map(3).unwrap();
        builder.key("zeta".into()).unwrap();
        builder.value(Value::Integer(-5)).unwrap();
        builder.key("alpha".into()).unwrap();
        builder.begin_array(2).unwrap();
        builder.value(Value::Text("a".into())).unwrap();
        builder.begin_map(1).unwrap();
        builder.key("inner".into()).unwrap();
        builder.value(Value::Null).unwrap();
        builder.end().unwrap();
        builder.end().unwrap();
        builder.key("empty".into()).unwrap();
        builder.begin_map(0).unwrap();
        builder.end().unwrap();
        builder.end().unwrap();

        let inner = Map::from_entries([("inner", Value::Null)]).unwrap();
        let expected = Map::from_entries([
            ("zeta", Value::Integer(-5)),
            (
                "alpha",
                Value::Array(alloc::vec![Value::Text("a".into()), Value::Map(inner)]),
            ),
            ("empty", Value::Map(Map::new())),
        ])
        .unwrap();
        let built = builder.metadata(&EncryptorLimits::default()).unwrap();
        assert_eq!(built, Some(Value::Map(expected)));
        // A complete tree takes nothing more
        assert_eq!(kind_of(builder.value(Value::Null)), ErrorKind::InvalidArgument);
        assert_eq!(
            kind_of(builder.metadata(&EncryptorLimits::default())),
            ErrorKind::WrongState
        );
    }

    #[test]
    fn unbalanced_calls_are_refused() {
        let mut builder = MetadataTreeBuilder::new();
        assert_eq!(kind_of(builder.end()), ErrorKind::InvalidArgument);
        assert_eq!(kind_of(builder.begin_map(1)), ErrorKind::WrongState);

        let mut builder = MetadataTreeBuilder::new();
        builder.begin_map(1).unwrap();
        assert_eq!(
            kind_of(builder.metadata(&EncryptorLimits::default())),
            ErrorKind::InvalidArgument
        );
        assert_eq!(kind_of(builder.end()), ErrorKind::InvalidArgument);

        let mut builder = MetadataTreeBuilder::new();
        builder.begin_map(1).unwrap();
        assert_eq!(kind_of(builder.value(Value::Null)), ErrorKind::InvalidArgument); // No key

        let mut builder = MetadataTreeBuilder::new();
        builder.begin_array(1).unwrap();
        builder.value(Value::Null).unwrap();
        assert_eq!(kind_of(builder.value(Value::Null)), ErrorKind::InvalidArgument); // One item too many

        let mut builder = MetadataTreeBuilder::new();
        builder.begin_map(2).unwrap();
        builder.key("a".into()).unwrap();
        builder.value(Value::Null).unwrap();
        assert_eq!(kind_of(builder.key("a".into())), ErrorKind::InvalidArgument); // Duplicate key

        let mut builder = MetadataTreeBuilder::new();
        builder.begin_map(1).unwrap();
        assert_eq!(kind_of(builder.set_cbor(alloc::vec![0xa0])), ErrorKind::InvalidArgument);
    }

    #[test]
    fn nesting_is_bounded_and_cbor_is_decoded() {
        let mut builder = MetadataTreeBuilder::new();
        for _ in 0..WA_CBOR_MAXIMUM_NESTING_DEPTH {
            builder.begin_array(1).unwrap();
        }
        assert_eq!(kind_of(builder.begin_array(1)), ErrorKind::NestingTooDeep);

        let mut builder = MetadataTreeBuilder::new();
        builder.set_cbor(alloc::vec![0xa1, 0x61, 0x61, 0xf5]).unwrap(); // {"a": true}
        let expected = Map::from_entries([("a", Value::Bool(true))]).unwrap();
        assert_eq!(
            builder.metadata(&EncryptorLimits::default()).unwrap(),
            Some(Value::Map(expected))
        );

        let mut builder = MetadataTreeBuilder::new();
        builder.set_cbor(alloc::vec![0xa1, 0x61]).unwrap();
        assert_eq!(
            kind_of(builder.metadata(&EncryptorLimits::default())),
            ErrorKind::DecodingError
        );
    }

    #[test]
    fn metadata_is_encoded_and_checked_as_wa_cbor() {
        let mut builder = MetadataTreeBuilder::new();
        assert_eq!(kind_of(builder.to_cbor()), ErrorKind::InvalidArgument); // No metadata
        builder.begin_map(2).unwrap();
        builder.key("b".into()).unwrap();
        builder.value(Value::Integer(1)).unwrap();
        assert_eq!(kind_of(builder.to_cbor()), ErrorKind::InvalidArgument); // Incomplete tree
        builder.key("a".into()).unwrap();
        builder.value(Value::Bool(true)).unwrap();
        builder.end().unwrap();
        // The deterministic encoding: keys in canonical order
        assert_eq!(builder.to_cbor().unwrap(), [0xa2, 0x61, b'a', 0xf5, 0x61, b'b', 0x01]);

        // WA-CBOR bytes are copied unchanged once checked
        let mut builder = MetadataTreeBuilder::new();
        builder.set_cbor(alloc::vec![0xa1, 0x61, b'a', 0xf5]).unwrap();
        assert_eq!(builder.to_cbor().unwrap(), [0xa1, 0x61, b'a', 0xf5]);
        let mut builder = MetadataTreeBuilder::new();
        builder.set_cbor(alloc::vec![0xa1, 0x61]).unwrap();
        assert_eq!(kind_of(builder.to_cbor()), ErrorKind::DecodingError);

        // A map at the top
        let mut builder = MetadataTreeBuilder::new();
        builder.begin_array(0).unwrap();
        builder.end().unwrap();
        assert_eq!(kind_of(builder.to_cbor()), ErrorKind::InvalidProfile);

        // An Extended JSON keyword map is refused by the decoder of the library
        let mut builder = MetadataTreeBuilder::new();
        builder.begin_map(1).unwrap();
        builder.key("inner".into()).unwrap();
        builder.begin_map(1).unwrap();
        builder.key("$uuid".into()).unwrap();
        builder.value(Value::Text("x".into())).unwrap();
        builder.end().unwrap();
        builder.end().unwrap();
        assert_eq!(kind_of(builder.to_cbor()), ErrorKind::DecodingError);
    }
}
