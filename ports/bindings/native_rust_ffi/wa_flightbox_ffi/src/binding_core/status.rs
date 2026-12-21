// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Statuses and errors across the boundary (design D9): one status per error category of the Rust library, with the
//! numeric value of the matching `wa_status_t` constant of the C library, success being 0.

use wa_flightbox::{Error, ErrorKind};

/// The status of an operation, with the values of `wa_status_t`
/// (`ports/reimplementations/c-language/include/wa_flightbox/ wa_status_codes.h`). Every error category of the Rust
/// library has one, at its position in `ErrorKind::ALL` plus one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Status {
    /// Success (`WA_STATUS_OK`).
    Ok = 0,
    /// `ErrorKind::InvalidArgument`.
    InvalidArgument = 1,
    /// `ErrorKind::UnsupportedFormat`.
    UnsupportedFormat = 2,
    /// `ErrorKind::DecodingError`.
    DecodingError = 3,
    /// `ErrorKind::InvalidProfile`.
    InvalidProfile = 4,
    /// `ErrorKind::UnsupportedType`.
    UnsupportedType = 5,
    /// `ErrorKind::UnsupportedFeature`.
    UnsupportedFeature = 6,
    /// `ErrorKind::UnsupportedSignature`.
    UnsupportedSignature = 7,
    /// `ErrorKind::UnsupportedAlgorithm`.
    UnsupportedAlgorithm = 8,
    /// `ErrorKind::MissingPublicKey`.
    MissingPublicKey = 9,
    /// `ErrorKind::KeyConstraintViolation`.
    KeyConstraintViolation = 10,
    /// `ErrorKind::NestingTooDeep`.
    NestingTooDeep = 11,
    /// `ErrorKind::OutOfMemory`.
    OutOfMemory = 12,
    /// `ErrorKind::RandomnessFailure`.
    RandomnessFailure = 13,
    /// `ErrorKind::CryptoBackendFailure`.
    CryptoBackendFailure = 14,
    /// `ErrorKind::SinkWriteFailure`.
    SinkWriteFailure = 15,
    /// `ErrorKind::WrongState`.
    WrongState = 16,
    /// `ErrorKind::InternalError`, also reported for a panic caught at the boundary.
    InternalError = 17,
}

impl Status {
    /// Every error status, in the order of their values and of `ErrorKind::ALL`.
    pub const ALL_ERRORS: [Status; 17] = [
        Status::InvalidArgument,
        Status::UnsupportedFormat,
        Status::DecodingError,
        Status::InvalidProfile,
        Status::UnsupportedType,
        Status::UnsupportedFeature,
        Status::UnsupportedSignature,
        Status::UnsupportedAlgorithm,
        Status::MissingPublicKey,
        Status::KeyConstraintViolation,
        Status::NestingTooDeep,
        Status::OutOfMemory,
        Status::RandomnessFailure,
        Status::CryptoBackendFailure,
        Status::SinkWriteFailure,
        Status::WrongState,
        Status::InternalError,
    ];

    /// The status of an error category of the Rust library. `ErrorKind` is `#[non_exhaustive]`: a category unknown
    /// to this crate is reported as the internal error, and the unit tests fail until it is mapped.
    pub fn from_error_kind(kind: ErrorKind) -> Status {
        ErrorKind::ALL
            .iter()
            .position(|candidate| *candidate == kind)
            .and_then(|index| Status::ALL_ERRORS.get(index).copied())
            .unwrap_or(Status::InternalError)
    }

    /// The error category of the Rust library of an error status, `None` for success.
    pub fn error_kind(self) -> Option<ErrorKind> {
        Status::ALL_ERRORS
            .iter()
            .position(|candidate| *candidate == self)
            .and_then(|index| ErrorKind::ALL.get(index).copied())
    }

    /// The status of a numeric value, `None` outside 0..=17.
    pub fn from_code(code: i32) -> Option<Status> {
        if code == 0 {
            return Some(Status::Ok);
        }
        Status::ALL_ERRORS.iter().copied().find(|status| status.code() == code)
    }

    /// The numeric value, that of `wa_status_t`.
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// The status name printed by the C and Rust host tools, such as `WA_STATUS_MISSING_PUBLIC_KEY`.
    pub fn name(self) -> &'static str {
        match self.error_kind() {
            Some(kind) => kind.status_name(),
            None => "WA_STATUS_OK",
        }
    }

    /// The description of the Rust library, `"success"` for success as in the C library.
    pub fn description(self) -> &'static str {
        match self.error_kind() {
            Some(kind) => kind.description(),
            None => "success",
        }
    }
}

/// An error of an operation: its status, never `Status::Ok`, and the location of the faulty item of a device
/// profile or of metadata, empty when there is none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingError {
    status: Status,
    location: String,
}

impl BindingError {
    /// An error without location. `Status::Ok` is turned into the internal error.
    pub fn new(status: Status) -> Self {
        let status = if status == Status::Ok {
            Status::InternalError
        } else {
            status
        };
        Self {
            status,
            location: String::new(),
        }
    }

    /// The status of the error.
    pub fn status(&self) -> Status {
        self.status
    }

    /// The location of the faulty item, empty when there is none.
    pub fn location(&self) -> &str {
        &self.location
    }
}

impl From<Error> for BindingError {
    fn from(error: Error) -> Self {
        Self {
            status: Status::from_error_kind(error.kind()),
            location: String::from(error.location()),
        }
    }
}

impl From<ErrorKind> for BindingError {
    fn from(kind: ErrorKind) -> Self {
        Self::new(Status::from_error_kind(kind))
    }
}

impl From<Status> for BindingError {
    fn from(status: Status) -> Self {
        Self::new(status)
    }
}

impl core::fmt::Display for BindingError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{}: {}", self.status.name(), self.status.description())?;
        if !self.location.is_empty() {
            write!(formatter, " (at {})", self.location)?;
        }
        Ok(())
    }
}

impl std::error::Error for BindingError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// The constants of `wa_status_t`, parsed from the C library's header: `NAME = value` or `NAME` (the previous
    /// value plus one), as C assigns them.
    fn c_status_values() -> BTreeMap<String, i32> {
        let header = include_str!("../../../../../reimplementations/c-language/include/wa_flightbox/wa_status_codes.h");
        let body = header
            .split("typedef enum wa_status {")
            .nth(1)
            .and_then(|rest| rest.split('}').next())
            .expect("the wa_status enum");
        let mut values = BTreeMap::new();
        let mut next_value = 0;
        for line in body.lines() {
            let declaration = line.split("/*").next().unwrap_or("").trim().trim_end_matches(',');
            if declaration.is_empty() {
                continue;
            }
            let (name, value) = match declaration.split_once('=') {
                Some((name, value)) => (name.trim(), value.trim().parse::<i32>().expect("an integer value")),
                None => (declaration, next_value),
            };
            assert!(name.starts_with("WA_STATUS_"), "unexpected declaration {declaration:?}");
            values.insert(String::from(name), value);
            next_value = value + 1;
        }
        values
    }

    #[test]
    fn values_are_those_of_the_c_header() {
        let c_values = c_status_values();
        assert_eq!(c_values.len(), 18);
        assert_eq!(c_values["WA_STATUS_OK"], Status::Ok.code());
        for status in Status::ALL_ERRORS {
            assert_eq!(c_values[status.name()], status.code(), "{}", status.name());
        }
    }

    #[test]
    fn every_known_kind_has_a_distinct_status_with_its_name_and_description() {
        // The 17 categories of the Rust library at the time of writing: a new one makes ErrorKind::ALL longer, which
        // breaks this test and the array type of Status::ALL_ERRORS
        let known_kinds = [
            ErrorKind::InvalidArgument,
            ErrorKind::UnsupportedFormat,
            ErrorKind::DecodingError,
            ErrorKind::InvalidProfile,
            ErrorKind::UnsupportedType,
            ErrorKind::UnsupportedFeature,
            ErrorKind::UnsupportedSignature,
            ErrorKind::UnsupportedAlgorithm,
            ErrorKind::MissingPublicKey,
            ErrorKind::KeyConstraintViolation,
            ErrorKind::NestingTooDeep,
            ErrorKind::OutOfMemory,
            ErrorKind::RandomnessFailure,
            ErrorKind::CryptoBackendFailure,
            ErrorKind::SinkWriteFailure,
            ErrorKind::WrongState,
            ErrorKind::InternalError,
        ];
        assert_eq!(known_kinds, ErrorKind::ALL);
        let mut codes = Vec::new();
        for kind in known_kinds {
            let status = Status::from_error_kind(kind);
            assert_eq!(status.error_kind(), Some(kind));
            assert_eq!(status.name(), kind.status_name());
            assert_eq!(status.description(), kind.description());
            assert_eq!(Status::from_code(status.code()), Some(status));
            let error = BindingError::from(Error::with_location(kind, "cryptoconf.x".into()));
            assert_eq!(error.status(), status);
            assert_eq!(error.location(), "cryptoconf.x");
            codes.push(status.code());
        }
        assert_eq!(codes, (1..=17).collect::<Vec<i32>>());
        assert_eq!(Status::Ok.name(), "WA_STATUS_OK");
        assert_eq!(Status::Ok.description(), "success");
        assert_eq!(Status::Ok.error_kind(), None);
        assert_eq!(Status::from_code(0), Some(Status::Ok));
        assert_eq!(Status::from_code(18), None);
        assert_eq!(Status::from_code(-1), None);
        assert_eq!(BindingError::new(Status::Ok).status(), Status::InternalError);
        assert_eq!(
            BindingError::from(Error::with_location(ErrorKind::MissingPublicKey, "a.b".into())).to_string(),
            "WA_STATUS_MISSING_PUBLIC_KEY: no public key entry matches a key cipher layer (at a.b)"
        );
    }
}
