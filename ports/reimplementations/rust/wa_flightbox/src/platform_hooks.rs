// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! What the library needs from the platform: random bytes, optionally the time, and sinks for its outputs. The
//! library itself makes no operating-system call and has no global state.

use alloc::vec::Vec;

/// Failure of the random hook: the operation in progress is aborted, no other source is tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomFailure;

/// Hooks given to each encryptor creation.
pub trait PlatformHooks {
    /// Fill `buffer` entirely with random bytes.
    ///
    /// **This must be a cryptographically secure generator**: every secret of a cryptainer comes from it
    /// (symmetric keys, IVs and nonces, Shamir coefficients, HPKE ephemeral keys, ML-KEM encapsulation randomness,
    /// RSA-OAEP seeds, UUID random bits). On a microcontroller, use the hardware TRNG, preferably through a DRBG,
    /// and return an error when it reports a fault. Never use a fixed seed, a counter or a general-purpose
    /// pseudo-random generator.
    ///
    /// A draw of 16 bytes or more that comes back all zero (as from a hook returning `Ok` without writing) is
    /// refused with `ErrorKind::RandomnessFailure`.
    fn fill_random(&mut self, buffer: &mut [u8]) -> Result<(), RandomFailure>;

    /// The Unix time in units of 1/10000 second, or `None` without a clock: UUID time prefixes are then zero,
    /// their 80 random bits being kept.
    fn unix_time_in_ten_thousandths_of_second(&mut self) -> Option<u64> {
        None
    }
}

impl<H: PlatformHooks + ?Sized> PlatformHooks for &mut H {
    fn fill_random(&mut self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        (**self).fill_random(buffer)
    }

    fn unix_time_in_ten_thousandths_of_second(&mut self) -> Option<u64> {
        (**self).unix_time_in_ten_thousandths_of_second()
    }
}

/// Failure of an [`OutputSink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkError {
    /// The destination refused the bytes: reported as a sink write failure.
    WriteFailure,
    /// The sink could not grow its buffer: reported as an out-of-memory error.
    OutOfMemory,
}

/// A destination for output bytes (a file, a flash region, a radio link, a buffer), written progressively.
pub trait OutputSink {
    /// Take the next bytes of the output. After an error, the sink is not written to anymore.
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError>;

    /// Write out what the sink still buffers, once the output is complete, and report a failure to do so (an
    /// error must not be left to `Drop`, which cannot report it). [`CryptainerEncryptor::finalize_cryptainer`] calls
    /// it once on an offloaded payload sink, after its last bytes and before the cryptainer is finished; nothing
    /// calls it on a cryptainer sink, which its owner closes after [`FinishedCryptainer::write_to`]. Does nothing by
    /// default.
    ///
    /// [`CryptainerEncryptor::finalize_cryptainer`]: crate::CryptainerEncryptor::finalize_cryptainer
    /// [`FinishedCryptainer::write_to`]: crate::FinishedCryptainer::write_to
    fn finish(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

impl<S: OutputSink + ?Sized> OutputSink for &mut S {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        (**self).write(bytes)
    }

    fn finish(&mut self) -> Result<(), SinkError> {
        (**self).finish()
    }
}

/// Appends to the vector, reporting an allocation refusal as [`SinkError::OutOfMemory`].
impl OutputSink for Vec<u8> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.try_reserve(bytes.len()).map_err(|_| SinkError::OutOfMemory)?;
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// The destination of a flightbox file encryptor: an [`OutputSink`] which can also commit the bytes written so far
/// to the storage device (`fsync()` for a file, the end of a page program for flash).
///
/// The encryptor requests a commit exactly twice: after the label and the head, before its creation returns, and
/// after the tail, at the end of its finalization (section 11.1 of the flightbox file format specification). A
/// destination may commit more often on its own. A destination without a meaningful commit (a RAM buffer, flash
/// written through) implements it as doing nothing.
pub trait CommittingSink: OutputSink {
    /// Commit the bytes written so far to the storage device. A failure is reported as a sink write failure, and
    /// leaves the encryptor failed: the sink is not written to anymore.
    fn commit(&mut self) -> Result<(), SinkError>;
}

impl<S: CommittingSink + ?Sized> CommittingSink for &mut S {
    fn commit(&mut self) -> Result<(), SinkError> {
        (**self).commit()
    }
}

/// A buffer in RAM has nothing to commit: the commit does nothing.
impl CommittingSink for Vec<u8> {
    fn commit(&mut self) -> Result<(), SinkError> {
        Ok(())
    }
}

/// The payload sink type of encryptors whose ciphertext is inline: it is never written to.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPayloadSink;

impl OutputSink for NoPayloadSink {
    fn write(&mut self, _bytes: &[u8]) -> Result<(), SinkError> {
        Err(SinkError::WriteFailure)
    }
}
