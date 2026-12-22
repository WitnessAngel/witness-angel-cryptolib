// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! The JNI edge (cargo feature `jni`, spec "JVM native interface", design D7, D9 and D10).
//!
//! `JNI_OnLoad` registers the static native methods of `org.witnessangel.flightbox.NativeBridge` with
//! `RegisterNatives`, each built by `native_method!`, which checks the Rust function against its JNI signature. A
//! method that the class lacks fails the registration, so `System.loadLibrary` fails with a `LinkageError` naming it
//! (`NoSuchMethodError`), before any call. A test-support build also registers the natives of
//! `org.witnessangel.flightbox.NativeTestSupportBridge` when that class is present.
//!
//! Conventions of the native methods:
//! - Handles are `long` values made by `Box::into_raw`; 0 gives the invalid-argument status. The Java wrapper
//!   serializes the calls on each handle and never releases a handle while a call on it runs.
//! - Errors are thrown as `org.witnessangel.flightbox.FlightboxException(int status, String location)`, whose class
//!   is cached as a global reference at load time. A panic is thrown as the internal-error status. A Java exception
//!   already pending (such as an `OutOfMemoryError` while allocating an output array) propagates unchanged, and the
//!   encryptor concerned enters the failed state.
//! - Outputs are new `byte[]`, or `null` when empty. No reference to a Java object is kept beyond a call, except
//!   the cached exception class.
//! - A `byte[]` chunk is copied by `GetByteArrayRegion` in windows of at most 64 KiB into the scratch buffer of the
//!   encryptor, wiped before the call returns; a direct `ByteBuffer` is read in place and must not be modified
//!   during the call.
//! - A flightbox file encryptor (design D7) returns the bytes of the file: `flightboxFileHead` the label and the
//!   head, each chunk call at most one chunk item, `finalizeCryptainer` the remaining file bytes, and
//!   `finishedCryptainer` the tail alone. The edge opens no file and commits nothing: the Java layer commits its
//!   destination after writing the head, and after writing the remaining file bytes.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

use jni::errors::{Error as JniError, ErrorPolicy};
use jni::objects::{Global, JByteArray, JByteBuffer, JClass, JIntArray, JString, JThrowable, JValue};
use jni::strings::JNIString;
use jni::sys::{JNI_ERR, JNI_VERSION_1_6, jboolean, jint, jlong};
use jni::{Env, JavaVM, NativeMethod, jni_sig, jni_str, native_method};

use crate::binding_core::build_information::BUILD_INFORMATION;
use crate::binding_core::encryptor::{CopiedChunkSource, CryptainerLayout, Encryptor};
use crate::binding_core::limits_and_options::{LimitValues, OptionValues, cryptainer_suffix_of_code};
use crate::binding_core::loaded_profile::LoadedProfile;
use crate::binding_core::status::{BindingError, Status};

/// The class whose static natives this edge registers.
pub const NATIVE_BRIDGE_CLASS: &str = "org/witnessangel/flightbox/NativeBridge";
/// The exception class thrown for every error, built by its `(int status, String location)` constructor.
pub const FLIGHTBOX_EXCEPTION_CLASS: &str = "org/witnessangel/flightbox/FlightboxException";

static FLIGHTBOX_EXCEPTION_CLASS_REFERENCE: OnceLock<Global<JClass<'static>>> = OnceLock::new();

/// An error of a native method: of the binding core, thrown as `FlightboxException`, or of the JNI layer.
#[derive(Debug)]
pub enum JniEdgeError {
    /// An error of the binding core or an invalid argument.
    Binding(BindingError),
    /// A JNI failure; with a Java exception pending, that exception propagates.
    Jni(JniError),
}

impl From<BindingError> for JniEdgeError {
    fn from(error: BindingError) -> Self {
        Self::Binding(error)
    }
}

impl From<JniError> for JniEdgeError {
    fn from(error: JniError) -> Self {
        Self::Jni(error)
    }
}

impl std::fmt::Display for JniEdgeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Binding(error) => error.fmt(formatter),
            Self::Jni(error) => write!(formatter, "JNI failure: {error}"),
        }
    }
}

impl std::error::Error for JniEdgeError {}

type EdgeResult<T> = Result<T, JniEdgeError>;

fn invalid_argument() -> JniEdgeError {
    JniEdgeError::Binding(BindingError::new(Status::InvalidArgument))
}

/// Throw `FlightboxException(status, location)`.
fn throw_flightbox_exception(env: &mut Env<'_>, status: Status, location: &str) -> jni::errors::Result<()> {
    let class = FLIGHTBOX_EXCEPTION_CLASS_REFERENCE
        .get()
        .ok_or(JniError::NullPtr("FlightboxException class not cached"))?;
    let location = env.new_string(location)?;
    let exception = env.new_object(
        class,
        jni_sig!("(ILjava/lang/String;)V"),
        &[JValue::Int(status.code()), JValue::Object(&location)],
    )?;
    let exception = env.cast_local::<JThrowable>(exception)?;
    // `throw` reports the exception it made pending as an error, which is the intended outcome here
    let _ = env.throw(exception);
    Ok(())
}

/// The error policy of every native method (design D9): a binding error becomes `FlightboxException` with its
/// status and location, a panic or a JNI failure the internal-error status, and a pending Java exception is left
/// to propagate.
#[derive(Debug, Default)]
pub struct ThrowFlightboxException;

impl<T: Default> ErrorPolicy<T, JniEdgeError> for ThrowFlightboxException {
    type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

    fn on_error<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        error: JniEdgeError,
    ) -> jni::errors::Result<T> {
        if env.exception_check() {
            return Ok(T::default());
        }
        match error {
            JniEdgeError::Binding(error) => throw_flightbox_exception(env, error.status(), error.location())?,
            JniEdgeError::Jni(_) => throw_flightbox_exception(env, Status::InternalError, "")?,
        }
        Ok(T::default())
    }

    fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        payload: Box<dyn std::any::Any + Send + 'static>,
    ) -> jni::errors::Result<T> {
        // Dropping a panic payload may panic in turn: it is leaked instead
        std::mem::forget(payload);
        if !env.exception_check() {
            throw_flightbox_exception(env, Status::InternalError, "")?;
        }
        Ok(T::default())
    }
}

macro_rules! flightbox_native_method {
    ($($tokens:tt)*) => {
        native_method! {
            error_policy = ThrowFlightboxException,
            $($tokens)*
        }
    };
}

/// The natives of `NativeBridge`, in the order of design D10.
const NATIVE_BRIDGE_METHODS: &[NativeMethod<'static>] = &[
    flightbox_native_method! {
        static fn load_profile(
            profile_cbor: [jbyte],
            max_key_cipher_nesting_depth: jint,
            max_cbor_nesting_depth: jint,
            max_rsa_modulus_bits: jint
        ) -> jlong,
    },
    flightbox_native_method! { static fn release_profile(profile_handle: jlong), },
    flightbox_native_method! {
        static fn create_encryptor(
            profile_handle: jlong,
            metadata_cbor: [jbyte],
            document_format: jint,
            payload_processing_slice_size: jint,
            offloaded: jboolean
        ) -> jlong,
    },
    flightbox_native_method! {
        static fn create_flightbox_file_encryptor(
            profile_handle: jlong,
            metadata_cbor: [jbyte],
            document_format: jint,
            payload_processing_slice_size: jint
        ) -> jlong,
    },
    flightbox_native_method! { static fn flightbox_file_head(encryptor_handle: jlong) -> [jbyte], },
    flightbox_native_method! {
        static fn encrypt_chunk_from_array(encryptor_handle: jlong, chunk: [jbyte], offset: jint, length: jint)
            -> [jbyte],
    },
    flightbox_native_method! {
        static fn encrypt_chunk_from_direct_buffer(
            encryptor_handle: jlong,
            chunk: JByteBuffer,
            position: jint,
            length: jint
        ) -> [jbyte],
    },
    flightbox_native_method! { static fn finalize_cryptainer(encryptor_handle: jlong) -> [jbyte], },
    flightbox_native_method! { static fn finished_cryptainer(encryptor_handle: jlong) -> [jbyte], },
    flightbox_native_method! { static fn release_encryptor(encryptor_handle: jlong), },
    flightbox_native_method! { static fn status_name(status: jint) -> JString, },
    flightbox_native_method! { static fn status_description(status: jint) -> JString, },
    flightbox_native_method! { static fn cryptainer_suffix(document_format: jint) -> JString, },
    flightbox_native_method! { static fn offloaded_payload_suffix() -> JString, },
    flightbox_native_method! { static fn flightbox_file_suffix() -> JString, },
    flightbox_native_method! { static fn temporary_file_suffix() -> JString, },
    flightbox_native_method! { static fn default_encryptor_limits() -> [jint], },
    flightbox_native_method! { static fn default_encryptor_options() -> [jint], },
    flightbox_native_method! { static fn build_information() -> JString, },
];

/// Register the natives at load time; see the module documentation.
///
/// # Safety
/// Called by the JVM only, with its `JavaVM` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn JNI_OnLoad(java_vm: *mut jni::sys::JavaVM, _reserved: *mut c_void) -> jint {
    let loaded = catch_unwind(AssertUnwindSafe(|| {
        if java_vm.is_null() {
            return Err(JniError::NullPtr("JavaVM"));
        }
        // SAFETY: the JVM calls `JNI_OnLoad` with its own valid `JavaVM` pointer, which stays valid for the life of
        // the process.
        let java_vm = unsafe { JavaVM::from_raw(java_vm) };
        java_vm.with_top_local_frame(register_natives)
    }));
    match loaded {
        Ok(Ok(())) => JNI_VERSION_1_6,
        _ => JNI_ERR,
    }
}

/// Throw an error of the given class with `message`, ignoring a secondary failure.
fn throw_load_error(env: &mut Env<'_>, class: &'static jni::strings::JNIStr, message: &str) {
    if !env.exception_check() {
        let _ = env.throw_new(class, JNIString::from(message));
    }
}

/// Cache the exception class and register the natives; on failure the error is left pending, so that
/// `System.loadLibrary` throws it.
fn register_natives(env: &mut Env<'_>) -> jni::errors::Result<()> {
    let exception_class = match env.find_class(jni_str!("org/witnessangel/flightbox/FlightboxException")) {
        Ok(class) => class,
        Err(error) => {
            throw_load_error(
                env,
                jni_str!("java/lang/NoClassDefFoundError"),
                FLIGHTBOX_EXCEPTION_CLASS,
            );
            return Err(error);
        }
    };
    if let Err(error) = env.get_method_id(&exception_class, jni_str!("<init>"), jni_sig!("(ILjava/lang/String;)V")) {
        env.exception_clear();
        throw_load_error(
            env,
            jni_str!("java/lang/NoSuchMethodError"),
            "org.witnessangel.flightbox.FlightboxException.<init>(ILjava/lang/String;)V",
        );
        return Err(error);
    }
    let exception_class = env.new_global_ref(&exception_class)?;
    let _ = FLIGHTBOX_EXCEPTION_CLASS_REFERENCE.set(exception_class);

    let native_bridge_class = match env.find_class(jni_str!("org/witnessangel/flightbox/NativeBridge")) {
        Ok(class) => class,
        Err(error) => {
            throw_load_error(env, jni_str!("java/lang/NoClassDefFoundError"), NATIVE_BRIDGE_CLASS);
            return Err(error);
        }
    };
    register_class_natives(env, &native_bridge_class, NATIVE_BRIDGE_METHODS)?;

    #[cfg(feature = "test-support")]
    test_support::register_test_support_natives(env)?;
    Ok(())
}

/// Register `methods` on `class`, a `NoSuchMethodError` naming the method being left pending on failure.
fn register_class_natives(
    env: &mut Env<'_>,
    class: &JClass<'_>,
    methods: &[NativeMethod<'static>],
) -> jni::errors::Result<()> {
    // SAFETY: every `NativeMethod` comes from `native_method!`, whose wrapper function has the ABI and the
    // parameter types of the JNI signature it is registered with.
    let registered = unsafe { env.register_native_methods(class, methods) };
    if let Err(error) = &registered {
        let message = match error {
            JniError::NoSuchMethod(message) => message.clone(),
            other => other.to_string(),
        };
        throw_load_error(env, jni_str!("java/lang/NoSuchMethodError"), &message);
    }
    registered
}

/// The profile of a handle.
fn profile_of<'a>(profile_handle: jlong) -> EdgeResult<&'a LoadedProfile> {
    let pointer = profile_handle as usize as *const LoadedProfile;
    // SAFETY: a non-zero handle is a live `Box<LoadedProfile>` pointer made by `load_profile`, which the Java
    // wrapper does not release while a call on it runs; only shared references are made from it.
    unsafe { pointer.as_ref() }.ok_or_else(invalid_argument)
}

/// The encryptor of a handle.
fn encryptor_of<'a>(encryptor_handle: jlong) -> EdgeResult<&'a Encryptor> {
    let pointer = encryptor_handle as usize as *const Encryptor;
    // SAFETY: a non-zero handle is a live `Box<Encryptor>` pointer made by an encryptor creation, which the Java
    // wrapper does not release while a call on it runs; only shared references are made from it, every operation
    // locking the mutex of the encryptor.
    unsafe { pointer.as_ref() }.ok_or_else(invalid_argument)
}

fn handle_of<T>(value: T) -> jlong {
    Box::into_raw(Box::new(value)) as usize as jlong
}

fn unsigned(value: jint) -> EdgeResult<u32> {
    u32::try_from(value).map_err(|_| invalid_argument())
}

/// The bytes of a whole Java array, copied (profiles and metadata hold no secret).
fn array_bytes(env: &Env<'_>, array: &JByteArray<'_>) -> EdgeResult<Vec<u8>> {
    if array.is_null() {
        return Err(invalid_argument());
    }
    let length = array.len(env)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| BindingError::new(Status::OutOfMemory))?;
    bytes.resize(length, 0);
    array.get_region(env, 0, signed_bytes(&mut bytes))?;
    Ok(bytes)
}

/// The same bytes, as the `jbyte` slice of the JNI array functions.
fn signed_bytes(bytes: &mut [u8]) -> &mut [i8] {
    // SAFETY: `u8` and `i8` have the same size and alignment and every bit pattern is valid for both; the new slice
    // takes over the exclusive borrow of `bytes` for its own lifetime.
    unsafe { std::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<i8>(), bytes.len()) }
}

/// A new Java array of `bytes`, `null` when empty.
fn output_array<'local>(env: &mut Env<'local>, bytes: &[u8]) -> EdgeResult<JByteArray<'local>> {
    if bytes.is_empty() {
        return Ok(JByteArray::default());
    }
    Ok(env.byte_array_from_slice(bytes)?)
}

fn optional_string<'local>(env: &mut Env<'local>, text: Option<&str>) -> EdgeResult<JString<'local>> {
    match text {
        Some(text) => Ok(env.new_string(text)?),
        None => Ok(JString::default()),
    }
}

fn int_array<'local>(env: &mut Env<'local>, values: &[u32]) -> EdgeResult<JIntArray<'local>> {
    let values = values
        .iter()
        .map(|value| jint::try_from(*value).map_err(|_| BindingError::new(Status::InternalError)))
        .collect::<Result<Vec<jint>, _>>()?;
    let array = JIntArray::new(env, values.len())?;
    array.set_region(env, 0, &values)?;
    Ok(array)
}

fn load_profile<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    profile_cbor: JByteArray<'local>,
    max_key_cipher_nesting_depth: jint,
    max_cbor_nesting_depth: jint,
    max_rsa_modulus_bits: jint,
) -> EdgeResult<jlong> {
    let limits = LimitValues {
        max_key_cipher_nesting_depth: unsigned(max_key_cipher_nesting_depth)?,
        max_cbor_nesting_depth: unsigned(max_cbor_nesting_depth)?,
        max_rsa_modulus_bits: unsigned(max_rsa_modulus_bits)?,
    };
    // Limits first, before the bytes are read
    limits.to_encryptor_limits()?;
    let profile_cbor = array_bytes(env, &profile_cbor)?;
    Ok(handle_of(LoadedProfile::load(&profile_cbor, limits)?))
}

fn release_profile<'local>(_env: &mut Env<'local>, _class: JClass<'local>, profile_handle: jlong) -> EdgeResult<()> {
    let pointer = profile_handle as usize as *mut LoadedProfile;
    if !pointer.is_null() {
        // SAFETY: a non-zero handle was made by `Box::into_raw` in `load_profile`; the Java wrapper releases it
        // once, with no call using it.
        drop(unsafe { Box::from_raw(pointer) });
    }
    Ok(())
}

/// The arguments of a creation: the profile, metadata and options.
fn creation_arguments<'a>(
    env: &Env<'_>,
    profile_handle: jlong,
    metadata_cbor: &JByteArray<'_>,
    document_format: jint,
    payload_processing_slice_size: jint,
) -> EdgeResult<(&'a LoadedProfile, Option<Vec<u8>>, OptionValues)> {
    let profile = profile_of(profile_handle)?;
    let metadata_cbor = if metadata_cbor.is_null() {
        None
    } else {
        Some(array_bytes(env, metadata_cbor)?)
    };
    let options = OptionValues {
        document_format: unsigned(document_format)?,
        payload_processing_slice_size: unsigned(payload_processing_slice_size)?,
    };
    Ok((profile, metadata_cbor, options))
}

fn create_encryptor<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    profile_handle: jlong,
    metadata_cbor: JByteArray<'local>,
    document_format: jint,
    payload_processing_slice_size: jint,
    offloaded: jboolean,
) -> EdgeResult<jlong> {
    let (profile, metadata_cbor, options) = creation_arguments(
        env,
        profile_handle,
        &metadata_cbor,
        document_format,
        payload_processing_slice_size,
    )?;
    let layout = CryptainerLayout::of_offloaded_flag(offloaded);
    let encryptor = Encryptor::create(profile, metadata_cbor.as_deref(), options, layout)?;
    Ok(handle_of(encryptor))
}

/// A flightbox file encryptor, whose `document_format` must be WA-CBOR; its first bytes are read with
/// `flightbox_file_head`.
fn create_flightbox_file_encryptor<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    profile_handle: jlong,
    metadata_cbor: JByteArray<'local>,
    document_format: jint,
    payload_processing_slice_size: jint,
) -> EdgeResult<jlong> {
    let (profile, metadata_cbor, options) = creation_arguments(
        env,
        profile_handle,
        &metadata_cbor,
        document_format,
        payload_processing_slice_size,
    )?;
    let layout = CryptainerLayout::FlightboxFile;
    let encryptor = Encryptor::create(profile, metadata_cbor.as_deref(), options, layout)?;
    Ok(handle_of(encryptor))
}

/// The label and the head of a flightbox file, after which the Java layer commits its destination; readable until
/// finalization.
fn flightbox_file_head<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    encryptor_handle: jlong,
) -> EdgeResult<JByteArray<'local>> {
    let encryptor = encryptor_of(encryptor_handle)?;
    encryptor.read_flightbox_file_head(|file_head| output_array(env, file_head))
}

/// A `byte[]` chunk range, copied window by window into the scratch buffer.
struct JavaArrayChunk<'env, 'local> {
    env: &'env mut Env<'local>,
    chunk: JByteArray<'local>,
    offset: jint,
}

impl<'local> CopiedChunkSource for JavaArrayChunk<'_, 'local> {
    type Output = JByteArray<'local>;
    type Error = JniEdgeError;

    fn copy_window(&mut self, offset: usize, window: &mut [u8]) -> EdgeResult<()> {
        let start = jint::try_from(offset)
            .ok()
            .and_then(|offset| self.offset.checked_add(offset))
            .ok_or_else(invalid_argument)?;
        Ok(self.chunk.get_region(self.env, start, signed_bytes(window))?)
    }

    fn deliver(&mut self, payload_ciphertext: &[u8]) -> EdgeResult<JByteArray<'local>> {
        output_array(self.env, payload_ciphertext)
    }
}

fn encrypt_chunk_from_array<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    encryptor_handle: jlong,
    chunk: JByteArray<'local>,
    offset: jint,
    length: jint,
) -> EdgeResult<JByteArray<'local>> {
    let encryptor = encryptor_of(encryptor_handle)?;
    // Checked before the encryptor is touched: an invalid range fails no encryptor
    if chunk.is_null() || offset < 0 || length < 0 {
        return Err(invalid_argument());
    }
    let array_length = chunk.len(env)?;
    let end = usize::try_from(offset)
        .ok()
        .zip(usize::try_from(length).ok())
        .and_then(|(offset, length)| offset.checked_add(length));
    if end.is_none_or(|end| end > array_length) {
        return Err(invalid_argument());
    }
    let chunk_length = usize::try_from(length).map_err(|_| invalid_argument())?;
    let mut source = JavaArrayChunk { env, chunk, offset };
    encryptor.encrypt_copied_chunk(chunk_length, &mut source)
}

fn encrypt_chunk_from_direct_buffer<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    encryptor_handle: jlong,
    chunk: JByteBuffer<'local>,
    position: jint,
    length: jint,
) -> EdgeResult<JByteArray<'local>> {
    let encryptor = encryptor_of(encryptor_handle)?;
    if chunk.is_null() {
        return Err(invalid_argument());
    }
    let position = usize::try_from(position).map_err(|_| invalid_argument())?;
    let length = usize::try_from(length).map_err(|_| invalid_argument())?;
    // A heap buffer has no direct address: an invalid argument, the wrapper passing heap buffers as arrays
    let address = env.get_direct_buffer_address(&chunk).map_err(|_| invalid_argument())?;
    let capacity = env.get_direct_buffer_capacity(&chunk).map_err(|_| invalid_argument())?;
    if position.checked_add(length).is_none_or(|end| end > capacity) || address.is_null() {
        return Err(invalid_argument());
    }
    let bytes = if length == 0 {
        &[][..]
    } else {
        // SAFETY: the JVM returned `address` for a direct buffer of `capacity` bytes, which stays allocated while
        // `chunk` (a local reference) keeps the buffer reachable, that is for the whole call; `position + length`
        // is within the capacity. The Java wrapper documents that the buffer must not be modified during the call.
        unsafe { std::slice::from_raw_parts(address.add(position).cast_const(), length) }
    };
    encryptor.encrypt_chunk_in_place(bytes, |payload_ciphertext| output_array(env, payload_ciphertext))
}

fn finalize_cryptainer<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    encryptor_handle: jlong,
) -> EdgeResult<JByteArray<'local>> {
    let encryptor = encryptor_of(encryptor_handle)?;
    encryptor.finalize_cryptainer(|finished_outputs| output_array(env, finished_outputs.remaining_payload_ciphertext()))
}

fn finished_cryptainer<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    encryptor_handle: jlong,
) -> EdgeResult<JByteArray<'local>> {
    let encryptor = encryptor_of(encryptor_handle)?;
    encryptor.read_finished_outputs(|finished_outputs| output_array(env, finished_outputs.cryptainer_document()))
}

fn release_encryptor<'local>(
    _env: &mut Env<'local>,
    _class: JClass<'local>,
    encryptor_handle: jlong,
) -> EdgeResult<()> {
    let pointer = encryptor_handle as usize as *mut Encryptor;
    if !pointer.is_null() {
        // SAFETY: a non-zero handle was made by `Box::into_raw` in an encryptor creation; the Java wrapper
        // releases it once, with no call using it.
        drop(unsafe { Box::from_raw(pointer) });
    }
    Ok(())
}

fn status_name<'local>(env: &mut Env<'local>, _class: JClass<'local>, status: jint) -> EdgeResult<JString<'local>> {
    optional_string(env, Status::from_code(status).map(Status::name))
}

fn status_description<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    status: jint,
) -> EdgeResult<JString<'local>> {
    optional_string(env, Status::from_code(status).map(Status::description))
}

fn cryptainer_suffix<'local>(
    env: &mut Env<'local>,
    _class: JClass<'local>,
    document_format: jint,
) -> EdgeResult<JString<'local>> {
    let suffix = u32::try_from(document_format).ok().and_then(cryptainer_suffix_of_code);
    optional_string(env, suffix)
}

fn offloaded_payload_suffix<'local>(env: &mut Env<'local>, _class: JClass<'local>) -> EdgeResult<JString<'local>> {
    optional_string(env, Some(wa_flightbox::OFFLOADED_PAYLOAD_SUFFIX))
}

fn flightbox_file_suffix<'local>(env: &mut Env<'local>, _class: JClass<'local>) -> EdgeResult<JString<'local>> {
    optional_string(env, Some(wa_flightbox::FLIGHTBOX_FILE_SUFFIX))
}

fn temporary_file_suffix<'local>(env: &mut Env<'local>, _class: JClass<'local>) -> EdgeResult<JString<'local>> {
    optional_string(env, Some(wa_flightbox::TEMPORARY_FILE_SUFFIX))
}

fn default_encryptor_limits<'local>(env: &mut Env<'local>, _class: JClass<'local>) -> EdgeResult<JIntArray<'local>> {
    let limits = LimitValues::default();
    int_array(
        env,
        &[
            limits.max_key_cipher_nesting_depth,
            limits.max_cbor_nesting_depth,
            limits.max_rsa_modulus_bits,
        ],
    )
}

fn default_encryptor_options<'local>(env: &mut Env<'local>, _class: JClass<'local>) -> EdgeResult<JIntArray<'local>> {
    let options = OptionValues::default();
    int_array(env, &[options.document_format, options.payload_processing_slice_size])
}

fn build_information<'local>(env: &mut Env<'local>, _class: JClass<'local>) -> EdgeResult<JString<'local>> {
    optional_string(env, Some(BUILD_INFORMATION))
}

/// Test builds only (cargo feature `test-support`, design D8): the natives of
/// `org.witnessangel.flightbox.NativeTestSupportBridge`, a class of the `flightbox-test-support` module only.
#[cfg(feature = "test-support")]
pub mod test_support {
    use super::*;
    use crate::binding_core::test_support::{create_deterministic_encryptor, live_encryptor_count, live_profile_count};

    /// The class of the test-support natives, absent from release artifacts.
    pub const NATIVE_TEST_SUPPORT_BRIDGE_CLASS: &str = "org/witnessangel/flightbox/NativeTestSupportBridge";

    const NATIVE_TEST_SUPPORT_BRIDGE_METHODS: &[NativeMethod<'static>] = &[
        flightbox_native_method! {
            static fn create_deterministic_encryptor(
                profile_handle: jlong,
                metadata_cbor: [jbyte],
                document_format: jint,
                payload_processing_slice_size: jint,
                offloaded: jboolean,
                seed: jlong,
                start_time: jlong
            ) -> jlong,
            fn = create_deterministic_encryptor_native,
        },
        flightbox_native_method! {
            static fn create_deterministic_flightbox_file_encryptor(
                profile_handle: jlong,
                metadata_cbor: [jbyte],
                document_format: jint,
                payload_processing_slice_size: jint,
                seed: jlong,
                start_time: jlong
            ) -> jlong,
        },
        flightbox_native_method! {
            static fn trigger_panic(encryptor_handle: jlong),
        },
        flightbox_native_method! { static fn live_profile_count() -> jlong, fn = live_profile_count_native, },
        flightbox_native_method! { static fn live_encryptor_count() -> jlong, fn = live_encryptor_count_native, },
        flightbox_native_method! { static fn scratch_buffer_length(encryptor_handle: jlong) -> jint, },
        flightbox_native_method! { static fn scratch_buffer_holds_only_zeros(encryptor_handle: jlong) -> jboolean, },
        flightbox_native_method! { static fn random_call_count(encryptor_handle: jlong) -> jlong, },
        flightbox_native_method! {
            static fn check_metadata_decoding(profile_handle: jlong, metadata_cbor: [jbyte]),
        },
    ];

    /// Register the test-support natives when their class is present, which only test runtimes have.
    pub(super) fn register_test_support_natives(env: &mut Env<'_>) -> jni::errors::Result<()> {
        // `find_class` clears the exception of a missing class
        let Ok(class) = env.find_class(jni_str!("org/witnessangel/flightbox/NativeTestSupportBridge")) else {
            return Ok(());
        };
        register_class_natives(env, &class, NATIVE_TEST_SUPPORT_BRIDGE_METHODS)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_deterministic_encryptor_native<'local>(
        env: &mut Env<'local>,
        _class: JClass<'local>,
        profile_handle: jlong,
        metadata_cbor: JByteArray<'local>,
        document_format: jint,
        payload_processing_slice_size: jint,
        offloaded: jboolean,
        seed: jlong,
        start_time: jlong,
    ) -> EdgeResult<jlong> {
        let (profile, metadata_cbor, options) = creation_arguments(
            env,
            profile_handle,
            &metadata_cbor,
            document_format,
            payload_processing_slice_size,
        )?;
        // Seeds are 64-bit patterns: a negative Java long is the same bits
        let seed = u64::from_ne_bytes(seed.to_ne_bytes());
        let start_time = u64::try_from(start_time).map_err(|_| invalid_argument())?;
        let layout = CryptainerLayout::of_offloaded_flag(offloaded);
        let encryptor =
            create_deterministic_encryptor(profile, metadata_cbor.as_deref(), options, layout, seed, start_time)?;
        Ok(handle_of(encryptor))
    }

    /// `createFlightboxFileEncryptor` with the deterministic generator and clock of
    /// `createDeterministicEncryptor`.
    #[allow(clippy::too_many_arguments)]
    fn create_deterministic_flightbox_file_encryptor<'local>(
        env: &mut Env<'local>,
        _class: JClass<'local>,
        profile_handle: jlong,
        metadata_cbor: JByteArray<'local>,
        document_format: jint,
        payload_processing_slice_size: jint,
        seed: jlong,
        start_time: jlong,
    ) -> EdgeResult<jlong> {
        let (profile, metadata_cbor, options) = creation_arguments(
            env,
            profile_handle,
            &metadata_cbor,
            document_format,
            payload_processing_slice_size,
        )?;
        let seed = u64::from_ne_bytes(seed.to_ne_bytes());
        let start_time = u64::try_from(start_time).map_err(|_| invalid_argument())?;
        let layout = CryptainerLayout::FlightboxFile;
        let encryptor =
            create_deterministic_encryptor(profile, metadata_cbor.as_deref(), options, layout, seed, start_time)?;
        Ok(handle_of(encryptor))
    }

    fn trigger_panic<'local>(
        _env: &mut Env<'local>,
        _class: JClass<'local>,
        encryptor_handle: jlong,
    ) -> EdgeResult<()> {
        Ok(encryptor_of(encryptor_handle)?.panic_while_locked()?)
    }

    fn live_profile_count_native<'local>(_env: &mut Env<'local>, _class: JClass<'local>) -> EdgeResult<jlong> {
        Ok(jlong::try_from(live_profile_count()).unwrap_or(jlong::MAX))
    }

    fn live_encryptor_count_native<'local>(_env: &mut Env<'local>, _class: JClass<'local>) -> EdgeResult<jlong> {
        Ok(jlong::try_from(live_encryptor_count()).unwrap_or(jlong::MAX))
    }

    fn scratch_buffer_length<'local>(
        _env: &mut Env<'local>,
        _class: JClass<'local>,
        encryptor_handle: jlong,
    ) -> EdgeResult<jint> {
        let length = encryptor_of(encryptor_handle)?.scratch_buffer_state()?.length;
        Ok(jint::try_from(length).unwrap_or(jint::MAX))
    }

    fn scratch_buffer_holds_only_zeros<'local>(
        _env: &mut Env<'local>,
        _class: JClass<'local>,
        encryptor_handle: jlong,
    ) -> EdgeResult<jboolean> {
        Ok(encryptor_of(encryptor_handle)?.scratch_buffer_state()?.holds_only_zeros)
    }

    /// The calls to the random generator of a deterministic creation, for the `random_call_count` of the Java test
    /// driver; 0 for an encryptor created with the operating system randomness.
    fn random_call_count<'local>(
        _env: &mut Env<'local>,
        _class: JClass<'local>,
        encryptor_handle: jlong,
    ) -> EdgeResult<jlong> {
        let count = encryptor_of(encryptor_handle)?.random_call_count();
        Ok(jlong::try_from(count).unwrap_or(jlong::MAX))
    }

    /// Decode metadata as a creation would, without creating anything: for the Java host tool, which reports a
    /// decoding failure as invalid metadata, and a refusal by the library at creation as a failed creation, like
    /// the C and Rust tools.
    fn check_metadata_decoding<'local>(
        env: &mut Env<'local>,
        _class: JClass<'local>,
        profile_handle: jlong,
        metadata_cbor: JByteArray<'local>,
    ) -> EdgeResult<()> {
        let profile = profile_of(profile_handle)?;
        let metadata_cbor = array_bytes(env, &metadata_cbor)?;
        crate::binding_core::metadata_decoding::decode_metadata(profile, Some(&metadata_cbor))?;
        Ok(())
    }
}
