// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Host command-line tool: encrypt a file into a cryptainer with a device profile, like `flightbox encrypt` does
//! with a cryptoconf (encryptor specification, section 9), with the arguments, messages and exit statuses of the C
//! tool of the same name. The payload ciphertext is offloaded into `<cryptainer file>.payload` unless `--bundle`
//! is given; the payload file is written first and the cryptainer last, so that a cryptainer never refers to a
//! missing payload, and the files created are deleted on failure; none is created before the profile, the metadata
//! and the options are validated. Both are written to `<output>.tmp-NNN` files, written to the storage device and
//! renamed to their final paths once complete, so that an interrupted run never leaves a partial file there (no
//! signal handler is installed). Without `--force`, the renaming never replaces a file
//! ([`rename_without_replacing`]), and an output appearing during the run is refused and kept. With `--force`,
//! existing output files are only replaced once their new versions are complete, and together: when one of them
//! cannot be replaced, the other one is put back. A cryptainer file and the payload file named after it go together: `--bundle` refuses
//! an existing payload file too, and removes it with `--force`. Output files that are one of the input files are
//! always refused. As in section 3.6 of `docs/flightbox_specifications/flightbox_cli_specification.md`, outputs
//! have the permissions `0644` narrowed by the umask on POSIX systems, and replaced outputs keep exactly the
//! permission bits of the regular files they replace; on Windows, with `--force`, a read-only output (the
//! cryptainer file then the payload file, or the flightbox file, or a leftover temporary flightbox file) is refused
//! before anything is moved or deleted.
//!
//! With `--format flightbox`, the output is a flightbox file (`docs/specifications/flightbox_file_format.md`),
//! which the library writes as it encrypts, into `<flightbox file>~`: created by the first write of the library,
//! flushed to the storage device at each commit it asks for, and renamed to the flightbox file once finished
//! (section 3 of `docs/flightbox_specifications/flightbox_cli_specification.md`). Without `--force`, the renaming
//! never replaces a file ([`rename_without_replacing`]).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::process::ExitCode;

use wa_flightbox::{
    CommittingSink, CryptainerEncryptor, DeviceProfile, DocumentFormat, EncryptorLimits, EncryptorOptions, Error,
    ErrorKind, FinishedCryptainer, OutputSink, PlatformHooks, SinkError, Value, decode_document_from_cbor,
};
use wa_flightbox_host_tools::{
    FileSink, HostPlatformHooks, ToolBackend, build_cryptainer_path, build_flightbox_file_path, build_payload_path,
    build_temporary_file_path, command_line_arguments, create_new_output_file, enabled_document_format_names,
    file_exists, file_is_read_only, files_are_same, get_path_with_nfc_name, move_file_aside,
    open_temporary_output_file, parse_document_format, permissions_of_replaced_file, read_file,
    rename_without_replacing, replace_file, sync_directory_of_file,
};

const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;
const MAXIMUM_CHUNK_SIZE: usize = 1024 * 1024 * 1024;

const EXIT_FAILURE: u8 = 1;
const EXIT_USAGE_ERROR: u8 = 2;

struct CliArguments {
    input_path: String,
    profile_path: String,
    metadata_path: Option<String>,
    /// `None`: the input path
    output_basename: Option<String>,
    /// `Cbor` for a flightbox file
    document_format: DocumentFormat,
    /// `--format flightbox`
    is_flightbox_file: bool,
    is_bundle: bool,
    is_forced: bool,
    chunk_size: usize,
}

enum ParsedCommandLine {
    Arguments(CliArguments),
    Help,
    UsageError,
}

/// The formats of `--format` in this build: the document formats, and `flightbox` with WA-CBOR.
fn enabled_format_names() -> Vec<&'static str> {
    let mut format_names = enabled_document_format_names();
    if DocumentFormat::Cbor.is_enabled() {
        format_names.push("flightbox");
    }
    format_names
}

fn usage() -> String {
    let format_names = enabled_format_names();
    format!(
        "Usage: wa_flightbox_encrypt_file_cli -p PROFILE [options] INPUT_FILE\n\
         \n\
         Encrypt INPUT_FILE (or '-' for stdin) into a cryptainer, with a WA-CBOR device profile.\n\
         \n\
         Options:\n\
         \x20 -p, --profile FILE          device profile (WA-CBOR), required\n\
         \x20 -o, --output-basename NAME  basename of the output files (default: INPUT_FILE); a trailing\n\
         \x20                             .crypt, .crypt.json, .crypt.cbor or .flightbox suffix, in any case, is\n\
         \x20                             stripped\n\
         \x20 -m, --metadata FILE         cryptainer metadata, a WA-CBOR map (default: none)\n\
         \x20 --format json|cbor|flightbox\n\
         \x20                             cryptainer format, also used for its key ciphertexts (default: {});\n\
         \x20                             flightbox writes a single <basename>.flightbox file, in WA-CBOR, through\n\
         \x20                             <basename>.flightbox~, which must not exist either\n\
         \x20 --bundle                    embed the payload ciphertext in the cryptainer (default: offloaded\n\
         \x20                             into <cryptainer file>.payload, which must not exist then either); no\n\
         \x20                             effect with --format flightbox\n\
         \x20 --chunk-size N              bytes read from the input at a time, at most 1 GiB (default: {})\n\
         \x20 --force                     replace existing output files, once the new ones are complete (with\n\
         \x20                             --bundle, an existing payload file is removed)\n\
         \x20 -h, --help                  show this help\n\
         \n\
         Formats of this build:{}\n",
        format_names.first().copied().unwrap_or(""),
        DEFAULT_CHUNK_SIZE,
        format_names.iter().map(|name| format!(" {name}")).collect::<String>(),
    )
}

/// Digits only, from 1 to 1 GiB.
fn parse_chunk_size(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|character| character.is_ascii_digit()) {
        return None;
    }
    let chunk_size = value.parse::<usize>().ok()?;
    (1..=MAXIMUM_CHUNK_SIZE).contains(&chunk_size).then_some(chunk_size)
}

fn parse_command_line(arguments: &[String]) -> ParsedCommandLine {
    let mut input_path = None;
    let mut profile_path = None;
    let mut metadata_path = None;
    let mut output_basename = None;
    let mut document_format = DocumentFormat::BuildDefault;
    let mut is_flightbox_file = false;
    let mut is_bundle = false;
    let mut is_forced = false;
    let mut chunk_size = DEFAULT_CHUNK_SIZE;

    let mut remaining = arguments.iter();
    while let Some(argument) = remaining.next() {
        match argument.as_str() {
            "-h" | "--help" => return ParsedCommandLine::Help,
            "--bundle" => is_bundle = true,
            "--force" => is_forced = true,
            "-p" | "--profile" | "-o" | "--output-basename" | "-m" | "--metadata" | "--format" | "--chunk-size" => {
                let Some(value) = remaining.next() else {
                    eprintln!("Error: option {argument} needs a value");
                    return ParsedCommandLine::UsageError;
                };
                match argument.as_str() {
                    "-p" | "--profile" => profile_path = Some(value.clone()),
                    "-o" | "--output-basename" => output_basename = Some(value.clone()),
                    "-m" | "--metadata" => metadata_path = Some(value.clone()),
                    "--format" if value.eq_ignore_ascii_case("flightbox") => {
                        document_format = DocumentFormat::Cbor;
                        is_flightbox_file = true;
                    }
                    "--format" => match parse_document_format(value) {
                        Some(format) => {
                            document_format = format;
                            is_flightbox_file = false;
                        }
                        None => {
                            eprintln!("Error: unknown format {value} (json, cbor or flightbox)");
                            return ParsedCommandLine::UsageError;
                        }
                    },
                    _ => match parse_chunk_size(value) {
                        Some(size) => chunk_size = size,
                        None => {
                            eprintln!("Error: invalid chunk size {value}");
                            return ParsedCommandLine::UsageError;
                        }
                    },
                }
            }
            option if option.starts_with('-') && option.len() > 1 => {
                eprintln!("Error: unknown option {option}");
                return ParsedCommandLine::UsageError;
            }
            _ if input_path.is_none() => input_path = Some(argument.clone()),
            _ => {
                eprintln!("Error: unexpected argument {argument}");
                return ParsedCommandLine::UsageError;
            }
        }
    }
    let (Some(input_path), Some(profile_path)) = (input_path, profile_path) else {
        eprintln!("Error: an input file and a profile (-p) are required");
        return ParsedCommandLine::UsageError;
    };
    let stdin_use_count = [Some(&input_path), Some(&profile_path), metadata_path.as_ref()]
        .into_iter()
        .flatten()
        .filter(|path| *path == "-")
        .count();
    if stdin_use_count > 1 {
        eprintln!("Error: stdin ('-') can only be one of the input file, the profile and the metadata");
        return ParsedCommandLine::UsageError;
    }
    if input_path == "-" && output_basename.is_none() {
        eprintln!("Error: an output basename (-o) is required when the input is stdin");
        return ParsedCommandLine::UsageError;
    }
    ParsedCommandLine::Arguments(CliArguments {
        input_path,
        profile_path,
        metadata_path,
        output_basename,
        document_format,
        is_flightbox_file,
        is_bundle,
        is_forced,
        chunk_size,
    })
}

fn print_status_error(context: &str, error: &Error, location: Option<&str>) {
    let kind = error.kind();
    let mut message = format!("Error: {context}: {} [{}]", kind.description(), kind.status_name());
    if let Some(location) = location.filter(|location| !location.is_empty()) {
        message.push_str(" at ");
        message.push_str(location);
    }
    eprintln!("{message}");
}

/// An output file. Without `--force` it is created exclusively at its final path; with `--force` it is written to
/// a new temporary file next to it, renamed over the final path only once complete (see `commit_outputs`), so that
/// a failure never loses the existing file. On POSIX systems, it has the permissions `0644` narrowed by the umask,
/// except that the temporary file of an output replacing a regular file has exactly that file's permission bits from
/// its creation on (a symbolic link at the final path is not followed, but replaced).
struct CliOutput {
    final_path: String,
    /// Until renamed to the final path
    temporary_path: Option<String>,
    sink: Option<FileSink>,
    /// The file at the write path was created by this run, and is deleted on failure
    is_created: bool,
}

impl CliOutput {
    fn new(final_path: String) -> Self {
        Self {
            final_path,
            temporary_path: None,
            sink: None,
            is_created: false,
        }
    }

    fn write_path(&self) -> &str {
        self.temporary_path.as_deref().unwrap_or(&self.final_path)
    }

    fn open(&mut self, is_forced: bool) -> bool {
        let Some((file, temporary_path)) = open_temporary_output_file(&self.final_path, is_forced) else {
            eprintln!("Error: cannot create {} (temporary file)", self.final_path);
            eprintln!(
                "  the {}.tmp-NNN files left by interrupted runs can be deleted",
                self.final_path
            );
            return false;
        };
        self.temporary_path = Some(temporary_path);
        self.sink = Some(FileSink::new(file));
        self.is_created = true;
        true
    }

    fn close(&mut self) -> bool {
        self.sink.take().is_none_or(|sink| sink.close().is_ok())
    }

    /// Keep a complete output: move its temporary file to its final path, replacing what is there with `--force`,
    /// never replacing a file without it (section 3.6, step 4, of the command-line specification).
    fn commit(&mut self, is_forced: bool) -> bool {
        if let Some(temporary_path) = self.temporary_path.take() {
            let result = if is_forced {
                replace_file_of_commit(&temporary_path, &self.final_path).map_err(|_| {
                    eprintln!("Error: cannot replace {}", self.final_path);
                })
            } else {
                rename_without_replacing_of_commit(&temporary_path, &self.final_path).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::AlreadyExists {
                        eprintln!(
                            "Error: {} already exists (use --force to overwrite it)",
                            self.final_path
                        );
                    } else {
                        eprintln!("Error: cannot rename {temporary_path} to {}", self.final_path);
                    }
                })
            };
            if result.is_err() {
                self.temporary_path = Some(temporary_path);
                return false;
            }
        }
        // Now at its final path, where it may have replaced an existing file
        self.is_created = false;
        true
    }

    /// Leave the file written by this run where it is, under its temporary name if not committed.
    fn keep(&mut self) {
        self.is_created = false;
    }

    /// Close, and delete if created by this run and not committed.
    fn discard(&mut self) {
        self.sink = None;
        if self.is_created {
            let _ = std::fs::remove_file(self.write_path());
            self.is_created = false;
        }
        self.temporary_path = None;
    }
}

/// Fill `buffer` from the input, short only at its end.
fn read_chunk(input: &mut dyn Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut length = 0;
    while length < buffer.len() {
        match input.read(&mut buffer[length..]) {
            Ok(0) => break,
            Ok(read_count) => length += read_count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(length)
}

/// The payload file as the sink of an encryptor created before the file is, the encryptor validating the metadata
/// and the options: nothing is created for a rejected input. The file is opened once the encryptor exists.
struct PayloadOutputSink<'a, 'b>(&'a RefCell<&'b mut CliOutput>);

impl OutputSink for PayloadOutputSink<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        match self.0.borrow_mut().sink.as_mut() {
            Some(sink) => sink.write(bytes),
            None => Err(SinkError::WriteFailure),
        }
    }
}

/// Step 2 over the whole input, and its end; `None` after an error, already reported. `open_payload_output` is
/// called once the encryptor is known to be created, before anything is written to its sink; it reports its errors.
fn encrypt_payload<S: OutputSink>(
    created_encryptor: wa_flightbox::Result<CryptainerEncryptor<ToolBackend, S>>,
    open_payload_output: impl FnOnce() -> bool,
    input: &mut dyn Read,
    chunk: &mut [u8],
    input_path: &str,
) -> Option<FinishedCryptainer> {
    let mut encryptor = match created_encryptor {
        Ok(encryptor) => encryptor,
        Err(error) => {
            print_status_error("cryptainer creation failed", &error, None);
            return None;
        }
    };
    if !open_payload_output() {
        return None;
    }
    loop {
        let Ok(read_count) = read_chunk(input, chunk) else {
            eprintln!("Error: cannot read the input file {input_path}");
            return None;
        };
        if read_count > 0 {
            if let Err(error) = encryptor.encrypt_chunk(&chunk[..read_count]) {
                print_status_error("payload encryption failed", &error, None);
                return None;
            }
        }
        if read_count < chunk.len() {
            break;
        }
    }
    match encryptor.finalize_cryptainer() {
        Ok(finished) => Some(finished),
        Err(error) => {
            print_status_error("finalization failed", &error, None);
            None
        }
    }
}

/// `replace_file`, for the commit of the outputs, which the unit tests make fail.
fn replace_file_of_commit(source_path: &str, destination_path: &str) -> std::io::Result<()> {
    #[cfg(test)]
    tests::fail_if_injected(&["replace", source_path, destination_path])?;
    replace_file(source_path, destination_path)
}

/// `rename_without_replacing`, for the commit of the outputs without `--force`, which the unit tests make fail.
fn rename_without_replacing_of_commit(source_path: &str, destination_path: &str) -> std::io::Result<()> {
    #[cfg(test)]
    tests::fail_if_injected(&["rename", source_path, destination_path])?;
    rename_without_replacing(source_path, destination_path)
}

/// `std::fs::remove_file`, for the commit of the outputs, which the unit tests make fail.
fn remove_file_of_commit(path: &str) -> std::io::Result<()> {
    #[cfg(test)]
    tests::fail_if_injected(&["remove", path])?;
    std::fs::remove_file(path)
}

/// The input, and a buffer of a chunk; `None` after an error, already reported.
fn open_input(arguments: &CliArguments) -> Option<(Box<dyn Read>, Vec<u8>)> {
    let input: Box<dyn Read> = if arguments.input_path == "-" {
        Box::new(std::io::stdin().lock())
    } else {
        match File::open(&arguments.input_path) {
            Ok(file) => Box::new(file),
            Err(_) => {
                eprintln!("Error: cannot open the input file {}", arguments.input_path);
                return None;
            }
        }
    };
    let mut chunk = Vec::new();
    if chunk.try_reserve_exact(arguments.chunk_size).is_err() {
        eprintln!("Error: out of memory");
        return None;
    }
    chunk.resize(arguments.chunk_size, 0u8);
    Some((input, chunk))
}

/// Move the complete outputs to their final paths, the payload file first and the cryptainer last, without replacing
/// a file unless `--force` is given. With `--force`, what is at the path of the payload file belongs to the
/// cryptainer being replaced, even when the new one is inline: it is moved aside first, put back if an output cannot
/// be moved, and deleted once both are. So a failure leaves the existing files as they were; without `--force`, a
/// payload file renamed before its cryptainer could not be is deleted. If they cannot be put back, nothing is
/// deleted and the paths of the previous and new files are reported. A directory which cannot be synchronized afterwards is reported too, the
/// outputs being kept. Whether it succeeded.
fn commit_outputs(
    arguments: &CliArguments,
    cryptainer_output: &mut CliOutput,
    mut payload_output: Option<&mut CliOutput>,
    payload_path: &str,
) -> bool {
    // Section 3.6, step 3, on Windows: the cryptainer file first, then the payload file (also the one that
    // `--bundle` deletes), before anything is moved
    if arguments.is_forced {
        for path in [cryptainer_output.final_path.as_str(), payload_path] {
            if file_is_read_only(path) {
                eprintln!("Error: cannot replace {path} (read-only file)");
                return false;
            }
        }
    }
    let mut backup_path = None;
    if arguments.is_forced && file_exists(payload_path) {
        let Ok(path) = move_file_aside(payload_path) else {
            eprintln!("Error: cannot replace {payload_path}");
            return false;
        };
        backup_path = Some(path);
    }
    let mut is_payload_committed = false;
    let mut is_committed = true;
    if let Some(payload_output) = payload_output.as_deref_mut() {
        is_payload_committed = payload_output.commit(arguments.is_forced);
        is_committed = is_payload_committed;
    }
    is_committed = is_committed && cryptainer_output.commit(arguments.is_forced);

    if is_committed {
        if let Some(backup_path) = backup_path {
            if remove_file_of_commit(&backup_path).is_err() {
                eprintln!("Warning: cannot delete {backup_path}, the previous version of {payload_path}");
            }
        }
        // The files are synchronized already; their creation, renaming and deletion are with their directory
        if sync_directory_of_file(&cryptainer_output.final_path).is_err() {
            eprintln!(
                "Error: cannot synchronize the directory of {}",
                cryptainer_output.final_path
            );
            return false;
        }
        return true;
    }
    // Back to the existing files: the previous payload file, or none (always without --force)
    let is_restored = match &backup_path {
        Some(backup_path) => replace_file_of_commit(backup_path, payload_path).is_ok(),
        None => !is_payload_committed || remove_file_of_commit(payload_path).is_ok(),
    };
    if !is_restored {
        eprintln!("Error: cannot restore the previous state of {payload_path}; nothing was deleted:");
        if let Some(backup_path) = &backup_path {
            eprintln!("  the previous payload file is {backup_path}");
        }
        if let Some(payload_output) = payload_output {
            eprintln!("  the new payload file is {}", payload_output.write_path());
            payload_output.keep();
        }
        eprintln!("  the new cryptainer file is {}", cryptainer_output.write_path());
        cryptainer_output.keep();
    }
    false
}

/// Run the encryption proper: the payload file first and the cryptainer last (also renamed in that order with
/// `--force`), so that a new cryptainer never refers to a missing payload. `payload_path` is where the payload
/// file of this cryptainer file goes, or would go if it were not inline. Whether it succeeded.
fn encrypt(
    arguments: &CliArguments,
    hooks: &mut dyn PlatformHooks,
    device_profile: &DeviceProfile,
    metadata: Option<&Value>,
    cryptainer_output: &mut CliOutput,
    mut payload_output: Option<&mut CliOutput>,
    payload_path: &str,
) -> bool {
    let Some((mut input, mut chunk)) = open_input(arguments) else {
        return false;
    };
    let options = EncryptorOptions {
        document_format: arguments.document_format,
        ..EncryptorOptions::default()
    };
    let finished = if let Some(payload_output) = payload_output.as_deref_mut() {
        // The encryptor first: no output file is created for metadata or options that it rejects
        let shared_payload_output = RefCell::new(payload_output);
        let created_encryptor = CryptainerEncryptor::<ToolBackend, _>::create_offloaded(
            device_profile,
            metadata,
            &options,
            hooks,
            PayloadOutputSink(&shared_payload_output),
        );
        encrypt_payload(
            created_encryptor,
            || shared_payload_output.borrow_mut().open(arguments.is_forced),
            &mut *input,
            &mut chunk,
            &arguments.input_path,
        )
    } else {
        let created_encryptor =
            CryptainerEncryptor::<ToolBackend>::create_inline(device_profile, metadata, &options, hooks);
        encrypt_payload(
            created_encryptor,
            || true,
            &mut *input,
            &mut chunk,
            &arguments.input_path,
        )
    };
    let Some(finished) = finished else {
        return false;
    };
    if let Some(payload_output) = payload_output.as_deref_mut() {
        if !payload_output.close() {
            eprintln!("Error: cannot write {}", payload_output.write_path());
            return false;
        }
    }

    if !cryptainer_output.open(arguments.is_forced) {
        return false;
    }
    let Some(cryptainer_sink) = cryptainer_output.sink.as_mut() else {
        return false;
    };
    let mut written = finished.write_to(cryptainer_sink);
    if !cryptainer_output.close() && written.is_ok() {
        written = Err(Error::new(ErrorKind::SinkWriteFailure));
    }
    if let Err(error) = written {
        print_status_error("cryptainer writing failed", &error, None);
        return false;
    }
    if !commit_outputs(
        arguments,
        cryptainer_output,
        payload_output.as_deref_mut(),
        payload_path,
    ) {
        return false;
    }
    println!("{}", cryptainer_output.final_path);
    if let Some(payload_output) = payload_output {
        println!("{}", payload_output.final_path);
    }
    true
}

/// Refuse an output path that is one of the input files: with `--force`, that input would be replaced or removed
/// (and the input file read while being replaced). Only an existing output can be such a file.
fn check_output_is_not_an_input(arguments: &CliArguments, output_path: &str) -> bool {
    let inputs = [
        ("input file", Some(&arguments.input_path)),
        ("profile", Some(&arguments.profile_path)),
        ("metadata file", arguments.metadata_path.as_ref()),
    ];
    for (input_name, input_path) in inputs {
        if let Some(input_path) = input_path {
            if input_path != "-" && files_are_same(output_path, input_path) {
                eprintln!("Error: the output file {output_path} is the {input_name}");
                return false;
            }
        }
    }
    true
}

/// Steps 3 and 4 of the order of operations, nothing being generated before: refuse an output which is one of the
/// input files, then, without `--force`, an existing output (for which `exists` tells). Whether they passed.
fn check_outputs(arguments: &CliArguments, output_paths: &[&str], exists: fn(&str) -> bool) -> bool {
    if !output_paths
        .iter()
        .all(|output_path| check_output_is_not_an_input(arguments, output_path))
    {
        return false;
    }
    if !arguments.is_forced {
        if let Some(existing_path) = output_paths.iter().find(|path| exists(path)) {
            eprintln!("Error: {existing_path} already exists (use --force to overwrite it)");
            return false;
        }
    }
    true
}

/// Steps 5 and 6: the device profile and the metadata; `None` after an error, already reported.
fn load_profile_and_metadata(arguments: &CliArguments) -> Option<(DeviceProfile, Option<Value>)> {
    let limits = EncryptorLimits::default();
    let Ok(profile_bytes) = read_file(&arguments.profile_path) else {
        eprintln!("Error: cannot read the profile {}", arguments.profile_path);
        return None;
    };
    let device_profile = match DeviceProfile::load_from_cbor(&profile_bytes, &limits) {
        Ok(device_profile) => device_profile,
        Err(error) => {
            print_status_error("invalid device profile", &error, Some(error.location()));
            return None;
        }
    };
    drop(profile_bytes);
    let mut metadata = None;
    if let Some(metadata_path) = &arguments.metadata_path {
        let Ok(metadata_bytes) = read_file(metadata_path) else {
            eprintln!("Error: cannot read the metadata {metadata_path}");
            return None;
        };
        match decode_document_from_cbor(&metadata_bytes, &limits) {
            Ok(tree) => metadata = Some(tree),
            Err(error) => {
                print_status_error("invalid metadata", &error, None);
                return None;
            }
        }
    }
    Some((device_profile, metadata))
}

/// Everything after the parsing of the command line; whether it succeeded.
fn run(arguments: &CliArguments, cryptainer_output: &mut CliOutput, payload_output: &mut Option<CliOutput>) -> bool {
    let mut hooks = HostPlatformHooks;

    // Output names, refused early (nothing is generated then) when existing, or when one of the input files. The
    // payload file too when the cryptainer is inline: a file there would pass for the payload of the cryptainer,
    // so it is refused, or removed with `--force`
    let payload_path = build_payload_path(&cryptainer_output.final_path);
    if !check_outputs(
        arguments,
        &[cryptainer_output.final_path.as_str(), payload_path.as_str()],
        file_exists,
    ) {
        return false;
    }
    let Some((device_profile, metadata)) = load_profile_and_metadata(arguments) else {
        return false;
    };

    encrypt(
        arguments,
        &mut hooks,
        &device_profile,
        metadata.as_ref(),
        cryptainer_output,
        payload_output.as_mut(),
        &payload_path,
    )
}

/// Whether anything is at this path, a symbolic link being that thing (dangling or not).
fn path_is_taken(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The output of `--format flightbox`: the destination of the library, written under the temporary name of the
/// flightbox file, and renamed to it once finished (section 3.4 of the command-line specification).
struct FlightboxFileOutput {
    final_path: String,
    temporary_path: String,
    is_forced: bool,
    /// From the first write of the library on
    writer: Option<BufWriter<File>>,
    /// The temporary file was created by this run, and is deleted on failure
    is_created: bool,
    /// A read-only leftover temporary file was refused, which the error printed already says; shared, to be read
    /// while the encryptor holds the output
    is_refused: std::rc::Rc<std::cell::Cell<bool>>,
}

impl FlightboxFileOutput {
    fn new(final_path: String, is_forced: bool) -> Self {
        Self {
            temporary_path: build_temporary_file_path(&final_path),
            final_path,
            is_forced,
            writer: None,
            is_created: false,
            is_refused: std::rc::Rc::default(),
        }
    }

    /// Create the temporary file, exclusively: with `--force`, a leftover one is deleted first (a symbolic link
    /// itself, not its target), unless it is read-only (Windows: section 3.6, step 3, of the command-line
    /// specification), which is reported and kept, `is_refused` telling it. On POSIX systems, it has the permissions `0644` narrowed by the umask, except that,
    /// with `--force`, it gets exactly the permission bits of the regular file it replaces from its creation on, so
    /// that a private recording is never readable by others (section 3.6, step 2, of the command-line
    /// specification); a symbolic link at the final path is not followed.
    fn create(&mut self) -> std::io::Result<()> {
        if self.is_forced && path_is_taken(&self.temporary_path) {
            if file_is_read_only(&self.temporary_path) {
                eprintln!("Error: cannot replace {} (read-only file)", self.temporary_path);
                self.is_refused.set(true);
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            std::fs::remove_file(&self.temporary_path)?;
        }
        let replaced_permissions = if self.is_forced {
            permissions_of_replaced_file(&self.final_path)
        } else {
            None
        };
        // Exactly these bits, which the umask may have narrowed, before anything is written
        let file = create_new_output_file(&self.temporary_path, replaced_permissions)?;
        self.is_created = true;
        self.writer = Some(BufWriter::new(file));
        Ok(())
    }

    /// Flush what is buffered and the file to its storage device, keeping it open.
    fn flush(&mut self) -> std::io::Result<()> {
        let writer = self.writer.as_mut().ok_or(std::io::ErrorKind::NotFound)?;
        writer.flush()?;
        writer.get_ref().sync_all()
    }

    /// Step 10: flush and close the temporary file; whether it succeeded.
    fn close(&mut self) -> bool {
        let is_flushed = self.flush().is_ok();
        self.writer = None;
        is_flushed
    }

    /// Step 11: rename the closed temporary file to the flightbox file, replacing it only with `--force`; whether
    /// it succeeded, the error being reported.
    fn rename(&mut self) -> bool {
        let (temporary_path, final_path) = (self.temporary_path.as_str(), self.final_path.as_str());
        if self.is_forced {
            // Section 3.6, step 3, on Windows (step 2 was applied by the creation)
            if file_is_read_only(final_path) {
                eprintln!("Error: cannot replace {final_path} (read-only file)");
                return false;
            }
            if replace_file(temporary_path, final_path).is_err() {
                eprintln!("Error: cannot replace {final_path}");
                return false;
            }
        } else {
            match rename_without_replacing(temporary_path, final_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    eprintln!("Error: {final_path} already exists (use --force to overwrite it)");
                    return false;
                }
                Err(_) => {
                    eprintln!("Error: cannot rename {temporary_path} to {final_path}");
                    return false;
                }
            }
        }
        // Now the flightbox file
        self.is_created = false;
        true
    }

    /// Close, and delete the temporary file if created by this run and not renamed.
    fn discard(&mut self) {
        self.writer = None;
        if self.is_created {
            let _ = std::fs::remove_file(&self.temporary_path);
            self.is_created = false;
        }
    }
}

impl OutputSink for FlightboxFileOutput {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        if self.writer.is_none() {
            self.create().map_err(|_| SinkError::WriteFailure)?;
        }
        let writer = self.writer.as_mut().ok_or(SinkError::WriteFailure)?;
        writer.write_all(bytes).map_err(|_| SinkError::WriteFailure)
    }
}

impl CommittingSink for FlightboxFileOutput {
    fn commit(&mut self) -> Result<(), SinkError> {
        self.flush().map_err(|_| SinkError::WriteFailure)
    }
}

/// Everything after the parsing of the command line, with `--format flightbox`; whether it succeeded.
fn run_flightbox_file(arguments: &CliArguments, output: &mut FlightboxFileOutput) -> bool {
    let mut hooks = HostPlatformHooks;
    let output_paths = [output.final_path.as_str(), output.temporary_path.as_str()];
    if !check_outputs(arguments, &output_paths, path_is_taken) {
        return false;
    }
    let Some((device_profile, metadata)) = load_profile_and_metadata(arguments) else {
        return false;
    };
    let Some((mut input, mut chunk)) = open_input(arguments) else {
        return false;
    };
    let options = EncryptorOptions {
        document_format: DocumentFormat::Cbor,
        ..EncryptorOptions::default()
    };
    let is_output_refused = std::rc::Rc::clone(&output.is_refused);
    let created_encryptor = CryptainerEncryptor::<ToolBackend, _>::create_flightbox_file(
        &device_profile,
        metadata.as_ref(),
        &options,
        &mut hooks,
        &mut *output,
    );
    // A read-only leftover temporary file, refused at the first write of the library, is reported already
    if created_encryptor.is_err() && is_output_refused.get() {
        return false;
    }
    if encrypt_payload(
        created_encryptor,
        || true,
        &mut *input,
        &mut chunk,
        &arguments.input_path,
    )
    .is_none()
    {
        return false;
    }
    if !output.close() {
        eprintln!("Error: cannot write {}", output.temporary_path);
        return false;
    }
    if !output.rename() {
        return false;
    }
    // The renaming is with the directory
    if sync_directory_of_file(&output.final_path).is_err() {
        eprintln!("Error: cannot synchronize the directory of {}", output.final_path);
        return false;
    }
    println!("{}", output.final_path);
    true
}

fn main() -> ExitCode {
    let Some(command_line) = command_line_arguments() else {
        eprintln!("Error: the arguments are not valid Unicode");
        eprint!("{}", usage());
        return ExitCode::from(EXIT_USAGE_ERROR);
    };
    let arguments = match parse_command_line(&command_line) {
        ParsedCommandLine::Arguments(arguments) => arguments,
        ParsedCommandLine::Help => {
            print!("{}", usage());
            return ExitCode::SUCCESS;
        }
        ParsedCommandLine::UsageError => {
            eprint!("{}", usage());
            return ExitCode::from(EXIT_USAGE_ERROR);
        }
    };
    if !arguments.document_format.is_enabled() {
        let name = if arguments.is_flightbox_file {
            "flightbox"
        } else if arguments.document_format == DocumentFormat::Cbor {
            "cbor"
        } else {
            "json"
        };
        eprintln!("Error: this build does not support the {name} format");
        return ExitCode::from(EXIT_FAILURE);
    }
    // The name of the outputs in Unicode NFC, before the suffix handling; directories and inputs are used as given
    let basename = get_path_with_nfc_name(arguments.output_basename.as_deref().unwrap_or(&arguments.input_path));
    let is_successful = if arguments.is_flightbox_file {
        let Some(flightbox_file_path) = build_flightbox_file_path(&basename) else {
            eprintln!("Error: invalid output basename");
            return ExitCode::from(EXIT_FAILURE);
        };
        let mut output = FlightboxFileOutput::new(flightbox_file_path, arguments.is_forced);
        let is_successful = run_flightbox_file(&arguments, &mut output);
        // On failure, delete the temporary file if this run created it
        output.discard();
        is_successful
    } else {
        let Some(cryptainer_path) = build_cryptainer_path(&basename, arguments.document_format) else {
            eprintln!("Error: invalid output basename");
            return ExitCode::from(EXIT_FAILURE);
        };
        let mut payload_output = (!arguments.is_bundle).then(|| CliOutput::new(build_payload_path(&cryptainer_path)));
        let mut cryptainer_output = CliOutput::new(cryptainer_path);

        let is_successful = run(&arguments, &mut cryptainer_output, &mut payload_output);
        // On failure, delete what this run created and did not move to a final path, cryptainer first
        cryptainer_output.discard();
        if let Some(payload_output) = payload_output.as_mut() {
            payload_output.discard();
        }
        is_successful
    };
    if is_successful {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    thread_local! {
        /// The file operations which fail: "replace SOURCE DESTINATION", "rename SOURCE DESTINATION" (without
        /// --force) or "remove FILE", by file names
        static FAILING_OPERATIONS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// Fail when the operation (its name, then its paths) is one of `FAILING_OPERATIONS`.
    pub(super) fn fail_if_injected(operation_and_paths: &[&str]) -> std::io::Result<()> {
        let mut operation = operation_and_paths[0].to_owned();
        for path in &operation_and_paths[1..] {
            operation.push(' ');
            operation.push_str(&Path::new(path).file_name().unwrap().to_string_lossy());
        }
        if FAILING_OPERATIONS.with_borrow(|operations| operations.contains(&operation)) {
            return Err(std::io::Error::other("injected failure"));
        }
        Ok(())
    }

    /// A new empty directory, with a previous cryptainer file: (its path, the cryptainer path, the payload path).
    fn prepare_directory(name: &str) -> (String, String, String) {
        let directory = std::env::temp_dir().join(format!("wa_flightbox_cli_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let directory = directory.to_str().unwrap().to_owned();
        let cryptainer_path = format!("{directory}/out.crypt.json");
        std::fs::write(&cryptainer_path, b"previous cryptainer").unwrap();
        let payload_path = build_payload_path(&cryptainer_path);
        (directory, cryptainer_path, payload_path)
    }

    /// A complete output of a forced run, in its temporary file.
    fn write_forced_output(final_path: &str, content: &[u8]) -> CliOutput {
        let mut output = CliOutput::new(final_path.to_owned());
        assert!(output.open(true));
        output.sink.as_mut().unwrap().write(content).unwrap();
        assert!(output.close());
        output
    }

    /// A complete output of a run without `--force`, in its temporary file.
    fn write_new_output(final_path: &str, content: &[u8]) -> CliOutput {
        let mut output = CliOutput::new(final_path.to_owned());
        assert!(output.open(false));
        output.sink.as_mut().unwrap().write(content).unwrap();
        assert!(output.close());
        output
    }

    /// Commit both outputs of a forced run with some failing file operations, then discard them as `main` does
    /// after a failure: whether the commit succeeded.
    fn commit_with_failures(
        cryptainer_output: &mut CliOutput,
        payload_output: &mut CliOutput,
        failing_operations: &[&str],
    ) -> bool {
        commit_with_failures_in_mode(cryptainer_output, payload_output, failing_operations, true)
    }

    /// The same, with or without `--force`.
    fn commit_with_failures_in_mode(
        cryptainer_output: &mut CliOutput,
        payload_output: &mut CliOutput,
        failing_operations: &[&str],
        is_forced: bool,
    ) -> bool {
        let arguments = CliArguments {
            input_path: "input.bin".to_owned(),
            profile_path: "profile.cbor".to_owned(),
            metadata_path: None,
            output_basename: None,
            document_format: DocumentFormat::BuildDefault,
            is_flightbox_file: false,
            is_bundle: false,
            is_forced,
            chunk_size: DEFAULT_CHUNK_SIZE,
        };
        let payload_path = payload_output.final_path.clone();
        FAILING_OPERATIONS.set(
            failing_operations
                .iter()
                .map(|operation| (*operation).to_owned())
                .collect(),
        );
        let is_committed = commit_outputs(&arguments, cryptainer_output, Some(&mut *payload_output), &payload_path);
        FAILING_OPERATIONS.set(Vec::new());
        cryptainer_output.discard();
        payload_output.discard();
        is_committed
    }

    fn list_files(directory: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn read(directory: &str, name: &str) -> Vec<u8> {
        std::fs::read(format!("{directory}/{name}")).unwrap()
    }

    #[test]
    fn a_failed_commit_puts_the_previous_payload_file_back() {
        let (directory, cryptainer_path, payload_path) = prepare_directory("rollback_restored");
        std::fs::write(&payload_path, b"previous payload").unwrap();
        let mut payload_output = write_forced_output(&payload_path, b"new payload");
        let mut cryptainer_output = write_forced_output(&cryptainer_path, b"new cryptainer");
        assert!(!commit_with_failures(
            &mut cryptainer_output,
            &mut payload_output,
            &["replace out.crypt.json.tmp-000 out.crypt.json"],
        ));
        assert_eq!(list_files(&directory), ["out.crypt.json", "out.crypt.json.payload"]);
        assert_eq!(read(&directory, "out.crypt.json"), b"previous cryptainer");
        assert_eq!(read(&directory, "out.crypt.json.payload"), b"previous payload");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Without `--force`, a cryptainer that cannot be renamed leaves no file: the payload file renamed before it is
    /// deleted, and the temporary cryptainer file by the discarding.
    #[test]
    fn a_failed_commit_without_force_leaves_no_file() {
        let (directory, cryptainer_path, payload_path) = prepare_directory("unforced_rollback");
        std::fs::remove_file(&cryptainer_path).unwrap();
        let mut payload_output = write_new_output(&payload_path, b"new payload");
        let mut cryptainer_output = write_new_output(&cryptainer_path, b"new cryptainer");
        assert_eq!(
            list_files(&directory),
            ["out.crypt.json.payload.tmp-000", "out.crypt.json.tmp-000"]
        );
        assert!(!commit_with_failures_in_mode(
            &mut cryptainer_output,
            &mut payload_output,
            &["rename out.crypt.json.tmp-000 out.crypt.json"],
            false,
        ));
        assert_eq!(list_files(&directory), Vec::<String>::new());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Without `--force`, when the renamed payload file cannot be deleted either, nothing is deleted, and the files
    /// are named.
    #[test]
    fn a_failed_commit_without_force_that_cannot_delete_the_payload_file_deletes_nothing() {
        let (directory, cryptainer_path, payload_path) = prepare_directory("unforced_undeleted");
        std::fs::remove_file(&cryptainer_path).unwrap();
        let mut payload_output = write_new_output(&payload_path, b"new payload");
        let mut cryptainer_output = write_new_output(&cryptainer_path, b"new cryptainer");
        assert!(!commit_with_failures_in_mode(
            &mut cryptainer_output,
            &mut payload_output,
            &[
                "rename out.crypt.json.tmp-000 out.crypt.json",
                "remove out.crypt.json.payload"
            ],
            false,
        ));
        assert_eq!(
            list_files(&directory),
            ["out.crypt.json.payload", "out.crypt.json.tmp-000"]
        );
        assert_eq!(read(&directory, "out.crypt.json.payload"), b"new payload");
        assert_eq!(read(&directory, "out.crypt.json.tmp-000"), b"new cryptainer");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Without `--force`, a cryptainer file that appeared during the run is kept: "already exists", and the payload
    /// file renamed before it is deleted.
    #[test]
    fn a_commit_without_force_keeps_a_file_that_appeared() {
        let (directory, cryptainer_path, payload_path) = prepare_directory("unforced_appeared");
        std::fs::remove_file(&cryptainer_path).unwrap();
        let mut payload_output = write_new_output(&payload_path, b"new payload");
        let mut cryptainer_output = write_new_output(&cryptainer_path, b"new cryptainer");
        std::fs::write(&cryptainer_path, b"other").unwrap();
        assert!(!commit_with_failures_in_mode(
            &mut cryptainer_output,
            &mut payload_output,
            &[],
            false
        ));
        assert_eq!(list_files(&directory), ["out.crypt.json"]);
        assert_eq!(read(&directory, "out.crypt.json"), b"other");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Section 3.6, step 3: a read-only previous payload file is refused before anything is moved aside.
    #[cfg(windows)]
    #[test]
    fn a_read_only_previous_payload_file_is_refused_before_anything_moves() {
        let (directory, cryptainer_path, payload_path) = prepare_directory("read_only_payload");
        std::fs::write(&payload_path, b"previous payload").unwrap();
        let set_read_only = |is_read_only: bool| {
            let mut permissions = std::fs::metadata(&payload_path).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(is_read_only);
            std::fs::set_permissions(&payload_path, permissions).unwrap();
        };
        set_read_only(true);
        let mut payload_output = write_forced_output(&payload_path, b"new payload");
        let mut cryptainer_output = write_forced_output(&cryptainer_path, b"new cryptainer");
        assert!(!commit_with_failures(&mut cryptainer_output, &mut payload_output, &[]));
        // No out.crypt.json.payload.old-000, and the temporary files are deleted by the discarding
        assert_eq!(list_files(&directory), ["out.crypt.json", "out.crypt.json.payload"]);
        assert_eq!(read(&directory, "out.crypt.json"), b"previous cryptainer");
        assert_eq!(read(&directory, "out.crypt.json.payload"), b"previous payload");
        set_read_only(false);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_rollback_that_cannot_put_the_previous_payload_file_back_deletes_nothing() {
        let (directory, cryptainer_path, payload_path) = prepare_directory("rollback_unrestored");
        std::fs::write(&payload_path, b"previous payload").unwrap();
        let mut payload_output = write_forced_output(&payload_path, b"new payload");
        let mut cryptainer_output = write_forced_output(&cryptainer_path, b"new cryptainer");
        assert!(!commit_with_failures(
            &mut cryptainer_output,
            &mut payload_output,
            &[
                "replace out.crypt.json.tmp-000 out.crypt.json",
                "replace out.crypt.json.payload.old-000 out.crypt.json.payload",
            ],
        ));
        assert_eq!(
            list_files(&directory),
            [
                "out.crypt.json",
                "out.crypt.json.payload",
                "out.crypt.json.payload.old-000",
                "out.crypt.json.tmp-000"
            ]
        );
        assert_eq!(read(&directory, "out.crypt.json"), b"previous cryptainer");
        assert_eq!(read(&directory, "out.crypt.json.payload.old-000"), b"previous payload");
        assert_eq!(read(&directory, "out.crypt.json.payload"), b"new payload");
        assert_eq!(read(&directory, "out.crypt.json.tmp-000"), b"new cryptainer");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_rollback_that_cannot_delete_the_new_payload_file_deletes_nothing() {
        let (directory, cryptainer_path, payload_path) = prepare_directory("rollback_undeleted");
        let mut payload_output = write_forced_output(&payload_path, b"new payload");
        let mut cryptainer_output = write_forced_output(&cryptainer_path, b"new cryptainer");
        assert!(!commit_with_failures(
            &mut cryptainer_output,
            &mut payload_output,
            &[
                "replace out.crypt.json.tmp-000 out.crypt.json",
                "remove out.crypt.json.payload"
            ],
        ));
        assert_eq!(
            list_files(&directory),
            ["out.crypt.json", "out.crypt.json.payload", "out.crypt.json.tmp-000"]
        );
        assert_eq!(read(&directory, "out.crypt.json"), b"previous cryptainer");
        assert_eq!(read(&directory, "out.crypt.json.payload"), b"new payload");
        assert_eq!(read(&directory, "out.crypt.json.tmp-000"), b"new cryptainer");
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
