// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Host side of the Witness Angel flightbox encryptor: platform hooks over the operating system, and what the two
//! tools of this crate share. The tools take the arguments, write the outputs and return the exit statuses of the
//! C tools of `ports/reimplementations/c-language/tools`, so that the same interoperability tests drive both:
//!
//! - `wa_flightbox_encrypt_file_cli` encrypts a file into a cryptainer with a device profile;
//! - `wa_flightbox_test_driver` runs one library function per subcommand, and prints a JSON object. It encrypts
//!   with a predictable generator by default, so it is only built with the `test-driver` feature, which is off by
//!   default: `cargo build -p wa_flightbox_host_tools --features test-driver` gives both tools.
//!
//! The crypto backend is chosen by a cargo feature, `backend-rustcrypto` (default) or `backend-wolfcrypt`, and
//! the document formats by `extended-json` and `wa-cbor` (both default).

#![forbid(unsafe_code)]

#[cfg(all(feature = "backend-rustcrypto", feature = "backend-wolfcrypt"))]
compile_error!(
    "wa_flightbox_host_tools: the features backend-rustcrypto and backend-wolfcrypt are exclusive \
     (use --no-default-features to choose backend-wolfcrypt)"
);
#[cfg(not(any(feature = "backend-rustcrypto", feature = "backend-wolfcrypt")))]
compile_error!("wa_flightbox_host_tools: enable one crypto backend feature, backend-rustcrypto or backend-wolfcrypt");
#[cfg(not(any(feature = "extended-json", feature = "wa-cbor")))]
compile_error!("wa_flightbox_host_tools: enable at least one document format feature, extended-json or wa-cbor");

/// The examples of the workspace README, compiled and run as documentation tests.
#[cfg(all(doctest, feature = "backend-rustcrypto"))]
#[doc = include_str!("../../README.md")]
pub struct ReadmeDoctests;

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use unicode_normalization::UnicodeNormalization;
use wa_flightbox::{
    DocumentFormat, FLIGHTBOX_FILE_SUFFIX, OFFLOADED_PAYLOAD_SUFFIX, OutputSink, PlatformHooks, RandomFailure,
    SinkError, TEMPORARY_FILE_SUFFIX,
};

/// The crypto backend of this build.
#[cfg(feature = "backend-rustcrypto")]
pub use wa_flightbox_backend_rustcrypto::RustCryptoBackend as ToolBackend;
/// The crypto backend of this build.
#[cfg(all(feature = "backend-wolfcrypt", not(feature = "backend-rustcrypto")))]
pub use wa_flightbox_backend_wolfcrypt::WolfCryptBackend as ToolBackend;

/// Platform hooks of a host: the random generator of the operating system, and the system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostPlatformHooks;

impl PlatformHooks for HostPlatformHooks {
    fn fill_random(&mut self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        getrandom::fill(buffer).map_err(|_| RandomFailure)
    }

    fn unix_time_in_ten_thousandths_of_second(&mut self) -> Option<u64> {
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        since_epoch
            .as_secs()
            .checked_mul(10_000)?
            .checked_add(u64::from(since_epoch.subsec_nanos() / 100_000))
    }
}

/// The whole content of a file, or of the standard input for `-`.
pub fn read_file(path: &str) -> std::io::Result<Vec<u8>> {
    if path == "-" {
        let mut content = Vec::new();
        std::io::stdin().lock().read_to_end(&mut content)?;
        Ok(content)
    } else {
        std::fs::read(path)
    }
}

/// Whether something exists at this path (symbolic links being followed).
pub fn file_exists(path: &str) -> bool {
    std::fs::metadata(path).is_ok()
}

/// Whether both paths lead to the same existing file, under any name (relative paths, links): the device and inode
/// numbers of the files, as the C and Go tools compare them. Neither file is opened, so an unreadable file is
/// recognised, and a FIFO does not block.
#[cfg(unix)]
pub fn files_are_same(path_a: &str, path_b: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(path_a), std::fs::metadata(path_b)) {
        (Ok(metadata_a), Ok(metadata_b)) => {
            (metadata_a.dev(), metadata_a.ino()) == (metadata_b.dev(), metadata_b.ino())
        }
        _ => false,
    }
}

/// Whether both paths lead to the same existing file, under any name (relative paths, links): the volume serial
/// numbers and file indexes, through the `same_file` crate (the standard library does not give them on stable
/// Rust), which opens both paths for reading, so an output that cannot be read is never recognised as an input.
#[cfg(not(any(unix, target_os = "wasi")))]
pub fn files_are_same(path_a: &str, path_b: &str) -> bool {
    same_file::is_same_file(path_a, path_b).unwrap_or(false)
}

/// Whether both paths lead to the same existing file. WASI preview 1 has no stable device and inode numbers in the
/// standard library (`std::os::wasi::fs::MetadataExt` is unstable on Rust 1.96.1), so the paths are compared
/// lexically, made absolute and normalized: links, and spellings that differ otherwise, are not detected
/// (add-typescript-flightbox-wasm-bindings, design D11).
#[cfg(target_os = "wasi")]
pub fn files_are_same(path_a: &str, path_b: &str) -> bool {
    file_exists(path_a) && file_exists(path_b) && lexically_normalized(path_a) == lexically_normalized(path_b)
}

/// The path made absolute against the current directory, with its `.` and `..` components resolved lexically.
#[cfg(target_os = "wasi")]
fn lexically_normalized(path: &str) -> Option<std::path::PathBuf> {
    use std::path::{Component, PathBuf};
    let path = std::path::Path::new(path);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Some(normalized)
}

/// The permissions of the outputs of the tools on POSIX systems, narrowed by the umask, unless they replace a
/// regular file (section 3.6, step 2, of `docs/flightbox_specifications/flightbox_cli_specification.md`), as
/// `WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS` of the C tools.
pub const DEFAULT_OUTPUT_PERMISSIONS: u32 = 0o644;

/// The permission bits (`0o777` at most) of the regular file at `path`, which an output replacing it gets: `None`
/// for a missing path, a directory or any other kind of file, and for a symbolic link, which is not followed (its
/// target is not what is replaced), like `lstat()` in the C tools. Always `None` off Unix (on Windows and WASI, no
/// permission bits are kept).
pub fn permissions_of_replaced_file(path: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .ok()
            .filter(std::fs::Metadata::is_file)
            .map(|metadata| metadata.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Create an output file exclusively (nothing may exist at `path`, not even a dangling symbolic link): an existing
/// name gives [`std::io::ErrorKind::AlreadyExists`], except a directory on Windows, which gives
/// [`std::io::ErrorKind::PermissionDenied`] like an unwritable directory, which the search for free `.tmp-NNN` and
/// `.old-NNN` names tells apart by reading the metadata of the name. On Unix, it has the permissions
/// [`DEFAULT_OUTPUT_PERMISSIONS`] narrowed by the umask, or, with `replaced_permissions` (from
/// [`permissions_of_replaced_file`]), exactly these bits, set before anything is written, whatever the umask, so
/// that a private file is never readable by others; if they cannot be set, the file is deleted and the error is
/// returned (as after a failed `fchmod()` in the C tools). Elsewhere, `replaced_permissions` is ignored.
pub fn create_new_output_file(path: &str, replaced_permissions: Option<u32>) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, replaced_permissions.unwrap_or(DEFAULT_OUTPUT_PERMISSIONS));
    let file = options.open(path)?;
    #[cfg(unix)]
    if let Some(permissions) = replaced_permissions {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = file.set_permissions(std::fs::Permissions::from_mode(permissions)) {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(error);
        }
    }
    #[cfg(not(unix))]
    let _ = replaced_permissions;
    Ok(file)
}

/// Whether the file at `path` has the read-only attribute of Windows and is not a directory, a symbolic link being
/// that link itself, like `wa_tool_file_is_read_only()` of the C tools: such a file cannot be replaced by a
/// renaming, which the tools check before moving anything (section 3.6, step 3, of the command-line
/// specification). Always `false` elsewhere, where replacing a file only depends on the permissions of its
/// directory (and WASI has no such attribute).
pub fn file_is_read_only(path: &str) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
        std::fs::symlink_metadata(path).is_ok_and(|metadata| {
            let attributes = metadata.file_attributes();
            attributes & FILE_ATTRIBUTE_READONLY != 0 && attributes & FILE_ATTRIBUTE_DIRECTORY == 0
        })
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Create an output file: only if nothing exists at this path, unless `force` is set (the file is then truncated).
/// A new file has the permissions [`DEFAULT_OUTPUT_PERMISSIONS`] narrowed by the umask on Unix; a truncated one
/// keeps its own.
pub fn open_output_file(path: &str, force: bool) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, DEFAULT_OUTPUT_PERMISSIONS);
    options.open(path)
}

/// Create a new file next to `final_path`, named after it with `label` and the first number whose creation does
/// not fail because the name exists, whatever it names (a symbolic link to nothing or a directory included, which
/// is left as it is), with [`create_new_output_file`] and these permissions: the file and its path. Any other error
/// of the creation stops the search (a directory which is not writable).
fn open_new_sibling_file(final_path: &str, label: &str, permissions: Option<u32>) -> Option<(File, String)> {
    for attempt in 0..1000u32 {
        let sibling_path = format!("{final_path}.{label}-{attempt:03}");
        match create_new_output_file(&sibling_path, permissions) {
            Ok(file) => return Some((file, sibling_path)),
            Err(error) if sibling_name_is_taken(&sibling_path, &error) => {}
            // Not a name clash: the directory is not writable
            Err(_) => return None,
        }
    }
    None
}

/// Whether the exclusive creation of `path` failed with `error` because the name exists. On Windows, a creation
/// over a directory, or over a file pending deletion, fails with access denied (`PermissionDenied`), as in a
/// directory where files cannot be created: the name is then taken if its metadata can be read, a symbolic link
/// not being followed (section 3.6, step 1, of the command-line specification; the rule of the C tool).
fn sibling_name_is_taken(path: &str, error: &std::io::Error) -> bool {
    match error.kind() {
        std::io::ErrorKind::AlreadyExists => true,
        std::io::ErrorKind::PermissionDenied if cfg!(windows) => std::fs::symlink_metadata(path).is_ok(),
        _ => false,
    }
}

/// Create a new file next to `final_path`, named `<final_path>.tmp-NNN`, to be renamed to it once complete: the
/// file and its path. On Unix, it has the default permissions (see [`create_new_output_file`]), except that with
/// `is_forced`, it has exactly the permission bits of the regular file at `final_path` from its creation on (see
/// [`permissions_of_replaced_file`]). Without `is_forced`, nothing is replaced: a file appearing at `final_path` is
/// refused by [`rename_without_replacing`].
pub fn open_temporary_output_file(final_path: &str, is_forced: bool) -> Option<(File, String)> {
    let permissions = if is_forced {
        permissions_of_replaced_file(final_path)
    } else {
        None
    };
    open_new_sibling_file(final_path, "tmp", permissions)
}

/// How long a replacing renaming refused with access denied is retried on Windows, from the first attempt.
#[cfg(windows)]
const REPLACEMENT_RETRY_DURATION: std::time::Duration = std::time::Duration::from_secs(3);
/// The pause between two attempts of a replacing renaming on Windows.
#[cfg(windows)]
const REPLACEMENT_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);

/// Move a complete file to its final path, replacing what is there. The renaming is made durable by
/// [`sync_directory_of_file`] on Unix.
///
/// On Windows, this is the standard library's renaming, without the write-through flag of `MoveFileExW` that the C
/// and Go tools pass (this crate has no unsafe code, nor a Windows API dependency): NTFS journals the renaming, but
/// may not have written it when the tool exits. A renaming refused with access denied
/// ([`std::io::ErrorKind::PermissionDenied`]) is retried every 10 ms for 3 s from the first attempt, then its last
/// error is returned: the system can hold a file just written or read for a moment (an antivirus, the indexer),
/// which makes the standard library's renaming fail where `MoveFileExW` succeeds, and read-only outputs are refused
/// before anything is moved ([`file_is_read_only`]), so the error then means such a hold, or a file kept open by
/// another process without sharing for deletion, which makes the run fail 3 s later. Other errors are returned at
/// once.
pub fn replace_file(source_path: &str, destination_path: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let start = std::time::Instant::now();
        loop {
            match std::fs::rename(source_path, destination_path) {
                Err(error)
                    if error.kind() == std::io::ErrorKind::PermissionDenied
                        && start.elapsed() < REPLACEMENT_RETRY_DURATION =>
                {
                    std::thread::sleep(REPLACEMENT_RETRY_PAUSE);
                }
                result => return result,
            }
        }
    }
    #[cfg(not(windows))]
    std::fs::rename(source_path, destination_path)
}

/// Move a complete file to its final path, never replacing what is there, a symbolic link to nothing included:
/// [`std::io::ErrorKind::AlreadyExists`] then, both paths being left as they are (section 3.6, step 4, of the
/// command-line specification). This crate has no unsafe code, so it is a hard link followed by the deletion of the
/// source; where hard links fail for another reason (a file system without them), a check that nothing exists at
/// the destination followed by a renaming, which leaves a race. Any other error is returned as it is, the source
/// being left in place.
pub fn rename_without_replacing(source_path: &str, destination_path: &str) -> std::io::Result<()> {
    match std::fs::hard_link(source_path, destination_path) {
        Ok(()) => {
            if let Err(error) = std::fs::remove_file(source_path) {
                // Back to the state before the renaming
                let _ = std::fs::remove_file(destination_path);
                return Err(error);
            }
            Ok(())
        }
        Err(error)
            if error.kind() == std::io::ErrorKind::AlreadyExists
                || std::fs::symlink_metadata(destination_path).is_ok() =>
        {
            Err(std::io::ErrorKind::AlreadyExists.into())
        }
        // No hard links here: checked above, then renamed
        Err(_) => std::fs::rename(source_path, destination_path),
    }
}

/// Have the operating system write the directory holding `path` to its storage device, so that the creations,
/// renamings and deletions of files made in it before survive a power loss (the files themselves are synchronized
/// by [`FileSink::close`]). On Unix, a directory which cannot be opened for lack of permission (`EACCES`, `EPERM`,
/// such as a `0300` drop box), or whose file system cannot synchronize directories (`EINVAL`), has nothing to do.
/// Elsewhere, nothing is done: there is no directory to synchronize on Windows (see [`replace_file`]).
pub fn sync_directory_of_file(path: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let directory_path = std::path::Path::new(path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let directory = match File::open(directory_path) {
            Ok(directory) => directory,
            // A directory which cannot be read cannot be synchronized by this process either
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
            Err(error) => return Err(error),
        };
        match directory.sync_all() {
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
            result => result,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Move the file at `path` to a new name next to it (`path.old-NNN`), leaving nothing at `path`: the new path, to
/// be given to [`replace_file`] to put the file back.
pub fn move_file_aside(path: &str) -> std::io::Result<String> {
    // The name is reserved by an empty file, which the renaming replaces (the moved file keeps its own permissions)
    let Some((reserving_file, backup_path)) = open_new_sibling_file(path, "old", None) else {
        return Err(std::io::ErrorKind::AlreadyExists.into());
    };
    drop(reserving_file);
    if let Err(error) = replace_file(path, &backup_path) {
        let _ = std::fs::remove_file(&backup_path);
        return Err(error);
    }
    Ok(backup_path)
}

/// A buffered file, as an output sink of the library.
#[derive(Debug)]
pub struct FileSink {
    writer: BufWriter<File>,
}

impl FileSink {
    /// A sink writing to `file`.
    pub fn new(file: File) -> Self {
        Self {
            writer: BufWriter::new(file),
        }
    }

    /// Write what is still buffered, have the operating system write the file to its storage device, and close
    /// it: after a success, the content survives a power loss. Its name in its directory does not, until
    /// [`sync_directory_of_file`] succeeds after the file is created or renamed.
    pub fn close(self) -> std::io::Result<()> {
        let file = self.writer.into_inner().map_err(std::io::IntoInnerError::into_error)?;
        file.sync_all()
    }
}

impl OutputSink for FileSink {
    fn write(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.writer.write_all(bytes).map_err(|_| SinkError::WriteFailure)
    }
}

fn ends_with_ignoring_case(text: &str, suffix: &str) -> bool {
    let (text, suffix) = (text.as_bytes(), suffix.as_bytes());
    text.len() >= suffix.len() && text[text.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// An output basename without its trailing `.crypt.json`, `.crypt.cbor`, `.crypt` or `.flightbox`, in any case
/// (section 3.3 of the command-line specification); `None` when nothing is left to name a file, and on Windows when
/// the file name (what follows the last `/` or `\`) holds `:`, which would name an NTFS alternate data stream
/// (`name:stream`) or a path relative to the current directory of a drive (`C:clip`).
fn output_stem(basename: &str) -> Option<&str> {
    let mut stem = basename;
    for typed_suffix in [".crypt.json", ".crypt.cbor", ".crypt", FLIGHTBOX_FILE_SUFFIX] {
        if ends_with_ignoring_case(stem, typed_suffix) {
            stem = &stem[..stem.len() - typed_suffix.len()];
            break;
        }
    }
    if stem.is_empty() || stem.ends_with('/') || stem.ends_with('\\') {
        return None;
    }
    if cfg!(windows) && stem.rsplit(['/', '\\']).next().is_some_and(|name| name.contains(':')) {
        return None; // A colon in the directory part is left to the system
    }
    Some(stem)
}

/// The path of the cryptainer file of an output basename (encryptor specification, section 9): a trailing
/// `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox`, in any case, is replaced by the lowercase suffix of the
/// format. `None` when nothing is left to name the file, when its file name holds `:` on Windows, or when the format
/// is not enabled.
pub fn build_cryptainer_path(basename: &str, document_format: DocumentFormat) -> Option<String> {
    let suffix = document_format.cryptainer_suffix()?;
    Some(format!("{}{suffix}", output_stem(basename)?))
}

/// The path of the flightbox file of an output basename, named as a cryptainer file is (see
/// [`build_cryptainer_path`]); `None` when nothing is left to name the file, or when its file name holds `:` on
/// Windows.
pub fn build_flightbox_file_path(basename: &str) -> Option<String> {
    Some(format!("{}{FLIGHTBOX_FILE_SUFFIX}", output_stem(basename)?))
}

/// The temporary name of a flightbox file being written: `<flightbox file>~`.
pub fn build_temporary_file_path(flightbox_file_path: &str) -> String {
    format!("{flightbox_file_path}{TEMPORARY_FILE_SUFFIX}")
}

/// The Unicode Normalization Form C of a name (CLI specification section 2.5): e.g. "e" followed by U+0301 becomes
/// U+00E9, so that a name has the same bytes whatever the system which typed it. NFC, not NFKC: compatibility
/// characters such as U+FB01 are kept. The arguments of the tools are valid Unicode (others are refused), so there
/// is no undecodable name to keep as given here.
pub fn get_nfc_name(name: &str) -> String {
    if name.is_ascii() {
        return name.to_owned(); // ASCII names are in NFC
    }
    name.nfc().collect()
}

/// `path` with its last component (after the last `/`, or `/` or `\` on Windows) converted by [`get_nfc_name`]: the
/// directory part designates existing directories, so it is kept as given.
pub fn get_path_with_nfc_name(path: &str) -> String {
    #[cfg(windows)]
    let separator_index = path.rfind(['/', '\\']);
    #[cfg(not(windows))]
    let separator_index = path.rfind('/');
    let name_start = separator_index.map_or(0, |index| index + 1);
    format!("{}{}", &path[..name_start], get_nfc_name(&path[name_start..]))
}

/// The path of the offloaded payload file of a cryptainer file.
pub fn build_payload_path(cryptainer_path: &str) -> String {
    format!("{cryptainer_path}{OFFLOADED_PAYLOAD_SUFFIX}")
}

/// `json` or `cbor`, in any case.
pub fn parse_document_format(name: &str) -> Option<DocumentFormat> {
    if name.eq_ignore_ascii_case("json") {
        Some(DocumentFormat::ExtendedJson)
    } else if name.eq_ignore_ascii_case("cbor") {
        Some(DocumentFormat::Cbor)
    } else {
        None
    }
}

/// The names of the document formats of this build, `json` first.
pub fn enabled_document_format_names() -> Vec<&'static str> {
    let mut names = Vec::new();
    if DocumentFormat::ExtendedJson.is_enabled() {
        names.push("json");
    }
    if DocumentFormat::Cbor.is_enabled() {
        names.push("cbor");
    }
    names
}

/// The command line arguments after the program name, `None` if one of them is not valid Unicode.
pub fn command_line_arguments() -> Option<Vec<String>> {
    std::env::args_os()
        .skip(1)
        .map(|argument| argument.into_string().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colons_in_output_file_names_are_refused_on_windows() {
        // "name:stream" names an NTFS alternate data stream, "C:clip" a path relative to the current directory of a
        // drive (CLI specification section 3.3, step 3); a colon is an ordinary character elsewhere
        for basename in ["ab:c", "rec_20:43.flightbox", "name:stream:$DATA", "C:clip", "dir/ab:c"] {
            let expected = (!cfg!(windows)).then(|| format!("{}.flightbox", basename.trim_end_matches(".flightbox")));
            assert_eq!(build_flightbox_file_path(basename), expected, "{basename}");
            if let Some(suffix) = DocumentFormat::ExtendedJson.cryptainer_suffix() {
                let expected = (!cfg!(windows)).then(|| format!("{}{suffix}", basename.trim_end_matches(".flightbox")));
                assert_eq!(
                    build_cryptainer_path(basename, DocumentFormat::ExtendedJson),
                    expected,
                    "{basename}"
                );
            }
        }
        assert_eq!(
            build_flightbox_file_path("di:r/clip").as_deref(),
            Some("di:r/clip.flightbox")
        );
        if cfg!(windows) {
            assert_eq!(build_flightbox_file_path("dir\\ab:c"), None);
            for basename in ["C:\\records\\clip", "\\\\?\\C:\\records\\clip"] {
                assert_eq!(
                    build_flightbox_file_path(basename),
                    Some(format!("{basename}.flightbox"))
                );
            }
        }
    }

    #[test]
    fn cryptainer_paths_follow_the_naming_of_the_specification() {
        for format in [DocumentFormat::ExtendedJson, DocumentFormat::Cbor] {
            let Some(suffix) = format.cryptainer_suffix() else {
                assert_eq!(build_cryptainer_path("clip.mp4", format), None);
                continue;
            };
            for (basename, stem) in [
                ("clip.mp4", "clip.mp4"),
                ("Clip.CRYPT", "Clip"),
                ("dir/clip.crypt.json", "dir/clip"),
                ("clip.Crypt.CBOR", "clip"),
                ("clip.crypt.crypt", "clip.crypt"),
                ("clip.json", "clip.json"),
                ("Clip.FLIGHTBOX", "Clip"),
                ("clip.flightbox.crypt", "clip.flightbox"),
            ] {
                assert_eq!(
                    build_cryptainer_path(basename, format),
                    Some(format!("{stem}{suffix}")),
                    "{basename}"
                );
            }
            for basename in ["", ".crypt", "dir/", "dir\\", "dir/.crypt.cbor", ".flightbox"] {
                assert_eq!(build_cryptainer_path(basename, format), None, "{basename}");
            }
        }
        assert_eq!(build_payload_path("clip.crypt.cbor"), "clip.crypt.cbor.payload");
        for (basename, flightbox_file_path) in [
            ("recording.bin", "recording.bin.flightbox"),
            ("Clip.FLIGHTBOX", "Clip.flightbox"),
            ("dir/clip.Crypt.Json", "dir/clip.flightbox"),
            ("clip.flightbox.flightbox", "clip.flightbox.flightbox"),
        ] {
            assert_eq!(
                build_flightbox_file_path(basename).as_deref(),
                Some(flightbox_file_path),
                "{basename}"
            );
        }
        for basename in ["", ".FlightBox", "dir/", "dir\\.flightbox"] {
            assert_eq!(build_flightbox_file_path(basename), None, "{basename}");
        }
        assert_eq!(build_temporary_file_path("clip.flightbox"), "clip.flightbox~");
    }

    /// "Caf\u{e9}" with U+00E9 (NFC), and with "e" followed by U+0301 (NFD)
    const NFC_CAFE: &str = "Caf\u{e9}";
    const NFD_CAFE: &str = "Cafe\u{301}";

    #[test]
    fn names_are_converted_to_nfc() {
        assert_eq!(get_nfc_name(NFD_CAFE), NFC_CAFE);
        assert_eq!(get_nfc_name(NFC_CAFE), NFC_CAFE);
        assert_eq!(get_nfc_name("recording.bin"), "recording.bin");
        assert_eq!(get_nfc_name(""), "");
        // Hangul conjoining jamo, and stacked marks of Vietnamese
        assert_eq!(get_nfc_name("\u{1112}\u{1161}\u{11ab}"), "\u{d55c}");
        assert_eq!(
            get_nfc_name("Tie\u{302}\u{301}ng Vie\u{323}\u{302}t"),
            "Ti\u{1ebf}ng Vi\u{1ec7}t"
        );
        // NFC, not NFKC
        assert_eq!(get_nfc_name("\u{fb01}le\u{b2}"), "\u{fb01}le\u{b2}");
    }

    #[test]
    fn only_the_last_path_component_is_converted_to_nfc() {
        let nfd_directory = "Re\u{301}p";
        assert_eq!(get_path_with_nfc_name(NFD_CAFE), NFC_CAFE);
        assert_eq!(
            get_path_with_nfc_name(&format!("{nfd_directory}/{NFD_CAFE}")),
            format!("{nfd_directory}/{NFC_CAFE}")
        );
        assert_eq!(
            get_path_with_nfc_name(&format!("/abs/{nfd_directory}/x")),
            format!("/abs/{nfd_directory}/x")
        );
        assert_eq!(
            get_path_with_nfc_name(&format!("{nfd_directory}/")),
            format!("{nfd_directory}/")
        );
        let backslashed_path = format!("{nfd_directory}\\{NFD_CAFE}");
        if cfg!(windows) {
            assert_eq!(
                get_path_with_nfc_name(&backslashed_path),
                format!("{nfd_directory}\\{NFC_CAFE}")
            );
        } else {
            // A backslash is part of a name outside Windows
            assert_eq!(
                get_path_with_nfc_name(&backslashed_path),
                format!("R\u{e9}p\\{NFC_CAFE}")
            );
        }
        // Normalized first, then the cryptainer suffix is stripped in any letter case
        if let Some(suffix) = DocumentFormat::Cbor.cryptainer_suffix() {
            assert_eq!(
                build_cryptainer_path(
                    &get_path_with_nfc_name(&format!("{NFD_CAFE}.CRYPT")),
                    DocumentFormat::Cbor
                ),
                Some(format!("{NFC_CAFE}{suffix}"))
            );
        }
    }

    #[test]
    fn formats_and_hex_are_parsed_as_the_c_tools_do() {
        // The hexadecimal conversions of the test driver
        use wa_flightbox_backend_conformance::test_support::{encode_hex, try_decode_hex as decode_hex};
        assert_eq!(parse_document_format("JSON"), Some(DocumentFormat::ExtendedJson));
        assert_eq!(parse_document_format("cbor"), Some(DocumentFormat::Cbor));
        assert_eq!(parse_document_format("yaml"), None);
        assert_eq!(parse_document_format("json "), None);
        assert_eq!(decode_hex("00fFa5"), Some(vec![0x00, 0xff, 0xa5]));
        assert_eq!(decode_hex(""), Some(Vec::new()));
        assert_eq!(decode_hex("0"), None);
        assert_eq!(decode_hex("0g"), None);
        assert_eq!(decode_hex("+1"), None);
        assert_eq!(encode_hex(&[0x00, 0xff, 0xa5]), "00ffa5");
    }

    #[test]
    fn host_hooks_give_randomness_and_a_plausible_time() {
        let mut hooks = HostPlatformHooks;
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        hooks.fill_random(&mut first).unwrap();
        hooks.fill_random(&mut second).unwrap();
        assert_ne!(first, second);
        // Between 2025 and 2100, in 1/10000 s
        let time = hooks.unix_time_in_ten_thousandths_of_second().unwrap();
        assert!((17_356_896_000_000..41_024_448_000_000).contains(&time), "{time}");
    }

    #[test]
    fn output_files_are_created_exclusively_unless_forced() {
        let directory = std::env::temp_dir().join(format!("wa_flightbox_host_tools_{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("output.bin").to_str().unwrap().to_owned();
        let _ = std::fs::remove_file(&path);
        assert!(!file_exists(&path));
        let mut sink = FileSink::new(open_output_file(&path, false).unwrap());
        sink.write(b"first").unwrap();
        sink.close().unwrap();
        assert!(open_output_file(&path, false).is_err());
        assert_eq!(read_file(&path).unwrap(), b"first");

        let (file, temporary_path) = open_temporary_output_file(&path, true).unwrap();
        assert_eq!(temporary_path, format!("{path}.tmp-000"));
        let (_second_file, second_temporary_path) = open_temporary_output_file(&path, false).unwrap();
        assert_eq!(second_temporary_path, format!("{path}.tmp-001"));
        let mut sink = FileSink::new(file);
        sink.write(b"second").unwrap();
        sink.close().unwrap();
        assert!(files_are_same(&path, &path));
        assert!(!files_are_same(&path, &temporary_path));
        assert!(!files_are_same(&path, &format!("{path}.missing")));
        replace_file(&temporary_path, &path).unwrap();
        assert_eq!(read_file(&path).unwrap(), b"second");

        // Moved aside under a new name, and back
        let backup_path = move_file_aside(&path).unwrap();
        assert_eq!(backup_path, format!("{path}.old-000"));
        assert!(!file_exists(&path));
        assert_eq!(read_file(&backup_path).unwrap(), b"second");
        std::fs::write(&path, b"third").unwrap();
        assert_eq!(move_file_aside(&path).unwrap(), format!("{path}.old-001"));
        replace_file(&backup_path, &path).unwrap();
        assert_eq!(read_file(&path).unwrap(), b"second");
        assert!(!file_exists(&backup_path));
        // Nothing to move: no name stays reserved
        assert!(move_file_aside(&format!("{path}.missing")).is_err());
        assert!(!file_exists(&format!("{path}.missing.old-000")));
        drop(_second_file);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[cfg(unix)]
    fn mode_of(path: &str) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn outputs_get_the_permissions_of_the_regular_files_they_replace() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!("wa_flightbox_host_tools_modes_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path_in = |name: &str| directory.join(name).to_str().unwrap().to_owned();

        let private_path = path_in("private.bin");
        std::fs::write(&private_path, b"private").unwrap();
        std::fs::set_permissions(&private_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(permissions_of_replaced_file(&private_path), Some(0o600));
        let target_path = path_in("target.bin");
        std::fs::write(&target_path, b"target").unwrap();
        std::fs::set_permissions(&target_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let link_path = path_in("link.bin");
        std::os::unix::fs::symlink(&target_path, &link_path).unwrap();
        // Neither a link, a directory nor a missing path gives permissions
        assert_eq!(permissions_of_replaced_file(&link_path), None);
        assert_eq!(permissions_of_replaced_file(directory.to_str().unwrap()), None);
        assert_eq!(permissions_of_replaced_file(&path_in("missing.bin")), None);

        // Exact bits, from the creation on, whatever the umask
        let group_path = path_in("group.bin");
        drop(create_new_output_file(&group_path, Some(0o664)).unwrap());
        assert_eq!(mode_of(&group_path), 0o664);
        assert!(create_new_output_file(&group_path, Some(0o664)).is_err());
        assert!(create_new_output_file(&link_path, None).is_err());

        // The temporary file of a private file is private as soon as it exists, that of a link has the default bits
        let (_file, temporary_path) = open_temporary_output_file(&private_path, true).unwrap();
        assert_eq!(mode_of(&temporary_path), 0o600);
        // Without --force, nothing is replaced: the default bits
        let (_file, unforced_temporary_path) = open_temporary_output_file(&private_path, false).unwrap();
        assert_eq!(mode_of(&unforced_temporary_path) & !DEFAULT_OUTPUT_PERMISSIONS, 0);
        let (_file, link_temporary_path) = open_temporary_output_file(&link_path, true).unwrap();
        assert_eq!(mode_of(&link_temporary_path) & !DEFAULT_OUTPUT_PERMISSIONS, 0);
        assert_eq!(mode_of(&target_path), 0o666);

        // A file moved aside keeps its bits
        let backup_path = move_file_aside(&private_path).unwrap();
        assert_eq!(mode_of(&backup_path), 0o600);
        replace_file(&backup_path, &private_path).unwrap();
        assert_eq!(mode_of(&private_path), 0o600);
        // New outputs have the default bits, narrowed by the umask
        let new_path = path_in("new.bin");
        drop(open_output_file(&new_path, false).unwrap());
        assert_eq!(mode_of(&new_path) & !DEFAULT_OUTPUT_PERMISSIONS, 0);
        assert!(!file_is_read_only(&private_path));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn read_only_files_are_recognised() {
        let directory = std::env::temp_dir().join(format!("wa_flightbox_host_tools_read_only_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let set_read_only = |path: &std::path::Path, is_read_only: bool| {
            let mut permissions = std::fs::metadata(path).unwrap().permissions();
            permissions.set_readonly(is_read_only);
            std::fs::set_permissions(path, permissions).unwrap();
        };
        let path = directory.join("locked.bin");
        std::fs::write(&path, b"locked").unwrap();
        assert!(!file_is_read_only(path.to_str().unwrap()));
        set_read_only(&path, true);
        assert!(file_is_read_only(path.to_str().unwrap()));
        let subdirectory = directory.join("locked_directory");
        std::fs::create_dir(&subdirectory).unwrap();
        set_read_only(&subdirectory, true);
        assert!(!file_is_read_only(subdirectory.to_str().unwrap()));
        assert!(!file_is_read_only(directory.join("missing.bin").to_str().unwrap()));
        assert_eq!(permissions_of_replaced_file(path.to_str().unwrap()), None);
        set_read_only(&path, false);
        set_read_only(&subdirectory, false);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// `destination_path` opened for reading, shared for reading and writing but not for deletion, so that it can be
    /// neither renamed nor replaced while the handle is open.
    #[cfg(windows)]
    fn open_without_sharing_deletion(destination_path: &str) -> File {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;
        const FILE_SHARE_WRITE: u32 = 0x2;
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(destination_path)
            .unwrap()
    }

    /// RS-PAR-1: a destination held by another handle for the whole call makes the replacement fail with
    /// `PermissionDenied`, after the bounded retry, both files being unchanged.
    #[cfg(windows)]
    #[test]
    fn replacing_a_file_held_for_the_whole_call_fails_after_retrying() {
        let directory = new_test_directory("replace_held");
        let source_path = format!("{directory}/out.crypt.cbor.tmp-000");
        let destination_path = format!("{directory}/out.crypt.cbor");
        std::fs::write(&source_path, b"new").unwrap();
        std::fs::write(&destination_path, b"previous").unwrap();
        let holding_file = open_without_sharing_deletion(&destination_path);
        let start = std::time::Instant::now();
        let error = replace_file(&source_path, &destination_path).unwrap_err();
        let elapsed = start.elapsed();
        drop(holding_file);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{error}");
        assert!(elapsed >= std::time::Duration::from_secs(2), "{elapsed:?}");
        assert!(elapsed < std::time::Duration::from_secs(10), "{elapsed:?}");
        assert_eq!(read_file(&source_path).unwrap(), b"new");
        assert_eq!(read_file(&destination_path).unwrap(), b"previous");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// RS-PAR-1: a destination held by another thread, released 300 ms after the call starts, is replaced.
    #[cfg(windows)]
    #[test]
    fn replacing_a_file_held_for_a_short_time_succeeds() {
        let directory = new_test_directory("replace_released");
        let source_path = format!("{directory}/out.crypt.cbor.tmp-000");
        let destination_path = format!("{directory}/out.crypt.cbor");
        std::fs::write(&source_path, b"new").unwrap();
        std::fs::write(&destination_path, b"previous").unwrap();
        let (held_sender, held_receiver) = std::sync::mpsc::channel();
        let holding_thread = std::thread::spawn({
            let destination_path = destination_path.clone();
            move || {
                let holding_file = open_without_sharing_deletion(&destination_path);
                held_sender.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(300));
                drop(holding_file);
            }
        });
        held_receiver.recv().unwrap();
        let result = replace_file(&source_path, &destination_path);
        holding_thread.join().unwrap();
        result.unwrap();
        assert_eq!(read_file(&destination_path).unwrap(), b"new");
        assert!(!file_exists(&source_path));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A new directory for a test: its path.
    fn new_test_directory(name: &str) -> String {
        let directory = std::env::temp_dir().join(format!("wa_flightbox_host_tools_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory.to_str().unwrap().to_owned()
    }

    /// A symbolic link to nothing at `path`, or `false` where links cannot be created (Windows without the privilege).
    fn create_dangling_link(target_path: &str, path: &str) -> bool {
        #[cfg(unix)]
        return std::os::unix::fs::symlink(target_path, path).is_ok();
        #[cfg(windows)]
        return std::os::windows::fs::symlink_file(target_path, path).is_ok();
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target_path, path);
            false
        }
    }

    /// Section 3.6, step 1 (GO-3): a sibling name taken by a symbolic link to nothing is skipped, the link being left
    /// as it is and its target not created.
    #[test]
    fn sibling_names_taken_by_dangling_links_are_skipped() {
        let directory = new_test_directory("dangling_siblings");
        let path = format!("{directory}/out.crypt.cbor");
        let target_path = format!("{directory}/missing");
        if !create_dangling_link(&target_path, &format!("{path}.tmp-000")) {
            std::fs::remove_dir_all(&directory).unwrap();
            return; // Symbolic links cannot be created here
        }
        for is_forced in [false, true] {
            let (file, temporary_path) = open_temporary_output_file(&path, is_forced).unwrap();
            assert_eq!(temporary_path, format!("{path}.tmp-001"));
            drop(file);
            std::fs::remove_file(&temporary_path).unwrap();
            assert!(
                std::fs::symlink_metadata(format!("{path}.tmp-000"))
                    .unwrap()
                    .is_symlink()
            );
            assert!(std::fs::symlink_metadata(&target_path).is_err());
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Section 3.6, step 1 (RS-PAR-2): a sibling name taken by a directory is skipped, on Windows too, where the
    /// exclusive creation over a directory fails with `PermissionDenied`, not `AlreadyExists`; the directory is left
    /// as it is, empty.
    #[test]
    fn sibling_names_taken_by_directories_are_skipped() {
        let directory = new_test_directory("directory_siblings");
        let path = format!("{directory}/out.crypt.cbor");
        let temporary_directory_path = format!("{path}.tmp-000");
        let backup_directory_path = format!("{path}.old-000");
        std::fs::create_dir(&temporary_directory_path).unwrap();
        std::fs::create_dir(&backup_directory_path).unwrap();
        let assert_unchanged = |directory_path: &str| {
            assert!(
                std::fs::symlink_metadata(directory_path).unwrap().is_dir(),
                "{directory_path}"
            );
            assert_eq!(
                std::fs::read_dir(directory_path).unwrap().count(),
                0,
                "{directory_path}"
            );
        };
        for is_forced in [false, true] {
            let (file, temporary_path) = open_temporary_output_file(&path, is_forced).unwrap();
            assert_eq!(temporary_path, format!("{path}.tmp-001"));
            drop(file);
            std::fs::remove_file(&temporary_path).unwrap();
            assert_unchanged(&temporary_directory_path);
        }
        std::fs::write(&path, b"previous").unwrap();
        let backup_path = move_file_aside(&path).unwrap();
        assert_eq!(backup_path, format!("{path}.old-001"));
        assert!(!file_exists(&path));
        assert_eq!(read_file(&backup_path).unwrap(), b"previous");
        assert_unchanged(&backup_directory_path);
        assert_unchanged(&temporary_directory_path);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Section 3.6, step 4: an existing destination, a symbolic link to nothing included, is refused with
    /// `AlreadyExists` and left as it is, like the source; a free one is renamed to.
    #[test]
    fn renamings_without_replacement_refuse_existing_destinations() {
        let directory = new_test_directory("rename_without_replacing");
        let source_path = format!("{directory}/out.crypt.json.tmp-000");
        let destination_path = format!("{directory}/out.crypt.json");
        std::fs::write(&source_path, b"new").unwrap();
        std::fs::write(&destination_path, b"other").unwrap();
        let error = rename_without_replacing(&source_path, &destination_path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(read_file(&source_path).unwrap(), b"new");
        assert_eq!(read_file(&destination_path).unwrap(), b"other");

        std::fs::remove_file(&destination_path).unwrap();
        let target_path = format!("{directory}/missing");
        if create_dangling_link(&target_path, &destination_path) {
            let error = rename_without_replacing(&source_path, &destination_path).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
            assert!(std::fs::symlink_metadata(&destination_path).unwrap().is_symlink());
            assert!(std::fs::symlink_metadata(&target_path).is_err());
            assert_eq!(read_file(&source_path).unwrap(), b"new");
            std::fs::remove_file(&destination_path).unwrap();
        }

        rename_without_replacing(&source_path, &destination_path).unwrap();
        assert_eq!(read_file(&destination_path).unwrap(), b"new");
        assert!(std::fs::symlink_metadata(&source_path).is_err());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Section 3.6, step 7: a directory which cannot be opened for lack of permission (a `0300` drop box) has
    /// nothing to synchronize. Running as root, which opens it anyway, proves nothing: the test then stops.
    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_opened_has_nothing_to_synchronize() {
        use std::os::unix::fs::PermissionsExt;
        let directory = new_test_directory("drop_box");
        let box_path = format!("{directory}/box");
        std::fs::create_dir(&box_path).unwrap();
        std::fs::set_permissions(&box_path, std::fs::Permissions::from_mode(0o300)).unwrap();
        let can_be_opened = File::open(&box_path).is_ok();
        let result = sync_directory_of_file(&format!("{box_path}/file"));
        std::fs::set_permissions(&box_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        if !can_be_opened {
            result.unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_same_file_check_opens_neither_file() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!("wa_flightbox_host_tools_same_{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("unreadable.bin");
        std::fs::write(&path, b"secret").unwrap();
        let link_path = directory.join("link.bin");
        std::os::unix::fs::symlink(&path, &link_path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let (path, link_path) = (path.to_str().unwrap(), link_path.to_str().unwrap());
        // An unreadable file is still recognised under another name
        assert!(files_are_same(path, link_path));
        assert!(!files_are_same(path, directory.to_str().unwrap()));
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
