// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! Output file handling of `wa_flightbox_encrypt_file_cli`, run as a process: with `--force`, a failure at any
//! point keeps the existing cryptainer and payload files together; an inline cryptainer never sits next to the
//! payload file of a previous offloaded one; no output file is created for rejected metadata; output names are in
//! Unicode NFC, and arguments that are not valid Unicode are refused. On POSIX systems, outputs have the permissions
//! `0644` narrowed by the umask, or exactly those of the regular file they replace; on Windows, read-only outputs
//! are refused before anything is moved (section 3.6 of the command-line specification).
//!
//! A replacement failure is provoked with a directory at the path of the cryptainer file, which no file can be
//! renamed over, and on Windows with a read-only cryptainer or payload file too.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use wa_flightbox_backend_conformance::test_support::device_profile_sample;
use wa_flightbox_host_tools::{
    build_cryptainer_path, build_payload_path, enabled_document_format_names, parse_document_format,
};

const PROFILE_FILENAME: &str = "profile.cbor";
const INPUT_FILENAME: &str = "input.bin";
const FIRST_RECORDING: &[u8] = b"first recording ";
const SECOND_RECORDING: &[u8] = b"second recording, longer ";

/// A new directory holding a profile and an input file, deleted when dropped.
struct WorkDirectory {
    path: PathBuf,
}

impl WorkDirectory {
    fn new(test_name: &str, format_name: &str) -> Self {
        let directory_name = format!(
            "wa_flightbox_encrypt_file_cli_{}_{test_name}_{format_name}",
            std::process::id()
        );
        let path = std::env::temp_dir().join(directory_name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let directory = Self { path };
        directory.write(PROFILE_FILENAME, &device_profile_sample("minimal_rsa_authenticator"));
        directory.write(INPUT_FILENAME, &FIRST_RECORDING.repeat(100));
        directory
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    fn write(&self, name: &str, content: &[u8]) {
        std::fs::write(self.file(name), content).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.file(name)).unwrap()
    }

    /// The names of its entries, sorted.
    fn list(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Run the CLI in this directory, with the profile and the output basename `out`.
    fn encrypt(&self, format_name: &str, input_name: &str, extra_arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_wa_flightbox_encrypt_file_cli"))
            .args([input_name, "-p", PROFILE_FILENAME, "--format", format_name, "-o", "out"])
            .args(extra_arguments)
            .current_dir(&self.path)
            .output()
            .unwrap()
    }

    /// [`Self::encrypt`] under this umask, set by a shell which then runs the CLI (this crate has no unsafe code).
    #[cfg(unix)]
    fn encrypt_under_umask(&self, umask: &str, format_name: &str, extra_arguments: &[&str]) -> Output {
        Command::new("sh")
            .args(["-c", &format!("umask {umask}; exec \"$0\" \"$@\"")])
            .arg(env!("CARGO_BIN_EXE_wa_flightbox_encrypt_file_cli"))
            .args([
                INPUT_FILENAME,
                "-p",
                PROFILE_FILENAME,
                "--format",
                format_name,
                "-o",
                "out",
            ])
            .args(extra_arguments)
            .current_dir(&self.path)
            .output()
            .unwrap()
    }

    /// The permission bits of the file at this name, a symbolic link being that link itself.
    #[cfg(unix)]
    fn mode(&self, name: &str) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(self.file(name)).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn set_mode(&self, name: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(self.file(name), std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

impl Drop for WorkDirectory {
    fn drop(&mut self) {
        let _ = set_read_only_recursively(&self.path, false);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn set_read_only(path: &Path, is_read_only: bool) -> std::io::Result<()> {
    let mut permissions = std::fs::metadata(path)?.permissions();
    // Only used on Windows, where this is the read-only attribute of the file
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(is_read_only);
    std::fs::set_permissions(path, permissions)
}

fn set_read_only_recursively(directory: &Path, is_read_only: bool) -> std::io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_file() {
            set_read_only(&path, is_read_only)?;
        }
    }
    Ok(())
}

/// The names of the cryptainer file and of the payload file of the output basename `out`.
fn output_names(format_name: &str) -> (String, String) {
    let cryptainer_name = build_cryptainer_path("out", parse_document_format(format_name).unwrap()).unwrap();
    let payload_name = build_payload_path(&cryptainer_name);
    (cryptainer_name, payload_name)
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_lines_of(output: &Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

fn sorted(names: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    names.sort();
    names
}

#[test]
fn forced_run_replaces_both_outputs_and_leaves_nothing_else() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("forced_success", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        assert!(directory.encrypt(format_name, INPUT_FILENAME, &[]).status.success());
        let old_cryptainer = directory.read(&cryptainer_name);
        let old_payload = directory.read(&payload_name);

        directory.write(INPUT_FILENAME, &SECOND_RECORDING.repeat(300));
        let output = directory.encrypt(format_name, INPUT_FILENAME, &["--force"]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(stderr_of(&output), "");
        assert_eq!(
            stdout_lines_of(&output),
            [cryptainer_name.clone(), payload_name.clone()]
        );
        assert_ne!(directory.read(&cryptainer_name), old_cryptainer);
        assert!(directory.read(&payload_name).len() > old_payload.len());
        assert_eq!(
            directory.list(),
            sorted(&[INPUT_FILENAME, PROFILE_FILENAME, &cryptainer_name, &payload_name])
        );
    }
}

/// RS-1: the payload file was replaced before the cryptainer file, and stayed replaced when the latter failed.
#[test]
fn forced_run_failing_to_replace_the_cryptainer_keeps_the_existing_payload() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("forced_failure_directory", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        // A directory where the cryptainer file goes: nothing can be renamed over it
        std::fs::create_dir(directory.file(&cryptainer_name)).unwrap();
        std::fs::write(directory.file(&cryptainer_name).join("kept.txt"), b"kept").unwrap();
        directory.write(&payload_name, b"existing payload");
        let files_before = directory.list();

        let output = directory.encrypt(format_name, INPUT_FILENAME, &["--force"]);
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("Error: cannot replace {cryptainer_name}")),
            "{stderr}"
        );
        assert_eq!(stdout_lines_of(&output), Vec::<String>::new());
        assert_eq!(directory.read(&payload_name), b"existing payload");
        // Neither temporary nor backup file left
        assert_eq!(directory.list(), files_before);

        // Without an existing payload file: the new one does not stay next to what could not be replaced
        std::fs::remove_file(directory.file(&payload_name)).unwrap();
        let output = directory.encrypt(format_name, INPUT_FILENAME, &["--force"]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
        assert_eq!(
            directory.list(),
            sorted(&[INPUT_FILENAME, PROFILE_FILENAME, &cryptainer_name])
        );
    }
}

/// RS-1 as it happens on Windows: a read-only cryptainer file cannot be replaced, its payload file can.
#[cfg(windows)]
#[test]
fn forced_run_over_a_read_only_cryptainer_keeps_the_existing_pair() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("forced_failure_read_only", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        assert!(directory.encrypt(format_name, INPUT_FILENAME, &[]).status.success());
        let old_cryptainer = directory.read(&cryptainer_name);
        let old_payload = directory.read(&payload_name);
        let files_before = directory.list();
        set_read_only(&directory.file(&cryptainer_name), true).unwrap();

        directory.write(INPUT_FILENAME, &SECOND_RECORDING.repeat(300));
        for extra_arguments in [&["--force"][..], &["--force", "--bundle"]] {
            let output = directory.encrypt(format_name, INPUT_FILENAME, extra_arguments);
            let stderr = stderr_of(&output);
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            assert!(
                stderr.contains(&format!("Error: cannot replace {cryptainer_name} (read-only file)")),
                "{stderr}"
            );
            assert_eq!(directory.read(&cryptainer_name), old_cryptainer);
            assert_eq!(directory.read(&payload_name), old_payload, "{extra_arguments:?}");
            assert_eq!(directory.list(), files_before);
        }
    }
}

/// Section 3.6, step 3: a read-only payload file, also the one that `--bundle` deletes, is refused before anything
/// is moved aside, and replaced once writable again.
#[cfg(windows)]
#[test]
fn forced_run_over_a_read_only_payload_file_keeps_the_existing_pair() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("forced_failure_read_only_payload", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        directory.write(INPUT_FILENAME, &SECOND_RECORDING.repeat(300));
        for extra_arguments in [&["--force"][..], &["--force", "--bundle"]] {
            assert!(directory.encrypt(format_name, INPUT_FILENAME, &[]).status.success());
            let old_cryptainer = directory.read(&cryptainer_name);
            let old_payload = directory.read(&payload_name);
            let files_before = directory.list();
            set_read_only(&directory.file(&payload_name), true).unwrap();

            let output = directory.encrypt(format_name, INPUT_FILENAME, extra_arguments);
            let stderr = stderr_of(&output);
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            assert!(
                stderr.contains(&format!("Error: cannot replace {payload_name} (read-only file)")),
                "{extra_arguments:?}: {stderr}"
            );
            assert_eq!(directory.read(&cryptainer_name), old_cryptainer);
            assert_eq!(directory.read(&payload_name), old_payload);
            // No .tmp-NNN nor .old-NNN file left
            assert_eq!(directory.list(), files_before, "{extra_arguments:?}");

            // Writable again: replaced, leaving no other file
            set_read_only(&directory.file(&payload_name), false).unwrap();
            let output = directory.encrypt(format_name, INPUT_FILENAME, extra_arguments);
            assert!(output.status.success(), "{}", stderr_of(&output));
            assert_ne!(directory.read(&cryptainer_name), old_cryptainer);
            let expected_names = if extra_arguments.contains(&"--bundle") {
                sorted(&[INPUT_FILENAME, PROFILE_FILENAME, &cryptainer_name])
            } else {
                sorted(&[INPUT_FILENAME, PROFILE_FILENAME, &cryptainer_name, &payload_name])
            };
            assert_eq!(directory.list(), expected_names);
            std::fs::remove_file(directory.file(&cryptainer_name)).unwrap();
            let _ = std::fs::remove_file(directory.file(&payload_name));
        }
    }
}

/// Section 3.6, step 2: replaced outputs keep exactly the permission bits of the regular files they replace,
/// whatever the umask, and other outputs have `0644` narrowed by the umask.
#[cfg(unix)]
#[test]
fn forced_runs_keep_the_permissions_of_the_replaced_outputs() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("replaced_permissions", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        assert!(directory.encrypt(format_name, INPUT_FILENAME, &[]).status.success());
        for (mode, umask) in [(0o600, "022"), (0o664, "077")] {
            directory.set_mode(&cryptainer_name, mode);
            directory.set_mode(&payload_name, mode);
            let output = directory.encrypt_under_umask(umask, format_name, &["--force"]);
            assert!(output.status.success(), "{}", stderr_of(&output));
            assert_eq!(directory.mode(&cryptainer_name), mode, "{format_name} {mode:o}");
            assert_eq!(directory.mode(&payload_name), mode, "{format_name} {mode:o}");
        }

        // A payload file that replaces nothing has the default bits, narrowed by the umask
        std::fs::remove_file(directory.file(&payload_name)).unwrap();
        let output = directory.encrypt_under_umask("027", format_name, &["--force"]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(directory.mode(&payload_name), 0o640);
        assert_eq!(directory.mode(&cryptainer_name), 0o664);
    }
}

/// Section 3.6, step 2: a symbolic link at an output path is not followed, but replaced by a regular file with the
/// default permissions (under the umask `000`, so that `0666` would be seen).
#[cfg(unix)]
#[test]
fn forced_runs_replace_symbolic_links_by_regular_files() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("replaced_links", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        for name in [&cryptainer_name, &payload_name] {
            let target_name = format!("{name}.target");
            directory.write(&target_name, b"target");
            directory.set_mode(&target_name, 0o666);
            std::os::unix::fs::symlink(&target_name, directory.file(name)).unwrap();
        }
        let output = directory.encrypt_under_umask("000", format_name, &["--force"]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        for name in [&cryptainer_name, &payload_name] {
            let target_name = format!("{name}.target");
            assert!(std::fs::symlink_metadata(directory.file(name)).unwrap().is_file());
            assert_eq!(directory.mode(name), 0o644);
            assert_eq!(directory.read(&target_name), b"target");
            assert_eq!(directory.mode(&target_name), 0o666);
        }
    }
}

/// Outputs that replace nothing are `0644` under the umask `000`, with and without `--force`.
#[cfg(unix)]
#[test]
fn new_outputs_have_the_default_permissions() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("default_permissions", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        let output = directory.encrypt_under_umask("000", format_name, &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(directory.mode(&cryptainer_name), 0o644);
        assert_eq!(directory.mode(&payload_name), 0o644);
        std::fs::remove_file(directory.file(&payload_name)).unwrap();
        let output = directory.encrypt_under_umask("000", format_name, &["--force"]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(directory.mode(&payload_name), 0o644);
        assert_eq!(directory.mode(&cryptainer_name), 0o644);
    }
}

/// RS-20: an inline cryptainer was written next to the payload file of a previous offloaded cryptainer.
#[test]
fn bundle_run_refuses_or_removes_an_existing_payload_file() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("bundle_stale_payload", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        assert!(directory.encrypt(format_name, INPUT_FILENAME, &[]).status.success());
        let old_cryptainer = directory.read(&cryptainer_name);
        let old_payload = directory.read(&payload_name);

        // Without --force: refused, whether the cryptainer file is still there or not
        for is_cryptainer_removed in [false, true] {
            if is_cryptainer_removed {
                std::fs::remove_file(directory.file(&cryptainer_name)).unwrap();
            }
            let output = directory.encrypt(format_name, INPUT_FILENAME, &["--bundle"]);
            let stderr = stderr_of(&output);
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            assert!(stderr.contains("already exists (use --force"), "{stderr}");
            assert_eq!(directory.read(&payload_name), old_payload);
            assert_eq!(directory.file(&cryptainer_name).exists(), !is_cryptainer_removed);
        }
        directory.write(&cryptainer_name, &old_cryptainer);

        // The payload file of the previous cryptainer is not deleted when it is the input file
        let output = directory.encrypt(format_name, &payload_name, &["--bundle", "--force"]);
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("is the input file"), "{stderr}");
        assert_eq!(directory.read(&payload_name), old_payload);
        assert_eq!(directory.read(&cryptainer_name), old_cryptainer);

        // With --force: the payload file goes with the cryptainer it belonged to
        let output = directory.encrypt(format_name, INPUT_FILENAME, &["--bundle", "--force"]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(stdout_lines_of(&output), std::slice::from_ref(&cryptainer_name));
        assert_ne!(directory.read(&cryptainer_name), old_cryptainer);
        assert_eq!(
            directory.list(),
            sorted(&[INPUT_FILENAME, PROFILE_FILENAME, &cryptainer_name])
        );
    }
}

/// RS-20: the payload file of the previous cryptainer stays when the inline cryptainer cannot replace it.
#[test]
fn bundle_run_failing_to_replace_the_cryptainer_keeps_the_existing_payload() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("bundle_failure_directory", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        std::fs::create_dir(directory.file(&cryptainer_name)).unwrap();
        directory.write(&payload_name, b"existing payload");
        let files_before = directory.list();

        let output = directory.encrypt(format_name, INPUT_FILENAME, &["--bundle", "--force"]);
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("Error: cannot replace {cryptainer_name}")),
            "{stderr}"
        );
        assert_eq!(directory.read(&payload_name), b"existing payload");
        assert_eq!(directory.list(), files_before);
    }
}

/// RS-6: the payload file was created before the metadata was checked. The outputs going to a missing directory,
/// their creation fails: the error reported tells what was done first.
#[test]
fn rejected_metadata_is_reported_before_any_output_is_created() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("rejected_metadata", format_name);
        // An empty array: well-formed WA-CBOR, but not a map
        directory.write("metadata.cbor", &[0x80]);
        let files_before = directory.list();
        for force_arguments in [&[][..], &["--force"]] {
            for output_basename in ["out", "missing_directory/out"] {
                let mut arguments = vec!["-m", "metadata.cbor", "-o", output_basename];
                arguments.extend_from_slice(force_arguments);
                let output = directory.encrypt(format_name, INPUT_FILENAME, &arguments);
                let stderr = stderr_of(&output);
                assert_eq!(output.status.code(), Some(1), "{stderr}");
                assert!(
                    stderr.contains("Error: cryptainer creation failed")
                        && stderr.contains("[WA_STATUS_INVALID_PROFILE]"),
                    "{output_basename}: {stderr}"
                );
                assert!(!stderr.contains("cannot create"), "{output_basename}: {stderr}");
                assert_eq!(directory.list(), files_before);
            }
        }

        // Valid metadata: the outputs that cannot be created are reported
        directory.write("metadata.cbor", &[0xa0]);
        let output = directory.encrypt(
            format_name,
            INPUT_FILENAME,
            &["-m", "metadata.cbor", "-o", "missing_directory/out"],
        );
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("Error: cannot create missing_directory/out"),
            "{stderr}"
        );
        assert_eq!(directory.list(), files_before);
    }
}

/// An empty input gives an empty payload file with some ciphers: the file is created all the same.
#[test]
fn empty_input_gives_both_output_files() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("empty_input", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        directory.write(INPUT_FILENAME, b"");
        for extra_arguments in [&[][..], &["--force"]] {
            let output = directory.encrypt(format_name, INPUT_FILENAME, extra_arguments);
            assert!(output.status.success(), "{}", stderr_of(&output));
            assert_eq!(
                directory.list(),
                sorted(&[INPUT_FILENAME, PROFILE_FILENAME, &cryptainer_name, &payload_name])
            );
        }
    }
}

/// Without `--force` too, the outputs are written to `.tmp-NNN` files renamed at the end: a run leaves none, and a
/// leftover one of an interrupted run is left alone, the next number being used.
#[test]
fn runs_without_force_leave_no_temporary_file_and_keep_leftovers() {
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("unforced_temporary_files", format_name);
        let (cryptainer_name, payload_name) = output_names(format_name);
        let output = directory.encrypt(format_name, INPUT_FILENAME, &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(
            directory.list(),
            sorted(&[INPUT_FILENAME, PROFILE_FILENAME, &cryptainer_name, &payload_name])
        );

        std::fs::remove_file(directory.file(&cryptainer_name)).unwrap();
        std::fs::remove_file(directory.file(&payload_name)).unwrap();
        let leftover_name = format!("{cryptainer_name}.tmp-000");
        directory.write(&leftover_name, b"leftover");
        let output = directory.encrypt(format_name, INPUT_FILENAME, &[]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(directory.read(&leftover_name), b"leftover");
        assert_eq!(
            directory.list(),
            sorted(&[
                INPUT_FILENAME,
                PROFILE_FILENAME,
                &cryptainer_name,
                &payload_name,
                &leftover_name
            ])
        );
    }
}

/// Whether the file system of a directory keeps a decomposed (NFD) name as given, unlike HFS+ which decomposes
/// names further and some network file systems which compose them.
fn keeps_nfd_names(directory: &WorkDirectory, nfd_name: &str) -> bool {
    directory.write(nfd_name, b"probe");
    let is_kept = directory.list().iter().any(|name| name == nfd_name);
    let _ = std::fs::remove_file(directory.file(nfd_name));
    is_kept
}

#[test]
fn output_names_are_in_nfc() {
    const NFC_CAFE: &str = "Caf\u{e9}";
    const NFD_CAFE: &str = "Cafe\u{301}";
    for format_name in enabled_document_format_names() {
        let directory = WorkDirectory::new("nfc_names", format_name);
        if !keeps_nfd_names(&directory, NFD_CAFE) {
            return;
        }
        let input_name = format!("{NFD_CAFE}.bin");
        directory.write(&input_name, &FIRST_RECORDING.repeat(100));
        let format = parse_document_format(format_name).unwrap();
        // Given with -o, the cryptainer suffix being stripped in any letter case, or derived from the input
        for (output_arguments, basename) in [
            (vec!["-o".to_owned(), format!("{NFD_CAFE}.CRYPT")], NFC_CAFE.to_owned()),
            (vec![], format!("{NFC_CAFE}.bin")),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_wa_flightbox_encrypt_file_cli"))
                .args([&input_name, "-p", PROFILE_FILENAME, "--format", format_name])
                .args(&output_arguments)
                .current_dir(&directory.path)
                .output()
                .unwrap();
            assert!(output.status.success(), "{}", stderr_of(&output));
            let cryptainer_name = build_cryptainer_path(&basename, format).unwrap();
            let payload_name = build_payload_path(&cryptainer_name);
            assert_eq!(
                stdout_lines_of(&output),
                [cryptainer_name.clone(), payload_name.clone()]
            );
            assert_eq!(
                directory.list(),
                sorted(&[
                    PROFILE_FILENAME,
                    INPUT_FILENAME,
                    &input_name,
                    &cryptainer_name,
                    &payload_name
                ])
            );
            std::fs::remove_file(directory.file(&cryptainer_name)).unwrap();
            std::fs::remove_file(directory.file(&payload_name)).unwrap();
        }
    }
}

#[cfg(unix)]
#[test]
fn arguments_that_are_not_unicode_are_refused() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let directory = WorkDirectory::new("non_unicode_arguments", "cbor");
    // "Caf\xe9" in Latin-1: such names are never converted, the tool refusing them before any output is created
    let output = Command::new(env!("CARGO_BIN_EXE_wa_flightbox_encrypt_file_cli"))
        .args([INPUT_FILENAME, "-p", PROFILE_FILENAME, "-o"])
        .arg(OsStr::from_bytes(b"Caf\xe9"))
        .current_dir(&directory.path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    assert!(
        stderr_of(&output).contains("not valid Unicode"),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(directory.list(), sorted(&[PROFILE_FILENAME, INPUT_FILENAME]));
}
