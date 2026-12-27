// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//! `wa_flightbox_encrypt_file_cli --format flightbox`, run as a process (sections 3.2 to 3.8 of
//! `docs/flightbox_specifications/flightbox_cli_specification.md`): the names of the flightbox file and of its
//! temporary file, a leftover temporary file refused without `--force` and replaced with it, an existing flightbox
//! file kept by a failed run, no temporary file left by a failure, `--bundle` without effect, and the refusal of
//! builds without WA-CBOR. The content of the files is checked by the interoperability suite, with wacryptolib.

use std::path::PathBuf;
use std::process::{Command, Output};

use wa_flightbox_backend_conformance::test_support::device_profile_sample;
use wa_flightbox_host_tools::enabled_document_format_names;

const PROFILE_FILENAME: &str = "profile.cbor";
const INPUT_FILENAME: &str = "input.bin";
const FLIGHTBOX_FILENAME: &str = "out.flightbox";
const TEMPORARY_FILENAME: &str = "out.flightbox~";
const RECORDING: &[u8] = b"recording ";
/// The label that starts every flightbox file
const LABEL: [u8; 12] = [0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52];

/// A new directory holding a profile and an input file, deleted when dropped.
struct WorkDirectory {
    path: PathBuf,
}

impl WorkDirectory {
    fn new(test_name: &str) -> Self {
        let directory_name = format!("wa_flightbox_flightbox_cli_{}_{test_name}", std::process::id());
        let path = std::env::temp_dir().join(directory_name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let directory = Self { path };
        directory.write(PROFILE_FILENAME, &device_profile_sample("minimal_rsa_authenticator"));
        directory.write(INPUT_FILENAME, &RECORDING.repeat(1000));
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

    /// Run the CLI in this directory, with the profile, in small chunks.
    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_wa_flightbox_encrypt_file_cli"))
            .args(["-p", PROFILE_FILENAME, "--chunk-size", "100"])
            .args(arguments)
            .current_dir(&self.path)
            .output()
            .unwrap()
    }

    /// Run the CLI on the input file with `--format flightbox` and the output basename `out`.
    fn encrypt(&self, extra_arguments: &[&str]) -> Output {
        let mut arguments = vec![INPUT_FILENAME, "--format", "flightbox", "-o", "out"];
        arguments.extend_from_slice(extra_arguments);
        self.run(&arguments)
    }
}

impl Drop for WorkDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn has_cbor() -> bool {
    enabled_document_format_names().contains(&"cbor")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn sorted(names: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    names.sort();
    names
}

fn assert_success(output: &Output, flightbox_filename: &str) {
    assert!(output.status.success(), "{}", stderr_of(output));
    assert_eq!(stderr_of(output), "");
    assert_eq!(stdout_of(output).lines().collect::<Vec<_>>(), [flightbox_filename]);
}

fn assert_failure(output: &Output, error_line: &str) {
    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(output));
    assert_eq!(stdout_of(output), "");
    assert_eq!(stderr_of(output).lines().next(), Some(error_line));
}

#[test]
fn flightbox_file_is_the_only_output() {
    if !has_cbor() {
        return;
    }
    let directory = WorkDirectory::new("only_output");
    // --bundle has no effect
    for extra_arguments in [&[][..], &["--bundle"]] {
        let _ = std::fs::remove_file(directory.file(FLIGHTBOX_FILENAME));
        let output = directory.encrypt(extra_arguments);
        assert_success(&output, FLIGHTBOX_FILENAME);
        assert_eq!(
            directory.list(),
            sorted(&[INPUT_FILENAME, PROFILE_FILENAME, FLIGHTBOX_FILENAME])
        );
        let flightbox_file = directory.read(FLIGHTBOX_FILENAME);
        assert!(flightbox_file.starts_with(&LABEL));
        assert!(flightbox_file.len() > RECORDING.len() * 1000);
    }

    // From stdin, and from an empty input
    let output = Command::new(env!("CARGO_BIN_EXE_wa_flightbox_encrypt_file_cli"))
        .args(["-", "-p", PROFILE_FILENAME, "--format", "FlightBox", "-o", "piped"])
        .current_dir(&directory.path)
        .stdin(std::fs::File::open(directory.file(INPUT_FILENAME)).unwrap())
        .output()
        .unwrap();
    assert_success(&output, "piped.flightbox");
    directory.write("empty.bin", b"");
    assert_success(
        &directory.run(&["empty.bin", "--format", "flightbox"]),
        "empty.bin.flightbox",
    );
    assert!(directory.read("empty.bin.flightbox").starts_with(&LABEL));
}

#[test]
fn flightbox_file_names_follow_the_specification() {
    if !has_cbor() {
        return;
    }
    let directory = WorkDirectory::new("names");
    for (basename, flightbox_filename) in [
        ("Clip.FLIGHTBOX", "Clip.flightbox"),
        ("other.crypt.json", "other.flightbox"),
        ("input.bin", "input.bin.flightbox"),
    ] {
        let output = directory.run(&[INPUT_FILENAME, "--format", "flightbox", "-o", basename]);
        assert_success(&output, flightbox_filename);
    }
    // A flightbox suffix is stripped for the other formats too
    let cbor_output = directory.run(&[INPUT_FILENAME, "--format", "cbor", "-o", "clip.flightbox"]);
    assert!(cbor_output.status.success(), "{}", stderr_of(&cbor_output));
    assert!(directory.file("clip.crypt.cbor").exists());
    assert_failure(
        &directory.run(&[INPUT_FILENAME, "--format", "flightbox", "-o", ".FlightBox"]),
        "Error: invalid output basename",
    );
}

#[test]
fn leftover_recording_is_refused_without_force_and_replaced_with_it() {
    if !has_cbor() {
        return;
    }
    let directory = WorkDirectory::new("leftover");
    directory.write(TEMPORARY_FILENAME, b"unfinished recording");
    let output = directory.encrypt(&[]);
    assert_failure(
        &output,
        &format!("Error: {TEMPORARY_FILENAME} already exists (use --force to overwrite it)"),
    );
    assert_eq!(directory.read(TEMPORARY_FILENAME), b"unfinished recording");
    assert!(!directory.file(FLIGHTBOX_FILENAME).exists());

    let output = directory.encrypt(&["--force"]);
    assert_success(&output, FLIGHTBOX_FILENAME);
    assert_eq!(
        directory.list(),
        sorted(&[INPUT_FILENAME, PROFILE_FILENAME, FLIGHTBOX_FILENAME])
    );
}

/// Section 3.6, "Flightbox files" (GO-2): with `--force`, a leftover temporary file with the read-only attribute
/// is refused before it is deleted, and kept, with a single error line.
#[cfg(windows)]
#[test]
fn read_only_leftover_recording_is_kept_with_force() {
    if !has_cbor() {
        return;
    }
    let directory = WorkDirectory::new("read_only_leftover");
    directory.write(TEMPORARY_FILENAME, b"unfinished recording");
    let set_read_only = |is_read_only: bool| {
        let path = directory.file(TEMPORARY_FILENAME);
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(is_read_only);
        std::fs::set_permissions(&path, permissions).unwrap();
    };
    set_read_only(true);
    let output = directory.encrypt(&["--force"]);
    set_read_only(false);
    assert_failure(
        &output,
        &format!("Error: cannot replace {TEMPORARY_FILENAME} (read-only file)"),
    );
    assert_eq!(stderr_of(&output).lines().count(), 1, "{}", stderr_of(&output));
    assert_eq!(directory.read(TEMPORARY_FILENAME), b"unfinished recording");
    assert_eq!(
        directory.list(),
        sorted(&[INPUT_FILENAME, PROFILE_FILENAME, TEMPORARY_FILENAME])
    );
}

#[test]
fn existing_flightbox_file_is_refused_without_force_and_replaced_with_it() {
    if !has_cbor() {
        return;
    }
    let directory = WorkDirectory::new("existing");
    directory.write(FLIGHTBOX_FILENAME, b"previous recording");
    // A payload file next to it is neither refused nor deleted
    directory.write("out.flightbox.payload", b"unrelated");
    let output = directory.encrypt(&[]);
    assert_failure(
        &output,
        &format!("Error: {FLIGHTBOX_FILENAME} already exists (use --force to overwrite it)"),
    );
    assert_eq!(directory.read(FLIGHTBOX_FILENAME), b"previous recording");

    let output = directory.encrypt(&["--force", "--bundle"]);
    assert_success(&output, FLIGHTBOX_FILENAME);
    assert!(directory.read(FLIGHTBOX_FILENAME).starts_with(&LABEL));
    assert_eq!(directory.read("out.flightbox.payload"), b"unrelated");
    assert_eq!(
        directory.list(),
        sorted(&[
            INPUT_FILENAME,
            PROFILE_FILENAME,
            FLIGHTBOX_FILENAME,
            "out.flightbox.payload"
        ])
    );
}

#[test]
fn failed_forced_runs_keep_the_existing_flightbox_file_and_leave_no_temporary_file() {
    if !has_cbor() {
        return;
    }
    let directory = WorkDirectory::new("failures");
    // Rejected metadata: nothing is created, nor deleted
    directory.write(TEMPORARY_FILENAME, b"unfinished recording");
    directory.write("metadata.cbor", &[0x80]);
    let output = directory.encrypt(&["--force", "-m", "metadata.cbor"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_of(&output).starts_with("Error: cryptainer creation failed: "),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(directory.read(TEMPORARY_FILENAME), b"unfinished recording");
    std::fs::remove_file(directory.file(TEMPORARY_FILENAME)).unwrap();

    // A directory at the path of the flightbox file: the renaming fails once the file is written
    std::fs::create_dir(directory.file(FLIGHTBOX_FILENAME)).unwrap();
    let output = directory.encrypt(&["--force"]);
    assert_failure(&output, &format!("Error: cannot replace {FLIGHTBOX_FILENAME}"));
    assert!(directory.file(FLIGHTBOX_FILENAME).is_dir());
    assert!(!directory.file(TEMPORARY_FILENAME).exists());
    std::fs::remove_dir(directory.file(FLIGHTBOX_FILENAME)).unwrap();

    // A read-only flightbox file is not replaced (Windows)
    #[cfg(windows)]
    {
        directory.write(FLIGHTBOX_FILENAME, b"previous recording");
        let path = directory.file(FLIGHTBOX_FILENAME);
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions.clone()).unwrap();
        let output = directory.encrypt(&["--force"]);
        assert_failure(
            &output,
            &format!("Error: cannot replace {FLIGHTBOX_FILENAME} (read-only file)"),
        );
        assert_eq!(directory.read(FLIGHTBOX_FILENAME), b"previous recording");
        assert!(!directory.file(TEMPORARY_FILENAME).exists());
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&path, permissions).unwrap();
    }

    // A failure to read the payload, after the head is written (POSIX, where a directory can be opened)
    #[cfg(unix)]
    {
        directory.write(FLIGHTBOX_FILENAME, b"previous recording");
        std::fs::create_dir(directory.file("directory_input")).unwrap();
        let output = directory.run(&["directory_input", "--format", "flightbox", "-o", "out", "--force"]);
        assert_failure(&output, "Error: cannot read the input file directory_input");
        assert_eq!(directory.read(FLIGHTBOX_FILENAME), b"previous recording");
        assert!(!directory.file(TEMPORARY_FILENAME).exists());
    }
}

/// The temporary file has the permission bits of the file it replaces from its creation on, while the recording is
/// written, not only after the renaming, and keeps them as the flightbox file; exactly these bits, the umask
/// narrowing none of them (0666).
#[cfg(unix)]
#[test]
fn replaced_flightbox_file_keeps_its_permissions() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    if !has_cbor() {
        return;
    }
    for permissions in [0o600, 0o666] {
        let directory = WorkDirectory::new(&format!("permissions_{permissions:o}"));
        directory.write(FLIGHTBOX_FILENAME, b"previous recording");
        let path = directory.file(FLIGHTBOX_FILENAME);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(permissions)).unwrap();
        // The input is a pipe kept open, so the tool writes and commits the label and the head of the temporary file,
        // then waits for the payload
        let mut child = Command::new(env!("CARGO_BIN_EXE_wa_flightbox_encrypt_file_cli"))
            .args(["-p", PROFILE_FILENAME, "--chunk-size", "100", "-"])
            .args(["--format", "flightbox", "-o", "out", "--force"])
            .current_dir(&directory.path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let temporary_path = directory.file(TEMPORARY_FILENAME);
        let deadline = Instant::now() + Duration::from_secs(60);
        let is_written = || std::fs::metadata(&temporary_path).is_ok_and(|metadata| metadata.len() > 0);
        while !is_written() && Instant::now() < deadline && child.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let temporary_mode = std::fs::metadata(&temporary_path).map(|metadata| metadata.permissions().mode() & 0o777);
        let mut stdin = child.stdin.take().unwrap();
        // The tool may have failed already, closing the pipe
        let _ = stdin.write_all(&RECORDING.repeat(1000));
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert_eq!(temporary_mode.ok(), Some(permissions), "{}", stderr_of(&output));
        assert_success(&output, FLIGHTBOX_FILENAME);
        let final_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(final_mode, permissions);
    }
}

#[test]
fn outputs_being_inputs_are_refused() {
    if !has_cbor() {
        return;
    }
    let directory = WorkDirectory::new("inputs");
    directory.write("in.flightbox", &RECORDING.repeat(10));
    directory.write("x.flightbox~", &RECORDING.repeat(10));
    for (input_name, error_line) in [
        ("in.flightbox", "Error: the output file in.flightbox is the input file"),
        ("x.flightbox~", "Error: the output file x.flightbox~ is the input file"),
    ] {
        let basename = input_name.trim_end_matches('~');
        let output = directory.run(&[input_name, "--format", "flightbox", "-o", basename, "--force"]);
        assert_failure(&output, error_line);
        assert_eq!(directory.read(input_name), RECORDING.repeat(10));
    }
}

#[test]
fn format_errors_name_the_flightbox_format() {
    let directory = WorkDirectory::new("format_errors");
    let output = directory.encrypt(&["--format", "xml"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        stderr_of(&output).lines().next(),
        Some("Error: unknown format xml (json, cbor or flightbox)")
    );
    let help = directory.run(&["--help"]);
    let mut format_names = enabled_document_format_names();
    if has_cbor() {
        format_names.push("flightbox");
    }
    let formats_line = format!("Formats of this build: {}\n", format_names.join(" "));
    assert!(stdout_of(&help).ends_with(&formats_line), "{}", stdout_of(&help));
    if !has_cbor() {
        assert_failure(
            &directory.encrypt(&[]),
            "Error: this build does not support the flightbox format",
        );
        assert_eq!(directory.list(), sorted(&[INPUT_FILENAME, PROFILE_FILENAME]));
    }
}
