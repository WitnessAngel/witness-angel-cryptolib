# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Support of the interoperability tests of the flightbox encryptors against wacryptolib (design D13): builds,
corpus helpers.

They drive the test driver (wa_flightbox_test_driver) and the CLI (wa_flightbox_encrypt_file_cli) of the builds
listed in WA_FLIGHTBOX_C_BUILD_DIR, separated by os.pathsep (":" on POSIX): directories holding these two tools,
that is CMake build directories of the C library configured with -DWA_BUILD_TOOLS=ON -DBUILD_TESTING=ON, cargo
target directories of the Rust tools built with the test-driver feature (such as
ports/reimplementations/rust/target/debug), output directories of the Go tools (built by
"go build -tags wa_test_driver -o DIR/ ./cmd/..." in ports/reimplementations/go), directories of the wasm32-wasip1 build of the Rust tools
beside their Node.js launchers (<tool>.mjs, run by WA_FLIGHTBOX_NODE or "node"), the bin directory of the Java
host tools (ports/bindings/java/flightbox-host-tools/build/install/flightbox-host-tools/bin, start scripts run by the
JVM of JAVA_HOME, as <tool>.bat on Windows), or the SwiftPM bin directory of the Swift host tools
(ports/bindings/swift/host_tools). Each build reports its implementation ("c" when it does not say, "rust",
"go", "java" or "swift"), its crypto backend, its document formats, its target architecture ("native" when it does not say) and
the driver subcommands it offers (all of them when it does not say), through the "build-info" driver subcommand. A test
needing a subcommand that a build does not offer is skipped for that build (the Java driver offers only build-info,
load-profile and encrypt-cryptainer, the Swift one only build-info). A driver listing the "batch" subcommand (the Java one) runs all the calls of a
build after its build-info in one process, kept for the session, whose responses are those of single runs
(DriverBatchProcess); WA_FLIGHTBOX_NO_BATCH=1 runs one process per call instead. Every test is skipped when no build is
given.

Run from the repository root, e.g.:
    WA_FLIGHTBOX_C_BUILD_DIR=build_mbedtls:build_wolfcrypt pytest ports/reimplementations/c-language/tests/interop
"""

import atexit
import json
import os
import queue
import re
import struct
import subprocess
import sys
import tempfile
import threading
import weakref
from functools import lru_cache
from pathlib import Path


INTEROP_DIR = Path(__file__).resolve().parent
REPOSITORY_ROOT = INTEROP_DIR.parents[4]
COMPATIBILITY_ROOT = REPOSITORY_ROOT / "compatibility"
C_UNIT_TESTS_DIR = INTEROP_DIR.parent / "unit"

# Corpus helpers of wacryptolib's own compatibility tests, and the device profile helpers next to this file
for _path in (REPOSITORY_ROOT / "tests", INTEROP_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import _compatibility_corpus as corpus  # noqa: E402
import device_profile_test_helpers as profile_helpers  # noqa: E402

check_key_ciphertext_formats = corpus.check_key_ciphertext_formats

BUILD_DIR_ENVIRONMENT_VARIABLE = "WA_FLIGHTBOX_C_BUILD_DIR"
DRIVER_NAME = "wa_flightbox_test_driver"
CLI_NAME = "wa_flightbox_encrypt_file_cli"
DOCUMENT_FORMATS = ("json", "cbor")

# Bytes arguments of the driver are given in hex while they amount to this length at most in a command, else through
# files: a whole command line is limited to 32,767 characters on Windows (and a single argument to 128 KiB on Linux),
# which leaves about as much for the other arguments, paths included
MAXIMUM_INLINE_BYTES_ARGUMENTS_LENGTH = 8 * 1024

NODE_ENVIRONMENT_VARIABLE = "WA_FLIGHTBOX_NODE"

# The driver subcommand running many calls in one process (DriverBatchProcess), and the variable disabling its use
BATCH_SUBCOMMAND = "batch"
NO_BATCH_ENVIRONMENT_VARIABLE = "WA_FLIGHTBOX_NO_BATCH"

# Seconds given to a driver call or a CLI run
TOOL_TIMEOUT = 600

# Tests skipped for the wasm32-wasip1 builds, by test function name, with the reason: WASI has no device and inode
# numbers in stable Rust, so these builds compare lexically normalized absolute paths to detect an output being an
# input, and do not see through hard links or symbolic links
WASI_UNSUPPORTED_TESTS = {
    "test_outputs_being_inputs_refused": "an output given as a hard link to the input is not detected under WASI",
}

# Tests skipped for the Java host tools on Windows, by test function name, with the reason: the java launcher of
# Windows gets its arguments through the ANSI code page (main, not wmain), and no Java API gives the command line
# of the process, so the characters outside that code page reach the tools as "?"
JAVA_ON_WINDOWS_UNSUPPORTED_TESTS = {
    "test_non_ascii_paths": "the java launcher turns the arguments outside the ANSI code page into '?' on Windows",
    "test_output_names_in_nfc": "the java launcher turns U+0301, outside the ANSI code page, into '?' on Windows",
    "test_output_names_identical_across_ports": "the java launcher turns combining marks and conjoining jamo, outside "
    "the ANSI code page, into '?' on Windows",
}


# The batch processes of the session, stopped at its end
_BATCH_PROCESSES = weakref.WeakSet()


@atexit.register
def _stop_batch_processes():
    for batch_process in list(_BATCH_PROCESSES):
        batch_process.stop()


def _kill_process_tree(process):
    """Kill a process and its children: on Windows, the start script run by cmd.exe and its java process."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, timeout=60)
    process.kill()


def stop_process(process):
    """Kill a process started by CBuild.start_cli() (and its children), and wait for its end, as an interruption of
    the run would."""
    _kill_process_tree(process)
    process.wait(timeout=60)
    if process.stdin is not None:
        try:
            process.stdin.close()
        except OSError:  # A broken pipe
            pass


def list_data_streams(path) -> list:
    """The names of the NTFS data streams of a file (Windows only), such as "::$DATA" for its default stream and
    ":hidden:$DATA" for an alternate data stream, listed with FindFirstStreamW() and FindNextStreamW()."""
    import ctypes
    from ctypes import wintypes

    class _FindStreamData(ctypes.Structure):  # WIN32_FIND_STREAM_DATA
        _fields_ = [("StreamSize", ctypes.c_longlong), ("cStreamName", ctypes.c_wchar * (260 + 36))]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.FindFirstStreamW.restype = wintypes.HANDLE
    kernel32.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.FindNextStreamW.restype = wintypes.BOOL
    kernel32.FindClose.argtypes = [wintypes.HANDLE]
    data = _FindStreamData()
    handle = kernel32.FindFirstStreamW(str(path), 0, ctypes.byref(data), 0)  # FindStreamInfoStandard
    if handle == wintypes.HANDLE(-1).value:
        error = ctypes.get_last_error()
        if error == 38:  # ERROR_HANDLE_EOF: no stream at all
            return []
        raise ctypes.WinError(error)
    names = []
    try:
        while True:
            names.append(data.cStreamName)
            if not kernel32.FindNextStreamW(handle, ctypes.byref(data)):
                error = ctypes.get_last_error()
                if error != 38:
                    raise ctypes.WinError(error)
                return sorted(names)
    finally:
        kernel32.FindClose(handle)


def _read_exactly(stream, length) -> bytes:
    chunks = []
    while length:
        chunk = stream.read(length)
        if not chunk:
            raise EOFError
        chunks.append(chunk)
        length -= len(chunk)
    return b"".join(chunks)


class DriverBatchProcess:
    """A driver running in batch mode ("<driver> batch"), which runs driver calls one after the other in one process,
    giving each the exit code, stdout and stderr of a single run. Requests and responses are framed by 32-bit
    big-endian integers:

        request   argument count N, then N times: byte length, UTF-8 bytes of the argument
        response  exit code, byte length of stdout, stdout, byte length of stderr, stderr

    The process ends when its standard input is closed: by stop(), at the end of the Python process at the latest. It
    is started again by a call once it has ended, or once the current directory has changed (the process resolving
    relative paths against its own). A process that does not respond in time is killed, the call raising
    subprocess.TimeoutExpired as a single run does; one ending without responding makes the call raise RuntimeError
    with its exit code and standard error, the next call starting another."""

    def __init__(self, driver_command):
        self.command = [*driver_command, BATCH_SUBCOMMAND]
        self.start_count = 0
        self._lock = threading.Lock()
        self._process = None
        self._responses = None
        self._stderr_file = None
        self._working_dir = None
        _BATCH_PROCESSES.add(self)

    @property
    def pid(self):
        """The process identifier of the running process, None when there is none."""
        return None if self._process is None else self._process.pid

    def _start(self):
        self._stderr_file = tempfile.TemporaryFile()
        self._working_dir = os.getcwd()
        self._process = subprocess.Popen(
            self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._stderr_file
        )
        # The responses are read by a thread, so that a call can time out on any platform
        self._responses = queue.Queue()
        reader = threading.Thread(
            target=self._read_responses, args=(self._process.stdout, self._responses), daemon=True
        )
        reader.start()
        self.start_count += 1

    @staticmethod
    def _read_responses(stream, responses):
        """Put each response read from stream in responses, then None once the stream ends or breaks."""
        try:
            while True:
                (exit_code,) = struct.unpack(">i", _read_exactly(stream, 4))
                stdout = _read_exactly(stream, struct.unpack(">I", _read_exactly(stream, 4))[0])
                stderr = _read_exactly(stream, struct.unpack(">I", _read_exactly(stream, 4))[0])
                responses.put((exit_code, stdout, stderr))
        except (EOFError, OSError, ValueError):
            responses.put(None)

    def _read_stderr(self) -> str:
        try:
            self._stderr_file.seek(0)
            return self._stderr_file.read().decode(errors="replace")
        except (OSError, ValueError):
            return ""

    def stop(self, kill=False):
        """End the running process, if any: close its standard input and wait for its end, or kill it."""
        process, self._process = self._process, None
        if process is None:
            return
        try:
            process.stdin.close()
        except OSError:
            pass
        if not kill:
            try:
                process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                kill = True
        if kill:
            _kill_process_tree(process)
            process.wait(timeout=60)
        self._stderr_file.close()

    @staticmethod
    def encode_request(arguments) -> bytes:
        parts = [struct.pack(">I", len(arguments))]
        for argument in arguments:
            data = str(argument).encode("utf-8")
            parts += [struct.pack(">I", len(data)), data]
        return b"".join(parts)

    def run(self, arguments, timeout=TOOL_TIMEOUT) -> tuple:
        """(exit code, stdout, stderr) of a driver call with these command line arguments (strings)."""
        request = self.encode_request(arguments)
        with self._lock:
            if self._process is not None and (self._process.poll() is not None or os.getcwd() != self._working_dir):
                self.stop()
            if self._process is None:
                self._start()
            try:
                self._process.stdin.write(request)
                self._process.stdin.flush()
            except OSError:
                pass  # The process has ended, and so have its responses
            try:
                response = self._responses.get(timeout=timeout)
            except queue.Empty:
                self.stop(kill=True)
                raise subprocess.TimeoutExpired([*self.command, *arguments], timeout) from None
            if response is None:
                stderr = self._read_stderr()
                process = self._process
                self.stop(kill=True)
                raise RuntimeError(
                    "the driver batch process %s ended without responding to %s (exit code %s): %s"
                    % (self.command, list(arguments[:3]), process.returncode, stderr)
                )
            return response


class CBuild:
    """A build directory of the C library, or of the Rust, Go, Java or Swift tools, with its tools, implementation ("c",
    "rust", "go", "java" or "swift"), crypto backend, enabled document formats and driver subcommands."""

    # The process running the driver calls of a build offering the batch mode, started by the first of them
    _batch_process = None

    def __init__(self, build_dir: Path):
        self.build_dir = build_dir
        self.target_architecture = "native"
        self.subcommands = None
        self.driver_command = self._find_executable(DRIVER_NAME)
        self.cli_command = self._find_executable(CLI_NAME)
        build_info = self.run_driver("build-info")
        # Every driver reports its implementation (the default is for C drivers built before it did); native drivers
        # report no target architecture
        self.implementation = build_info.get("implementation", "c")
        self.backend = build_info["backend"]
        self.document_formats = tuple(build_info["document_formats"])
        self.target_architecture = build_info.get("target_architecture", "native")
        # The C, Rust and Go drivers offer every subcommand, and do not list them
        subcommands = build_info.get("subcommands")
        self.subcommands = None if subcommands is None else tuple(subcommands)

    def _find_executable(self, name) -> list:
        """The command running a tool: its executable or start script, or node with its launcher. On Windows, an
        executable or a batch file (the start script of the Java tools) comes before a file without extension (such
        as the POSIX start script of the Java tools, which Windows cannot run)."""
        if os.name == "nt":
            candidate_names = (name + ".exe", name + ".bat", name)
        else:
            candidate_names = (name, name + ".exe")
        for candidate in (self.build_dir / candidate_name for candidate_name in candidate_names):
            if candidate.is_file():
                return [str(candidate)]
        launcher = self.build_dir / (name + ".mjs")
        if launcher.is_file():
            return [os.environ.get(NODE_ENVIRONMENT_VARIABLE) or "node", "--no-warnings", str(launcher)]
        raise RuntimeError(
            "%s not found in %s (C: configure with -DWA_BUILD_TOOLS=ON -DBUILD_TESTING=ON; Rust: build "
            "wa_flightbox_host_tools --features test-driver; Go: go build -tags wa_test_driver -o DIR/ ./cmd/... "
            "in ports/reimplementations/go; Java: gradlew "
            ":flightbox-host-tools:installDist in ports/bindings/java; Swift: swift build in "
            "ports/bindings/swift/host_tools)"
            % (name, self.build_dir)
        )

    @property
    def identity(self):
        """What two builds must differ by to be worth comparing: (implementation, backend), the implementation being
        qualified by the target architecture when not native (as "rust-wasm32"), the tests formatting it as a pair."""
        if self.target_architecture == "native":
            return (self.implementation, self.backend)
        return ("%s-%s" % (self.implementation, self.target_architecture), self.backend)

    def _skip_if_unsupported(self):
        """Skip the running test if this build cannot pass it (WASI_UNSUPPORTED_TESTS,
        JAVA_ON_WINDOWS_UNSUPPORTED_TESTS)."""
        if self.target_architecture != "native":
            unsupported_tests, label = WASI_UNSUPPORTED_TESTS, self.target_architecture
        elif getattr(self, "implementation", None) == "java" and os.name == "nt":
            unsupported_tests, label = JAVA_ON_WINDOWS_UNSUPPORTED_TESTS, "java"
        else:
            return
        current_test = os.environ.get("PYTEST_CURRENT_TEST", "")
        test_name = re.sub(r"\[.*$", "", current_test.split("::")[-1].split(" ")[0])
        if test_name in unsupported_tests:
            import pytest

            pytest.skip("%s build: %s" % (label, unsupported_tests[test_name]))

    def has_subcommand(self, subcommand) -> bool:
        """Whether the driver of this build offers a subcommand."""
        return self.subcommands is None or subcommand in self.subcommands

    def skip_unless_subcommand(self, subcommand):
        """Skip the running test if the driver of this build does not offer a subcommand that the test needs."""
        if not self.has_subcommand(subcommand):
            import pytest

            pytest.skip("%s build: no %s driver subcommand" % (self.implementation, subcommand))

    @property
    def offers_batch_mode(self) -> bool:
        """Whether the driver lists the batch subcommand: the C, Rust and Go drivers, which do not list their
        subcommands, have none."""
        return self.subcommands is not None and BATCH_SUBCOMMAND in self.subcommands

    def _uses_batch_mode(self, command_arguments) -> bool:
        """Whether a driver call goes to the batch process: not when disabled, nor for a call reading the standard
        input ("-"), which carries the requests of that process."""
        return (
            self.offers_batch_mode
            and os.environ.get(NO_BATCH_ENVIRONMENT_VARIABLE, "") in ("", "0")
            and "-" not in command_arguments
        )

    @property
    def is_c_implementation(self):
        return self.implementation == "c"

    @property
    def name(self):
        prefix = "" if self.is_c_implementation else self.implementation + "-"
        if self.target_architecture != "native":
            prefix += self.target_architecture + "-"
        return "%s%s-%s" % (prefix, self.backend.lower(), "+".join(self.document_formats))

    def run_driver(self, *arguments) -> dict:
        """Run a driver subcommand, and return its JSON output (the subcommand ran, whatever its status).

        Arguments are strings (short hex ones included) or paths; bytes are passed in hex, or through temporary
        files ("@FILE") beyond the command line limits: what may be long is to be given as bytes. The running test is
        skipped when the driver does not offer the subcommand. A driver offering the batch mode runs the call in its
        batch process, with the same result."""
        self.skip_unless_subcommand(str(arguments[0]))
        self._skip_if_unsupported()
        with tempfile.TemporaryDirectory() as temporary_dir:
            command_arguments = self.get_driver_command_arguments(arguments, temporary_dir)
            if self._uses_batch_mode(command_arguments):
                if self._batch_process is None:
                    self._batch_process = DriverBatchProcess(self.driver_command)
                returncode, stdout, stderr = self._batch_process.run(command_arguments, timeout=TOOL_TIMEOUT)
            else:
                process = subprocess.run(
                    [*self.driver_command, *command_arguments], capture_output=True, timeout=TOOL_TIMEOUT
                )
                returncode, stdout, stderr = process.returncode, process.stdout, process.stderr
        assert returncode == 0, (arguments[:3], returncode, stderr.decode(errors="replace"))
        return json.loads(stdout)

    @staticmethod
    def get_driver_command_arguments(arguments, temporary_dir) -> list:
        """The command line arguments of a driver subcommand, bytes being in hex within the inline budget of the
        command, and written to files of temporary_dir beyond."""
        command_arguments = []
        inline_length = 0
        for index, argument in enumerate(arguments):
            if isinstance(argument, bytes):
                if inline_length + len(argument) <= MAXIMUM_INLINE_BYTES_ARGUMENTS_LENGTH:
                    inline_length += len(argument)
                    argument = argument.hex()
                else:
                    argument_path = Path(temporary_dir) / ("argument_%d.bin" % index)
                    argument_path.write_bytes(argument)
                    argument = "@" + str(argument_path)
            command_arguments.append(str(argument))
        return command_arguments

    def run_cli(self, *arguments, cwd=None, input_bytes=None) -> subprocess.CompletedProcess:
        self._skip_if_unsupported()
        return subprocess.run(
            [*self.cli_command, *map(str, arguments)],
            capture_output=True,
            cwd=cwd,
            input=input_bytes,
            timeout=TOOL_TIMEOUT,
        )

    def start_cli(self, *arguments, cwd, stdout_path, stderr_path) -> subprocess.Popen:
        """Start the CLI with stdin as a pipe, and stdout and stderr written to files, and return its process: to be
        stopped with stop_process(), or waited for (TOOL_TIMEOUT) once its stdin is closed."""
        self._skip_if_unsupported()
        with open(stdout_path, "wb") as stdout_file, open(stderr_path, "wb") as stderr_file:
            return subprocess.Popen(
                [*self.cli_command, *map(str, arguments)],
                stdin=subprocess.PIPE,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=cwd,
            )

    def __repr__(self):
        return "<CBuild %s at %s>" % (self.name, self.build_dir)


@lru_cache(maxsize=None)
def get_c_builds() -> tuple:
    """The builds listed in WA_FLIGHTBOX_C_BUILD_DIR, in the given order (an error for a listed but unusable one)."""
    value = os.environ.get(BUILD_DIR_ENVIRONMENT_VARIABLE, "").strip()
    if not value:
        return ()
    return tuple(CBuild(Path(build_dir).resolve()) for build_dir in value.split(os.pathsep) if build_dir.strip())


def get_c_builds_by_identity(subcommand) -> dict:
    """The first build of each identity (implementation and target architecture, backend) having both document
    formats and offering a driver subcommand: a build without it (the Swift one) would have the running test skipped
    for the others too."""
    builds = {}
    for c_build in get_c_builds():
        if set(c_build.document_formats) == set(DOCUMENT_FORMATS) and c_build.has_subcommand(subcommand):
            builds.setdefault(c_build.identity, c_build)
    return builds


# CORPUS HELPERS #


def load_corpus_cryptoconf(relative_path: str):
    """(cryptoconf, sidecar, keystore pool dir) of a corpus cryptoconf, e.g. "2026_current/05_shamir_authenticators.
    cryptoconf" (relative to compatibility/cryptoconfs)."""
    asset_path = COMPATIBILITY_ROOT / "cryptoconfs" / relative_path
    sidecar_path = corpus.get_sidecar_path(asset_path)
    sidecar = corpus.load_sidecar(sidecar_path)
    cryptoconf = corpus.load_document_asset(sidecar_path)
    pool_dir = corpus.resolve_relpath(sidecar_path, sidecar["keystore_pool"])
    return cryptoconf, sidecar, pool_dir


def has_signatures(cryptoconf: dict) -> bool:
    """Whether a cryptoconf has a payload plaintext signature or a payload ciphertext signature (legacy key name
    included), which the C encryptor rejects."""
    if cryptoconf.get("payload_plaintext_signatures"):
        return True
    return any(
        layer.get("payload_ciphertext_signatures") or layer.get("payload_signatures")
        for layer in cryptoconf["payload_cipher_layers"]
    )


@lru_cache(maxsize=None)
def get_valid_corpus_cryptoconfs() -> tuple:
    """Every valid cryptoconf of the corpus, all generations and both serializations of the WA-CBOR pairs, as sorted
    (profile name, path relative to compatibility/cryptoconfs) pairs. Names are "<generation without its year>_<asset
    stem>", plus "_cbor" or "_json" for an asset whose other serialization is also in the corpus."""
    cryptoconfs_dir = COMPATIBILITY_ROOT / "cryptoconfs"
    asset_paths = []
    for sidecar_path in corpus.iter_sidecar_paths(cryptoconfs_dir):
        if corpus.load_sidecar(sidecar_path)["expected_valid"]:
            asset_paths.append(corpus.get_asset_path(sidecar_path))
    stems = [(path.parent.name, path.name.split(".")[0]) for path in asset_paths]
    result = []
    for path, stem in zip(asset_paths, stems):
        generation, asset_stem = stem
        name = "%s_%s" % (generation.split("_", 1)[1], asset_stem)
        if stems.count(stem) > 1:
            name += "_" + ("cbor" if path.name.endswith(".cbor") else "json")
        result.append((name, path.relative_to(cryptoconfs_dir).as_posix()))
    names = [name for name, _relative_path in result]
    assert len(set(names)) == len(names), names
    return tuple(sorted(result))


def export_device_profile_bytes(cryptoconf: dict, keystore_pool_dir: Path) -> bytes:
    """A device profile made by the export script (which validates the cryptoconf and keys)."""
    from wacryptolib.utilities import dump_to_cbor_bytes

    export_script = profile_helpers.import_export_script()
    return dump_to_cbor_bytes(export_script.build_device_profile(cryptoconf, keystore_pool_dir))


def copy_keystore_pool_dir(pool_dir: Path, work_dir: Path) -> Path:
    """A fresh copy of a corpus pool directory, in work_dir."""
    import shutil

    target_dir = Path(work_dir) / ("pool-%d" % len(list(Path(work_dir).glob("pool-*"))))
    shutil.copytree(pool_dir, target_dir)
    return target_dir


def copy_keystore_pool(pool_dir: Path, work_dir: Path):
    """A FilesystemKeystorePool over a fresh copy of a corpus pool."""
    from wacryptolib.keystore import FilesystemKeystorePool

    return FilesystemKeystorePool(copy_keystore_pool_dir(pool_dir, work_dir))


def get_tree_shape(tree):
    """The shape of a document tree: maps and lists kept, scalars replaced by their type name (byte strings, UUIDs,
    datetimes and integers compared by type only)."""
    if isinstance(tree, dict):
        return {key: get_tree_shape(value) for key, value in tree.items()}
    if isinstance(tree, list):
        return [get_tree_shape(item) for item in tree]
    if isinstance(tree, str):
        return tree
    return type(tree).__name__
