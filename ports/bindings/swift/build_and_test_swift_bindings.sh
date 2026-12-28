#!/usr/bin/env bash
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build and test the Swift layer WAFlightbox (OpenSpec change add-java-swift-flightbox-bindings, design D13 and
# D15), on Linux or macOS, in this order:
#   1. tools and their versions;
#   2. the comparison of the crates locked by ports/bindings/native_rust_ffi/Cargo.lock with those of the Rust
#      workspace (ports/bindings/scripts/compare_locked_crate_versions.py), then the native library, in a release and
#      a test-support variant, with the release check of both:
#      - on Linux, the static libraries of wa_flightbox_ffi (cargo feature c-abi), copied to
#        build/native/linux/VARIANT/, where Package.swift finds the test-support one;
#      - on macOS, the XCFrameworks of build_xcframework.sh;
#   3. the trap lint of Sources/ and host_tools/Sources/ (check_no_trapping_code.py), after its self-test, the
#      required-reason API audit of the Swift sources of Sources/ against PrivacyInfo.xcprivacy
#      (audit_required_reason_apis.py --sources-only), after its self-test, and the retired API names check of the
#      public declarations (scripts/flightbox/check_retired_api_names.py --tree swift);
#   4. swift build of the library, then of the tests, in the Swift 6 language mode, refusing any warning;
#   5. swift test, writing the cryptainers of the outputs test into <build root>/binding_outputs;
#   6. swift test under the Thread Sanitizer;
#   7. the host tools (host_tools/, OpenSpec change add-swift-flightbox-cli): their build, refusing any warning, and
#      their tests; their directory is written to <build root>/interop_build_dirs.txt;
#   8. when the Python interpreter has wacryptolib's dependencies, the wacryptolib decryption of the cryptainers and
#      flightbox files of the Swift tests and of the command-line tool (--format flightbox included), its messages
#      compared with those of the Rust tool (ports/bindings/tests/test_binding_outputs_decryption.py), and the
#      interoperability suite over the host tools, flightbox files included (test_flightbox_file_interop.py);
#   9. on macOS only, xcodebuild: the tests on an iOS simulator, and the link of the tests for an iOS device.
# Linux is where the layer is developed and tested, not a platform it is delivered for (design, Implementation
# notes of the Swift layer). Every step passes on macOS 27.3 with Xcode 27.3 (2026-12-19).
#
# A step whose tool is missing is skipped with a message, unless WA_REQUIRE_ALL_STEPS=1. A failing step is reported
# and the next independent steps still run; the script then exits with status 1, listing every failed step.
#
# Environment variables (all optional):
#   WA_BUILD_ROOT            directory of the builds (default: ports/bindings/swift/build)
#   WA_SWIFT_SCRATCH_PATH    SwiftPM scratch directory (default: <build root>/swiftpm); the Thread Sanitizer build
#                            uses the same path with a -thread-sanitizer suffix
#   WA_CARGO_TARGET_DIR      cargo target directory on Linux (default: <build root>/cargo); the test-support build
#                            uses the same path with a -test-support suffix
#   WA_SWIFT                 the swift driver (default: swift)
#   WA_PYTHON                Python 3.11+ interpreter for steps 3 and 8 (default: python3)
#   WA_IOS_SIMULATOR_DESTINATION  xcodebuild destination of step 9 (default: platform=iOS Simulator,name=iPhone 17)
#   WA_REQUIRE_ALL_STEPS     1 to fail instead of skipping a step (CI)
#   WA_SKIP_THREAD_SANITIZER 1 to skip step 6

set -uo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY_DIR="$(cd "$SOURCE_DIR/../../.." && pwd)"
RUST_FFI_DIR="$REPOSITORY_DIR/ports/bindings/native_rust_ffi"
BUILD_ROOT="${WA_BUILD_ROOT:-$SOURCE_DIR/build}"
mkdir -p "$BUILD_ROOT"
BUILD_ROOT="$(cd "$BUILD_ROOT" && pwd)"
SCRATCH_PATH="${WA_SWIFT_SCRATCH_PATH:-$BUILD_ROOT/swiftpm}"
CARGO_TARGET_ROOT="${WA_CARGO_TARGET_DIR:-$BUILD_ROOT/cargo}"
SWIFT="${WA_SWIFT:-swift}"
PYTHON="${WA_PYTHON:-python3}"
IOS_SIMULATOR_DESTINATION="${WA_IOS_SIMULATOR_DESTINATION:-platform=iOS Simulator,name=iPhone 17}"
REQUIRE_ALL_STEPS="${WA_REQUIRE_ALL_STEPS:-0}"
BINDING_OUTPUTS_DIR="$BUILD_ROOT/binding_outputs"
# Where Package.swift finds the static libraries on Linux
LINUX_NATIVE_DIR="$SOURCE_DIR/build/native/linux"
case "$(uname -s)" in
    Darwin) IS_MACOS=1 ;;
    *) IS_MACOS=0 ;;
esac

log_step() {
    echo
    echo "======== $* ========"
}

RUN_STEPS=()
SKIPPED_STEPS=()
FAILED_STEPS=()

# skip_step REASON ; fails instead when every step is required
skip_step() {
    if [ "$REQUIRE_ALL_STEPS" = "1" ]; then
        echo "FAILED (WA_REQUIRE_ALL_STEPS=1): $*" >&2
        FAILED_STEPS+=("$* (required)")
    else
        echo "SKIPPED: $*"
        SKIPPED_STEPS+=("$*")
    fi
}

# run_step NAME COMMAND... ; runs the command, records its result, and returns its status
run_step() {
    local name="$1"
    shift
    log_step "$name"
    if "$@"; then
        echo "OK: $name"
        RUN_STEPS+=("$name")
        return 0
    else
        local status=$?
        echo "FAILED: $name (status $status)" >&2
        FAILED_STEPS+=("$name")
        return "$status"
    fi
}

finish() {
    echo
    echo "======== Summary ========"
    local step
    for step in "${RUN_STEPS[@]+"${RUN_STEPS[@]}"}"; do echo "run:     $step"; done
    for step in "${SKIPPED_STEPS[@]+"${SKIPPED_STEPS[@]}"}"; do echo "skipped: $step"; done
    for step in "${FAILED_STEPS[@]+"${FAILED_STEPS[@]}"}"; do echo "FAILED:  $step"; done
    echo "${#RUN_STEPS[@]} steps run, ${#SKIPPED_STEPS[@]} skipped, ${#FAILED_STEPS[@]} failed"
    [ "${#FAILED_STEPS[@]}" -eq 0 ] || exit 1
    exit 0
}

has_tool() {
    command -v "$1" >/dev/null 2>&1
}

# 1. TOOLS #

log_step "Tools"
for tool in cargo "$SWIFT" "$PYTHON"; do
    if ! has_tool "$tool"; then
        echo "error: '$tool' not found (see the environment variables at the top of $0)" >&2
        exit 1
    fi
done
"$SWIFT" --version 2>&1 | head -n 1
(cd "$RUST_FFI_DIR" && cargo --version && rustc --version)
"$PYTHON" --version

# 2. NATIVE LIBRARY #

# build_linux_static_library VARIANT FEATURES TARGET_DIRECTORY
build_linux_static_library() {
    local variant="$1" features="$2" target_directory="$3"
    (cd "$RUST_FFI_DIR" && CARGO_TARGET_DIR="$target_directory" cargo build --locked --release --features "$features") ||
        return 1
    # The library alone in its directory, where the linker cannot pick the shared library of the same name
    rm -rf "${LINUX_NATIVE_DIR:?}/$variant"
    mkdir -p "$LINUX_NATIVE_DIR/$variant"
    cp "$target_directory/release/libwa_flightbox_ffi.a" "$LINUX_NATIVE_DIR/$variant/"
    ls -l "$LINUX_NATIVE_DIR/$variant/libwa_flightbox_ffi.a"
}

build_linux_static_libraries() {
    build_linux_static_library release c-abi "$CARGO_TARGET_ROOT" &&
        build_linux_static_library test-support c-abi,test-support "$CARGO_TARGET_ROOT-test-support" &&
        bash "$RUST_FFI_DIR/build_native_libraries.sh" check-release "$LINUX_NATIVE_DIR/release/libwa_flightbox_ffi.a" &&
        bash "$RUST_FFI_DIR/build_native_libraries.sh" check-test-support \
            "$LINUX_NATIVE_DIR/test-support/libwa_flightbox_ffi.a"
}

# The FFI crate builds the Rust library with the dependencies its tests ran with (rust-flightbox-ffi, "Dependencies of
# the FFI layer"); a difference fails the script, and the native library is still built
run_step "Lockfile comparison of the FFI crate with the Rust workspace" "$PYTHON" -I \
    "$REPOSITORY_DIR/ports/bindings/scripts/compare_locked_crate_versions.py" "$RUST_FFI_DIR/Cargo.lock"
if [ "$IS_MACOS" = "1" ]; then
    run_step "XCFrameworks (build_xcframework.sh)" bash "$SOURCE_DIR/build_xcframework.sh" build
else
    run_step "Linux static libraries of wa_flightbox_ffi" build_linux_static_libraries
fi
NATIVE_STATUS=$?

# 3. TRAP LINT #

run_step "Trap lint self-test" "$PYTHON" -I "$SOURCE_DIR/check_no_trapping_code.py" --self-test
run_step "Trap lint of Sources/" "$PYTHON" -I "$SOURCE_DIR/check_no_trapping_code.py" "$SOURCE_DIR/Sources"
run_step "Trap lint of host_tools/Sources/" "$PYTHON" -I "$SOURCE_DIR/check_no_trapping_code.py" \
    "$SOURCE_DIR/host_tools/Sources"
# The Swift sources alone, on every host: the libraries are audited on macOS (README, "Privacy manifest")
run_step "Required-reason API audit self-test" "$PYTHON" -I "$SOURCE_DIR/audit_required_reason_apis.py" --self-test
run_step "Required-reason API audit of Sources/" "$PYTHON" -I "$SOURCE_DIR/audit_required_reason_apis.py" \
    --sources-only --sources "$SOURCE_DIR/Sources" --manifest "$SOURCE_DIR/Sources/WAFlightbox/PrivacyInfo.xcprivacy"
# The names that the unified encryptor API replaced must not come back in the public declarations
run_step "Retired API names check" "$PYTHON" -I "$REPOSITORY_DIR/scripts/flightbox/check_retired_api_names.py" \
    --tree swift

# 4. SWIFT BUILD #

# build_package_without_warnings PACKAGE_DIRECTORY SCRATCH_PATH LOG ARGUMENTS... ; swift build, failing on any warning of
# its output
build_package_without_warnings() {
    local package_directory="$1" scratch_path="$2" log="$3"
    shift 3
    (cd "$package_directory" && "$SWIFT" build --scratch-path "$scratch_path" "$@") 2>&1 | tee "$log"
    local status="${PIPESTATUS[0]}"
    [ "$status" -eq 0 ] || return "$status"
    if grep -E -q "warning:" "$log"; then
        echo "error: the build printed warnings:" >&2
        grep -E "warning:" "$log" | sort -u >&2
        return 1
    fi
}

# swift_build_without_warnings LOG ARGUMENTS... ; the same for the package of the library
swift_build_without_warnings() {
    build_package_without_warnings "$SOURCE_DIR" "$SCRATCH_PATH" "$@"
}

if [ "$NATIVE_STATUS" -ne 0 ]; then
    skip_step "Swift build and tests: the native library step failed"
    finish
fi
# The release XCFramework for the library build, the test-support one for the tests (Package.swift, on macOS)
build_library() {
    WA_FLIGHTBOX_FFI_VARIANT=release swift_build_without_warnings "$BUILD_ROOT/swift_build_library.log" \
        --target WAFlightbox
}
run_step "swift build of the library (release native library, Swift 6 mode, no warnings)" build_library
export WA_FLIGHTBOX_FFI_VARIANT=test-support
if ! run_step "swift build of the tests (test-support native library, no warnings)" \
    swift_build_without_warnings "$BUILD_ROOT/swift_build_tests.log" --build-tests; then
    finish
fi

# 5. SWIFT TEST #

run_swift_tests() {
    rm -rf "$BINDING_OUTPUTS_DIR"
    mkdir -p "$BINDING_OUTPUTS_DIR"
    (cd "$SOURCE_DIR" && WA_BINDING_OUTPUTS_DIR="$BINDING_OUTPUTS_DIR" \
        "$SWIFT" test --scratch-path "$SCRATCH_PATH" --parallel) &&
        [ -f "$BINDING_OUTPUTS_DIR/manifest.json" ]
}
run_step "swift test" run_swift_tests
SWIFT_TEST_STATUS=$?

# 6. THREAD SANITIZER #

run_thread_sanitizer_tests() {
    (cd "$SOURCE_DIR" && "$SWIFT" test --scratch-path "$SCRATCH_PATH-thread-sanitizer" --sanitize=thread)
}
if [ "${WA_SKIP_THREAD_SANITIZER:-0}" = "1" ]; then
    skip_step "swift test under the Thread Sanitizer: WA_SKIP_THREAD_SANITIZER=1"
else
    run_step "swift test under the Thread Sanitizer" run_thread_sanitizer_tests
fi

# 7. HOST TOOLS #

# Over the test-support native library, WA_FLIGHTBOX_FFI_VARIANT being exported above
HOST_TOOLS_DIR="$SOURCE_DIR/host_tools"
HOST_TOOLS_SCRATCH_PATH="$SCRATCH_PATH-host-tools"
HOST_TOOLS_BIN_DIR=""
build_host_tools() {
    build_package_without_warnings "$HOST_TOOLS_DIR" "$HOST_TOOLS_SCRATCH_PATH" "$BUILD_ROOT/swift_build_host_tools.log" \
        --build-tests || return 1
    HOST_TOOLS_BIN_DIR="$(cd "$HOST_TOOLS_DIR" &&
        "$SWIFT" build --scratch-path "$HOST_TOOLS_SCRATCH_PATH" --show-bin-path)" || return 1
    [ -x "$HOST_TOOLS_BIN_DIR/wa_flightbox_encrypt_file_cli" ] &&
        [ -x "$HOST_TOOLS_BIN_DIR/wa_flightbox_test_driver" ] || return 1
    echo "$HOST_TOOLS_BIN_DIR" > "$BUILD_ROOT/interop_build_dirs.txt"
}
run_host_tools_tests() {
    (cd "$HOST_TOOLS_DIR" && "$SWIFT" test --scratch-path "$HOST_TOOLS_SCRATCH_PATH")
}
rm -f "$BUILD_ROOT/interop_build_dirs.txt"
run_step "swift build of the host tools (no warnings)" build_host_tools
HOST_TOOLS_STATUS=$?
if [ "$HOST_TOOLS_STATUS" -eq 0 ]; then
    run_step "swift test of the host tools" run_host_tools_tests
else
    skip_step "swift test of the host tools: their build failed"
fi

# 8. CHECKS BY WACRYPTOLIB #

# The check also encrypts files with the Rust command-line tool, built here (already done under tox) unless
# WA_RUST_ENCRYPT_FILE_CLI names one, and with the Swift one
run_decryption_check() {
    local rust_cli="${WA_RUST_ENCRYPT_FILE_CLI:-}"
    if [ -z "$rust_cli" ]; then
        (cd "$REPOSITORY_DIR/ports/reimplementations/rust" && CARGO_TARGET_DIR="$BUILD_ROOT/native_rust" \
            cargo build --locked -p wa_flightbox_host_tools --features test-driver) || return 1
        rust_cli="$BUILD_ROOT/native_rust/debug/wa_flightbox_encrypt_file_cli"
    fi
    (cd "$REPOSITORY_DIR" && PYTHONPATH="$REPOSITORY_DIR/src${PYTHONPATH:+:$PYTHONPATH}" \
        WA_BINDING_OUTPUTS_DIR="$BINDING_OUTPUTS_DIR" WA_RUST_ENCRYPT_FILE_CLI="$rust_cli" \
        WA_SWIFT_ENCRYPT_FILE_CLI="${HOST_TOOLS_BIN_DIR:+$HOST_TOOLS_BIN_DIR/wa_flightbox_encrypt_file_cli}" \
        "$PYTHON" -m pytest -q ports/bindings/tests/test_binding_outputs_decryption.py)
}
# The tests needing a driver subcommand other than build-info are skipped by the suite
run_interoperability_suite() {
    (cd "$REPOSITORY_DIR" && PYTHONPATH="$REPOSITORY_DIR/src${PYTHONPATH:+:$PYTHONPATH}" \
        WA_FLIGHTBOX_C_BUILD_DIR="$HOST_TOOLS_BIN_DIR" \
        "$PYTHON" -m pytest -q ports/reimplementations/c-language/tests/interop)
}
if ! (cd "$REPOSITORY_DIR" && PYTHONPATH="$REPOSITORY_DIR/src" "$PYTHON" -c "import pytest, wacryptolib.cryptainer") \
    >/dev/null 2>&1; then
    skip_step "checks by wacryptolib: $PYTHON lacks pytest or wacryptolib's dependencies (run it with tox)"
else
    if [ "$SWIFT_TEST_STATUS" -ne 0 ]; then
        skip_step "wacryptolib decryption: swift test failed"
    else
        run_step "wacryptolib decryption of the Swift outputs" run_decryption_check
    fi
    if [ "$HOST_TOOLS_STATUS" -ne 0 ]; then
        skip_step "interoperability suite: the build of the host tools failed"
    else
        run_step "interoperability suite over the Swift host tools" run_interoperability_suite
    fi
fi

# 9. XCODEBUILD (macOS) #

run_simulator_tests() {
    (cd "$SOURCE_DIR" && xcodebuild test -scheme WAFlightbox -destination "$IOS_SIMULATOR_DESTINATION" \
        -derivedDataPath "$BUILD_ROOT/xcodebuild-simulator")
}
link_device_tests() {
    (cd "$SOURCE_DIR" && xcodebuild build-for-testing -scheme WAFlightbox -destination "generic/platform=iOS" \
        -derivedDataPath "$BUILD_ROOT/xcodebuild-device" CODE_SIGNING_ALLOWED=NO)
}
if [ "$IS_MACOS" = "0" ]; then
    echo "xcodebuild steps: not applicable on Linux"
elif has_tool xcodebuild; then
    run_step "xcodebuild test on an iOS simulator" run_simulator_tests
    run_step "xcodebuild build-for-testing for an iOS device (arm64 link)" link_device_tests
else
    skip_step "xcodebuild on an iOS simulator and for an iOS device: xcodebuild not found"
fi

finish
