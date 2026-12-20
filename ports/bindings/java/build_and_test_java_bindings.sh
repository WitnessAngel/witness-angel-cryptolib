#!/usr/bin/env bash
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build and test the Java bindings on the JVM (OpenSpec change add-java-swift-flightbox-bindings, design D17), on
# Linux, macOS or Windows Git Bash, without the Android SDK, in this order:
#   1. tools and their versions;
#   2. the Rust tests of the FFI crate (features c-abi, jni and test-support);
#   3. the freshness check of the committed C header, when cbindgen is found;
#   4. the desktop native library of the host, release and test-support, with the release checks, into
#      <build root>/native (not ports/bindings/native_rust_ffi/build/native, whose Android libraries stay as they are);
#   5. the Gradle checks of the JVM modules: the wrapper's tests on JDK 11, on JDK 25, under -Xcheck:jni and against
#      the release library, the Kotlin check, and the host tools (installDist, and their tests on JDK 11); the tests
#      write the cryptainers they make with OS randomness into <build root>/binding_outputs;
#   6. the Rust host tools (cargo build -p wa_flightbox_host_tools --features test-driver), into <build root>/native_rust.
# The list of the interop builds is then written to <build root>/interop_build_dirs.txt: the Java host tools, the
# Rust host tools, and the C builds of WA_C_BUILD_ROOT that exist, so that parity is checked between them:
#   WA_FLIGHTBOX_C_BUILD_DIR=<its content> pytest ports/reimplementations/c-language/tests/interop
# The tox environment java_flightbox runs this script, then the golden case freshness check, the wacryptolib
# decryption of the binding outputs and the interop suite.
#
# A step whose tool is missing is skipped with a message, unless WA_REQUIRE_ALL_STEPS=1. A failing step stops the
# script, the next steps depending on it.
#
# Environment variables (all optional):
#   WA_BUILD_ROOT          directory of the builds (default: ports/bindings/java/build)
#   WA_PYTHON              Python 3 interpreter (default: python3, else python)
#   WA_C_BUILD_ROOT        builds of the C tree to add to the interop list when they exist, gcc_mbedtls,
#                          gcc_wolfcrypt, clang_mbedtls or clang_wolfcrypt (default:
#                          ports/reimplementations/c-language/build)
#   WA_REQUIRE_ALL_STEPS   1 to fail instead of skipping a step (CI)
#   CBINDGEN               the cbindgen command of step 3 (default: cbindgen on the PATH)
# Gradle runs on the JDK of JAVA_HOME (17 or later), and finds JDK 11, 21 and 25 installed on the machine
# (org.gradle.java.installations.paths in the gradle.properties of GRADLE_USER_HOME); it never downloads one. The
# start scripts of the host tools run the JVM of JAVA_HOME too.

set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY_DIR="$(cd "$SOURCE_DIR/../../.." && pwd)"
RUST_FFI_DIR="$REPOSITORY_DIR/ports/bindings/native_rust_ffi"
BUILD_ROOT="${WA_BUILD_ROOT:-$SOURCE_DIR/build}"
mkdir -p "$BUILD_ROOT"
BUILD_ROOT="$(cd "$BUILD_ROOT" && pwd)"
C_BUILD_ROOT="${WA_C_BUILD_ROOT:-$REPOSITORY_DIR/ports/reimplementations/c-language/build}"
REQUIRE_ALL_STEPS="${WA_REQUIRE_ALL_STEPS:-0}"
NATIVE_DIR="$BUILD_ROOT/native"
BINDING_OUTPUTS_DIR="$BUILD_ROOT/binding_outputs"
RUST_HOST_TOOLS_TARGET_DIR="$BUILD_ROOT/native_rust"
HOST_TOOLS_BIN_DIR="$SOURCE_DIR/flightbox-host-tools/build/install/flightbox-host-tools/bin"

EXECUTABLE_SUFFIX=""
PATH_LIST_SEPARATOR=":"
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*)
        EXECUTABLE_SUFFIX=".exe"
        PATH_LIST_SEPARATOR=";"
        ;;
esac

log_step() {
    echo
    echo "======== $* ========"
}

SKIPPED_STEPS=()

# skip_step REASON ; fails instead when every step is required
skip_step() {
    if [ "$REQUIRE_ALL_STEPS" = "1" ]; then
        echo "error: $* (WA_REQUIRE_ALL_STEPS=1)" >&2
        exit 1
    fi
    echo "SKIPPED: $*"
    SKIPPED_STEPS+=("$*")
}

has_tool() {
    command -v "$1" >/dev/null 2>&1
}

# native_path PATH ; the path as the JVM, cargo and Python of the host see it
native_path() {
    if [ "$PATH_LIST_SEPARATOR" = ";" ] && has_tool cygpath; then
        cygpath -w "$1"
    else
        echo "$1"
    fi
}

# 1. TOOLS #

log_step "Tools"
PYTHON="${WA_PYTHON:-}"
if [ -z "$PYTHON" ]; then
    if has_tool python3 && python3 --version >/dev/null 2>&1; then PYTHON=python3; else PYTHON=python; fi
fi
for tool in cargo "$PYTHON"; do
    if ! has_tool "$tool"; then
        echo "error: '$tool' not found (see the environment variables at the top of $0)" >&2
        exit 1
    fi
done
if [ -n "${JAVA_HOME:-}" ]; then
    JAVA="$JAVA_HOME/bin/java"
else
    JAVA=java
fi
"$JAVA" -version 2>&1 | head -n 1
(cd "$RUST_FFI_DIR" && cargo --version && rustc --version)
"$PYTHON" --version

# 2. RUST TESTS OF THE FFI CRATE #

log_step "Rust tests of wa_flightbox_ffi (c-abi, jni, test-support)"
(cd "$RUST_FFI_DIR" && cargo test --locked --features c-abi,jni,test-support)

# 3. HEADER FRESHNESS #

log_step "Freshness of include/wa_flightbox_ffi.h"
if [ -n "${CBINDGEN:-}" ] || has_tool cbindgen; then
    (cd "$RUST_FFI_DIR" && "$PYTHON" -I check_header_freshness.py)
else
    skip_step "header freshness check: cbindgen not found (set CBINDGEN, or install cbindgen 0.29.4)"
fi

# 4. DESKTOP NATIVE LIBRARIES #

log_step "Desktop native library of the host, release and test-support"
bash "$RUST_FFI_DIR/build_native_libraries.sh" build --desktop --output-dir "$NATIVE_DIR"
export WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR
WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR="$(native_path "$NATIVE_DIR")"

# 5. GRADLE CHECKS #

log_step "Gradle checks of the JVM modules"
rm -rf "$BINDING_OUTPUTS_DIR"
mkdir -p "$BINDING_OUTPUTS_DIR"
export WA_BINDING_OUTPUTS_DIR
WA_BINDING_OUTPUTS_DIR="$(native_path "$BINDING_OUTPUTS_DIR")"
(cd "$SOURCE_DIR" && ./gradlew --console=plain \
    :flightbox:check :kotlin-usage-check:check :flightbox-host-tools:check :flightbox-host-tools:installDist)
for tool in wa_flightbox_test_driver wa_flightbox_encrypt_file_cli; do
    [ -f "$HOST_TOOLS_BIN_DIR/$tool" ] || { echo "error: $HOST_TOOLS_BIN_DIR/$tool missing" >&2; exit 1; }
done

# 6. RUST HOST TOOLS #

log_step "Rust host tools (wa_flightbox_host_tools), for the parity tests"
(cd "$REPOSITORY_DIR/ports/reimplementations/rust" &&
    CARGO_TARGET_DIR="$(native_path "$RUST_HOST_TOOLS_TARGET_DIR")" cargo build --locked -p wa_flightbox_host_tools --features test-driver)

log_step "Java bindings built and tested"
if [ "${#SKIPPED_STEPS[@]}" -ne 0 ]; then
    echo "Skipped steps:"
    printf '  - %s\n' "${SKIPPED_STEPS[@]}"
fi
INTEROP_BUILD_DIRS="$(native_path "$HOST_TOOLS_BIN_DIR")$PATH_LIST_SEPARATOR$(native_path "$RUST_HOST_TOOLS_TARGET_DIR/debug")"
for c_build_dir in "$C_BUILD_ROOT/gcc_mbedtls" "$C_BUILD_ROOT/gcc_wolfcrypt" "$C_BUILD_ROOT/clang_mbedtls" \
    "$C_BUILD_ROOT/clang_wolfcrypt"; do
    if [ -x "$c_build_dir/wa_flightbox_test_driver$EXECUTABLE_SUFFIX" ]; then
        INTEROP_BUILD_DIRS="$INTEROP_BUILD_DIRS$PATH_LIST_SEPARATOR$(native_path "$c_build_dir")"
    fi
done
echo "$INTEROP_BUILD_DIRS" >"$BUILD_ROOT/interop_build_dirs.txt"
echo "Interop builds: WA_FLIGHTBOX_C_BUILD_DIR=$INTEROP_BUILD_DIRS"
