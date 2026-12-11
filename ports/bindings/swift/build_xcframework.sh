#!/usr/bin/env bash
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The XCFramework CWAFlightboxFFI of the Swift layer (design D15), on macOS with Xcode, in a release and a
# test-support variant:
#   1. the C ABI static libraries of the iOS device slice (arm64), the iOS simulator slice (arm64 and x86_64) and
# the macOS slice (arm64 and x86_64), by ports/bindings/native_rust_ffi/build_native_libraries.sh --apple, with iOS 15
# and
#      macOS 12 deployment targets, which also runs the release check;
#   2. the minimum OS check of every slice: for each architecture, the object of the wa_flightbox_ffi crate must
#      record the platform of the slice and exactly iOS 15.0 or macOS 12.0, and no object may record another
#      platform or a later version (the objects of compiler_builtins, prebuilt with the Rust standard library,
#      record earlier versions, the defaults of the Rust targets; design, Implementation notes of the Swift layer);
#   3. xcodebuild -create-xcframework with the committed header and apple/module.modulemap, then the check that
#      the XCFramework holds the three slices and the header, and the release check of its libraries.
# Any missing slice, tool or failed check stops the script with an error.
#
# This script has never been run: no macOS host was available when it was written (2026-11-23). The minimum OS
# check (step 2) was run off a Mac on Apple static libraries built on Windows, with
# WA_OTOOL="llvm-objdump --macho --private-headers", whose output is that of the otool of Xcode (llvm-otool).
#
# Usage:
#   build_xcframework.sh [--variants "release test-support"] [--skip-native-build]
#       Outputs build/xcframework/VARIANT/CWAFlightboxFFI.xcframework, the paths of Package.swift
#       (WA_FLIGHTBOX_FFI_VARIANT selects the variant there).
#   build_xcframework.sh check-minimum-os LIBRARY PLATFORM VERSION
#       Step 2 on one single-architecture static library; PLATFORM is ios, iossimulator or macos.
#
# Environment: WA_APPLE_NATIVE_LIBRARIES_DIR (default build/native/apple: the output directory of step 1),
# WA_OTOOL (default "otool -l"), CARGO and the variables of build_native_libraries.sh.

set -euo pipefail

SCRIPT_DIRECTORY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUST_FFI_DIRECTORY="$(cd "$SCRIPT_DIRECTORY/../native_rust_ffi" && pwd)"
HEADER="$RUST_FFI_DIRECTORY/include/wa_flightbox_ffi.h"
MODULE_MAP="$SCRIPT_DIRECTORY/apple/module.modulemap"
NATIVE_ROOT="${WA_APPLE_NATIVE_LIBRARIES_DIR:-$SCRIPT_DIRECTORY/build/native/apple}"
XCFRAMEWORK_ROOT="$SCRIPT_DIRECTORY/build/xcframework"
XCFRAMEWORK_NAME="CWAFlightboxFFI.xcframework"
LIBRARY="libwa_flightbox_ffi.a"
# Slice directory (as written by build_native_libraries.sh, and as named by xcodebuild), platform, minimum version
SLICES=(
    "ios-arm64 ios 15.0"
    "ios-arm64_x86_64-simulator iossimulator 15.0"
    "macos-arm64_x86_64 macos 12.0"
)
read -r -a OTOOL <<<"${WA_OTOOL:-otool -l}"

fail() {
    echo "error: $*" >&2
    exit 1
}

# minimum_os_records LIBRARY ; "MEMBER PLATFORM VERSION" for each archive member recording a minimum OS, from the
# LC_BUILD_VERSION command, or from an older LC_VERSION_MIN_* command
minimum_os_records() {
    "${OTOOL[@]}" "$1" | awk '
        /\):$/ { member = $0; sub(/^.*\(/, "", member); sub(/\):$/, "", member); command = ""; next }
        $1 == "cmd" { command = $2; next }
        command == "LC_BUILD_VERSION" && $1 == "platform" {
            platform = tolower($2)
            if (platform == "1") platform = "macos"
            if (platform == "2") platform = "ios"
            if (platform == "7") platform = "iossimulator"
            platforms[member] = platform
        }
        command == "LC_BUILD_VERSION" && $1 == "minos" { versions[member] = $2 }
        command ~ /^LC_VERSION_MIN_/ && $1 == "version" {
            platform = tolower(command)
            sub(/^lc_version_min_/, "", platform)
            if (platform == "iphoneos") platform = "ios"
            if (platform == "macosx") platform = "macos"
            platforms[member] = platform
            versions[member] = $2
        }
        END { for (member in platforms) print member, platforms[member], versions[member] }
    '
}

# version_is_later VERSION REFERENCE ; true when VERSION is later than REFERENCE
version_is_later() {
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" = "$1" ]
}

# check_minimum_os LIBRARY PLATFORM VERSION ; step 2 on a single-architecture static library
check_minimum_os() {
    local library="$1" expected_platform="$2" expected_version="$3"
    [ -f "$library" ] || fail "no library $library"
    local records
    records="$(minimum_os_records "$library")"
    [ -n "$records" ] || fail "no minimum OS recorded in $library (is ${OTOOL[*]} working?)"
    local member platform version crate_object_count=0 status=0
    while read -r member platform version; do
        local platform_matches=0
        if [ "$platform" = "$expected_platform" ]; then
            platform_matches=1
        elif [ "$expected_platform" = iossimulator ] && [ "$platform" = ios ] && [[ "$member" != wa_flightbox_ffi-* ]]; then
            # LC_VERSION_MIN_IPHONEOS, which does not tell simulators apart, in the prebuilt x86_64 objects
            platform_matches=1
        fi
        if [ $platform_matches -eq 0 ]; then
            echo "error: $library($member) records the platform $platform, not $expected_platform" >&2
            status=1
        fi
        if [[ "$member" == wa_flightbox_ffi-* ]]; then
            crate_object_count=$((crate_object_count + 1))
            if [ "$version" != "$expected_version" ]; then
                echo "error: $library($member) records the minimum OS $version, not $expected_version" >&2
                status=1
            fi
        elif version_is_later "$version" "$expected_version"; then
            echo "error: $library($member) records the minimum OS $version, later than $expected_version" >&2
            status=1
        fi
    done <<<"$records"
    if [ $crate_object_count -eq 0 ]; then
        echo "error: no object of the wa_flightbox_ffi crate in $library" >&2
        status=1
    fi
    echo "minimum OS of $library: $crate_object_count crate objects at $expected_platform $expected_version; other objects:"
    awk '$1 !~ /^wa_flightbox_ffi-/ { print "  " $2 " " $3 }' <<<"$records" | sort | uniq -c
    [ $status -eq 0 ] || fail "minimum OS check failed for $library"
}

# check_slice_minimum_os LIBRARY PLATFORM VERSION ; check_minimum_os on each architecture of a possibly fat library
check_slice_minimum_os() {
    local library="$1" expected_platform="$2" expected_version="$3" architecture architectures
    architectures="$(lipo -archs "$library")"
    [ -n "$architectures" ] || fail "no architecture in $library"
    local thin_directory
    thin_directory="$(mktemp -d)"
    for architecture in $architectures; do
        if [ "$(wc -w <<<"$architectures")" -eq 1 ]; then
            check_minimum_os "$library" "$expected_platform" "$expected_version"
        else
            lipo -thin "$architecture" "$library" -output "$thin_directory/$architecture.a"
            check_minimum_os "$thin_directory/$architecture.a" "$expected_platform" "$expected_version"
        fi
    done
    rm -rf "$thin_directory"
}

build_xcframework() {
    local variant="$1" native_directory="$NATIVE_ROOT/$variant/apple"
    local headers_directory output="$XCFRAMEWORK_ROOT/$variant/$XCFRAMEWORK_NAME" arguments=() entry
    headers_directory="$(mktemp -d)"
    cp "$HEADER" "$MODULE_MAP" "$headers_directory/"
    for entry in "${SLICES[@]}"; do
        local slice platform version
        read -r slice platform version <<<"$entry"
        [ -f "$native_directory/$slice/$LIBRARY" ] || fail "missing slice $slice: no $native_directory/$slice/$LIBRARY"
        check_slice_minimum_os "$native_directory/$slice/$LIBRARY" "$platform" "$version"
        arguments+=(-library "$native_directory/$slice/$LIBRARY" -headers "$headers_directory")
    done
    rm -rf "$output"
    mkdir -p "$(dirname "$output")"
    xcodebuild -create-xcframework "${arguments[@]}" -output "$output"
    rm -rf "$headers_directory"
    local libraries=()
    for entry in "${SLICES[@]}"; do
        local slice
        read -r slice _ <<<"$entry"
        [ -f "$output/$slice/$LIBRARY" ] || fail "the XCFramework lacks the slice $slice ($output/$slice/$LIBRARY)"
        [ -f "$output/$slice/Headers/wa_flightbox_ffi.h" ] && [ -f "$output/$slice/Headers/module.modulemap" ] ||
            fail "the XCFramework slice $slice lacks the header or the module map"
        libraries+=("$output/$slice/$LIBRARY")
    done
    if [ "$variant" = release ]; then
        bash "$RUST_FFI_DIRECTORY/build_native_libraries.sh" check-release "${libraries[@]}"
    else
        bash "$RUST_FFI_DIRECTORY/build_native_libraries.sh" check-test-support "${libraries[@]}"
    fi
    echo "== $output"
}

build() {
    local variants="release test-support" skip_native_build=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --variants) variants="$2"; shift ;;
            --skip-native-build) skip_native_build=1 ;;
            *) fail "unknown option $1" ;;
        esac
        shift
    done
    [ "$(uname -s)" = Darwin ] || fail "the XCFramework is built on macOS only"
    local tool
    for tool in xcodebuild lipo "${OTOOL[0]}"; do
        command -v "$tool" >/dev/null 2>&1 || fail "$tool not found"
    done
    if [ $skip_native_build -eq 0 ]; then
        bash "$RUST_FFI_DIRECTORY/build_native_libraries.sh" build --apple --variants "$variants" --output-dir "$NATIVE_ROOT"
    fi
    local variant
    for variant in $variants; do
        build_xcframework "$variant"
    done
}

command="${1:-build}"
case "$command" in
    build) [ $# -gt 0 ] && shift; build "$@" ;;
    -h | --help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//' ;;
    --*) build "$@" ;;
    check-minimum-os) shift; [ $# -eq 3 ] || fail "usage: $0 check-minimum-os LIBRARY PLATFORM VERSION"; check_minimum_os "$@" ;;
    *) fail "unknown command $command (build, check-minimum-os)" ;;
esac
