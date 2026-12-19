#!/usr/bin/env bash
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Native libraries of wa_flightbox_ffi (design D15), from Git Bash on Windows, Linux or macOS:
#   - Android: the JNI library (feature `jni`) for arm64-v8a, armeabi-v7a and x86_64, linked by the clang of NDK r30
#     for API level 24 with an explicit `-z max-page-size=16384`, and `-z common-page-size=16384`, without which
#     lld ends GNU_RELRO on a 4 KB boundary only;
#   - desktop: the JNI library of the host (windows-x86_64, linux-x86_64, linux-aarch64, or on macOS a universal
#     arm64 and x86_64 dylib made with lipo);
#   - Apple, on a macOS host only: the C ABI static libraries (feature `c-abi`) of the iOS device, the merged iOS
#     simulator and the merged macOS slices, with iOS 15 and macOS 12 deployment targets, for build_xcframework.sh.
# Each in two variants: `release`, and `test-support` (feature `test-support` added), the latter for tests only.
#
# Every library goes through the release check: a release library must lack the test-support marker string, the
# test-support class name and any `wa_ffi_test_` symbol, and a test-support library must fail that check (which
# checks the check). The 64-bit Android libraries go through the alignment check: every LOAD segment aligned to
# 2**14 and the end of GNU_RELRO on a 16 KB boundary.
#
# Usage:
#   build_native_libraries.sh [build] [--android] [--desktop] [--apple] [--variants "release test-support"]
#                             [--output-dir DIR]
#       Without a platform option: Android and desktop, plus Apple on macOS. Outputs, by default under
#       ports/bindings/native_rust_ffi/build/native/: VARIANT/android/ABI/libwa_flightbox_ffi.so,
#       VARIANT/desktop/PLATFORM/LIBRARY, VARIANT/apple/SLICE/libwa_flightbox_ffi.a, and sizes.txt per variant.
#   build_native_libraries.sh check-release LIBRARY...
#   build_native_libraries.sh check-test-support LIBRARY...   (the release check must fail on each)
#   build_native_libraries.sh check-alignment ELF_LIBRARY...
#   build_native_libraries.sh check-reproducibility [--android] [--desktop] [--apple]
#       Two release builds from two copies of the sources, under WA_REPRODUCIBILITY_WORK_DIR (default
#       native-reproducibility/ in the build directory) at different depths, compared byte for byte.
#
# Environment: ANDROID_NDK_HOME (else ANDROID_NDK_ROOT, else ANDROID_HOME/ndk/30.0.16248370, else the default SDK
# location of the host), CARGO (default cargo), SOURCE_DATE_EPOCH (default: the time of the last commit, else 0),
# WA_NATIVE_BUILD_DIR (default ports/bindings/native_rust_ffi/target: the staged workspace and the cargo target
# directories). Builds are made reproducible by building from a staged copy of the sources (stage_workspace), with
# --remap-path-prefix of the repository, of the build directory, of that copy and of the cargo home, and the pinned
# toolchains (rust-toolchain.toml, NDK r30); task 3.10 compares two builds from different directories.

set -euo pipefail

SCRIPT_DIRECTORY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIRECTORY/../../.." && pwd)"
NDK_VERSION="30.0.16248370"
ANDROID_API_LEVEL=24
ANDROID_ABIS=(arm64-v8a armeabi-v7a x86_64)
TEST_SUPPORT_MARKER="WA_FLIGHTBOX_FFI_TEST_SUPPORT_BUILD"
TEST_SUPPORT_CLASS_NAME="NativeTestSupportBridge"
TEST_SUPPORT_SYMBOL_PREFIX="wa_ffi_test_"
REQUIRED_SEGMENT_ALIGNMENT=16384
IPHONEOS_DEPLOYMENT_TARGET_VERSION="15.0"
MACOSX_DEPLOYMENT_TARGET_VERSION="12.0"
CARGO="${CARGO:-cargo}"
NATIVE_BUILD_DIRECTORY="${WA_NATIVE_BUILD_DIR:-$SCRIPT_DIRECTORY/target}"
STAGED_WORKSPACE_DIRECTORY="$NATIVE_BUILD_DIRECTORY/native-staged-workspace"

fail() {
    echo "error: $*" >&2
    exit 1
}

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) HOST_OPERATING_SYSTEM=windows ;;
    Linux) HOST_OPERATING_SYSTEM=linux ;;
    Darwin) HOST_OPERATING_SYSTEM=macos ;;
    *) fail "unsupported host $(uname -s)" ;;
esac

# A path as the native tools of the host see it (Windows form under Git Bash)
native_path() {
    if [ "$HOST_OPERATING_SYSTEM" = windows ]; then cygpath -w "$1"; else printf '%s\n' "$1"; fi
}

android_target_of_abi() {
    case "$1" in
        arm64-v8a) echo aarch64-linux-android ;;
        armeabi-v7a) echo armv7-linux-androideabi ;;
        x86_64) echo x86_64-linux-android ;;
        *) fail "unknown Android ABI $1" ;;
    esac
}

# The prefix of the NDK clang driver of an ABI (the Rust and clang names differ for armeabi-v7a)
android_clang_prefix_of_abi() {
    case "$1" in
        arm64-v8a) echo aarch64-linux-android ;;
        armeabi-v7a) echo armv7a-linux-androideabi ;;
        x86_64) echo x86_64-linux-android ;;
    esac
}

find_android_ndk() {
    local candidate
    for candidate in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" \
        "${ANDROID_HOME:+$ANDROID_HOME/ndk/$NDK_VERSION}" "${ANDROID_SDK_ROOT:+$ANDROID_SDK_ROOT/ndk/$NDK_VERSION}"; do
        if [ -n "$candidate" ] && [ -f "$candidate/source.properties" ]; then
            printf '%s\n' "$candidate"
            return
        fi
    done
    case "$HOST_OPERATING_SYSTEM" in
        windows) candidate="$(cygpath -u "${LOCALAPPDATA:-}")/Android/Sdk/ndk/$NDK_VERSION" ;;
        macos) candidate="$HOME/Library/Android/sdk/ndk/$NDK_VERSION" ;;
        linux) candidate="$HOME/Android/Sdk/ndk/$NDK_VERSION" ;;
    esac
    [ -f "$candidate/source.properties" ] || fail "NDK $NDK_VERSION not found: set ANDROID_NDK_HOME"
    printf '%s\n' "$candidate"
}

ndk_tool_directory() {
    local ndk="$1" host_tag
    case "$HOST_OPERATING_SYSTEM" in
        windows) host_tag=windows-x86_64 ;;
        linux) host_tag=linux-x86_64 ;;
        macos) host_tag=darwin-x86_64 ;;
    esac
    printf '%s\n' "$ndk/toolchains/llvm/prebuilt/$host_tag/bin"
}

# llvm-nm and llvm-readelf: those of the NDK when found, else those on the PATH (nm on macOS for Mach-O)
LLVM_NM=""
LLVM_READELF=""
find_binary_tools() {
    [ -n "$LLVM_NM" ] && return
    local tool_directory="" ndk
    if ndk="$(find_android_ndk 2>/dev/null)"; then
        tool_directory="$(ndk_tool_directory "$ndk")"
    fi
    local suffix=""
    [ "$HOST_OPERATING_SYSTEM" = windows ] && suffix=".exe"
    if [ -n "$tool_directory" ] && [ -x "$tool_directory/llvm-nm$suffix" ]; then
        LLVM_NM="$tool_directory/llvm-nm$suffix"
        LLVM_READELF="$tool_directory/llvm-readelf$suffix"
    else
        LLVM_NM="$(command -v llvm-nm || command -v nm || true)"
        LLVM_READELF="$(command -v llvm-readelf || command -v readelf || true)"
    fi
    [ -n "$LLVM_NM" ] || fail "no llvm-nm nor nm found"
}

# The reasons why a library is not a release library, one per line, nothing for a release library
release_check_findings() {
    local library="$1"
    find_binary_tools
    if grep -q -a -F "$TEST_SUPPORT_MARKER" "$library"; then
        echo "the marker string $TEST_SUPPORT_MARKER is present"
    fi
    if grep -q -a -F "$TEST_SUPPORT_CLASS_NAME" "$library"; then
        echo "the class name $TEST_SUPPORT_CLASS_NAME is present"
    fi
    # Exported and archive symbols (ELF dynamic symbols, Mach-O and archive symbol tables)
    local symbols
    symbols="$({ "$LLVM_NM" "$(native_path "$library")" 2>/dev/null || true; "$LLVM_NM" -D "$(native_path "$library")" 2>/dev/null || true; } | grep -F "$TEST_SUPPORT_SYMBOL_PREFIX" | head -3 || true)"
    if [ -n "$symbols" ]; then
        echo "symbols with the prefix $TEST_SUPPORT_SYMBOL_PREFIX under nm: $(echo "$symbols" | tr '\n' ' ')"
    fi
    # Windows DLL exports, which nm does not list
    if grep -q -a -F "$TEST_SUPPORT_SYMBOL_PREFIX" "$library"; then
        echo "the text $TEST_SUPPORT_SYMBOL_PREFIX is present (an exported name)"
    fi
}

check_release() {
    local library findings status=0
    for library in "$@"; do
        [ -f "$library" ] || fail "no library $library"
        findings="$(release_check_findings "$library")"
        if [ -n "$findings" ]; then
            echo "release check FAILED for $library:" >&2
            echo "$findings" | sed 's/^/  /' >&2
            status=1
        else
            echo "release check passed: $library"
        fi
    done
    return $status
}

check_test_support() {
    local library status=0
    for library in "$@"; do
        [ -f "$library" ] || fail "no library $library"
        if [ -n "$(release_check_findings "$library")" ]; then
            echo "release check refuses the test-support library, as required: $library"
        else
            echo "release check FAILED to refuse the test-support library $library" >&2
            status=1
        fi
    done
    return $status
}

check_alignment() {
    local library status=0
    find_binary_tools
    [ -n "$LLVM_READELF" ] || fail "no llvm-readelf found"
    for library in "$@"; do
        [ -f "$library" ] || fail "no library $library"
        local program_headers
        program_headers="$("$LLVM_READELF" -l -W "$(native_path "$library")")"
        # Fields: Type Offset VirtAddr PhysAddr FileSiz MemSiz Flags... Align
        local findings
        # A hexadecimal parser of its own: strtonum is a gawk extension, absent from the awk of macOS
        findings="$(printf '%s\n' "$program_headers" | awk -v required="$REQUIRED_SEGMENT_ALIGNMENT" '
            function hexadecimal(text,    value, index_, digit) {
                value = 0
                text = tolower(text)
                sub(/^0x/, "", text)
                for (index_ = 1; index_ <= length(text); index_++) {
                    digit = index("0123456789abcdef", substr(text, index_, 1)) - 1
                    value = value * 16 + digit
                }
                return value
            }
            $1 == "LOAD" {
                load_count++
                alignment = hexadecimal($NF)
                if (alignment != required) printf "LOAD segment at %s aligned to %s, not 2**14\n", $3, $NF
            }
            $1 == "GNU_RELRO" {
                relro_count++
                relro_end = hexadecimal($3) + hexadecimal($6)
                if (relro_end % required != 0) printf "GNU_RELRO ends at 0x%x, not on a 16 KB boundary\n", relro_end
            }
            END {
                if (load_count == 0) print "no LOAD segment"
                if (relro_count == 0) print "no GNU_RELRO segment"
            }')"
        if [ -n "$findings" ]; then
            echo "alignment check FAILED for $library:" >&2
            echo "$findings" | sed 's/^/  /' >&2
            status=1
        else
            echo "alignment check passed (LOAD 2**14, GNU_RELRO end 16 KB-aligned): $library"
        fi
    done
    return $status
}

# stage_workspace ; the libraries are built from a copy of the sources in STAGED_WORKSPACE_DIRECTORY, laid out as in
# ports/ (reimplementations/rust/ and bindings/native_rust_ffi/ at its root), under a generated cargo workspace manifest
# at its root, whose directory holds the library crates too. Cargo hashes the absolute path of a path dependency outside
# the workspace root into that crate's metadata, hence into symbol hashes and, under LTO, into the code, while it hashes
# the path relative to the root otherwise: built from ports/bindings/native_rust_ffi/, the libraries would change with
# the directory of the checkout (task 3.10). The generated manifest is that of ports/bindings/native_rust_ffi/ with its
# paths rebased, the library crates being excluded from the members; the lockfile is the same.
stage_workspace() {
    local manifest="$STAGED_WORKSPACE_DIRECTORY/Cargo.toml"
    rm -rf "$STAGED_WORKSPACE_DIRECTORY"
    mkdir -p "$STAGED_WORKSPACE_DIRECTORY/reimplementations/rust" "$STAGED_WORKSPACE_DIRECTORY/bindings/native_rust_ffi"
    (cd "$REPOSITORY_ROOT/ports/reimplementations/rust" && tar --exclude=./target --exclude=./fuzz/target -cf - .) |
        (cd "$STAGED_WORKSPACE_DIRECTORY/reimplementations/rust" && tar -xf -)
    (cd "$SCRIPT_DIRECTORY" && tar --exclude=./target --exclude=./build -cf - .) |
        (cd "$STAGED_WORKSPACE_DIRECTORY/bindings/native_rust_ffi" && tar -xf -)
    # The manifest and lockfile of the workspace root are removed after the copy, not excluded from it: the tar of macOS
    # (bsdtar) matches --exclude=./Cargo.toml at any depth, and would drop the manifest of the crate too
    rm "$STAGED_WORKSPACE_DIRECTORY/bindings/native_rust_ffi/Cargo.toml" \
        "$STAGED_WORKSPACE_DIRECTORY/bindings/native_rust_ffi/Cargo.lock"
    cp "$SCRIPT_DIRECTORY/Cargo.lock" "$SCRIPT_DIRECTORY/rust-toolchain.toml" "$STAGED_WORKSPACE_DIRECTORY/"
    # The sed expressions are POSIX basic ones, and the exclusion is added by awk, for the sed of macOS
    sed -e 's#"\.\./\.\./reimplementations/#"reimplementations/#' \
        -e '/^members = \[/s#"\([a-z_]*\)"#"bindings/native_rust_ffi/\1"#g' "$SCRIPT_DIRECTORY/Cargo.toml" |
        awk '{ print } /^members = \[/ { print "exclude = [\"reimplementations\"]" }' >"$manifest"
    # The rebasing is checked rather than trusted: no path left relative to ports/bindings/native_rust_ffi/
    if grep -F '"../' "$manifest" || ! grep -Fx 'exclude = ["reimplementations"]' "$manifest" >/dev/null ||
        ! grep -Fx 'members = ["bindings/native_rust_ffi/wa_flightbox_ffi"]' "$manifest" >/dev/null; then
        fail "the staged workspace manifest $manifest is not rebased as expected"
    fi
}

# The flags making the output independent of the checkout, build and cargo home locations. The staged workspace,
# laid out as ports/, is mapped to the same prefix as ports/ in the repository; rustc applies the last matching
# mapping, so the staged one applies inside the build directory, and the build directory one to the target
# directories.
reproducibility_rustflags() {
    local cargo_home="${CARGO_HOME:-$HOME/.cargo}" flags="" path
    for path in "$REPOSITORY_ROOT/ports=/wacl" "$NATIVE_BUILD_DIRECTORY=/wacl-native-build" \
        "$STAGED_WORKSPACE_DIRECTORY=/wacl" "$cargo_home=/cargo-home"; do
        local prefix="${path%=*}" replacement="${path##*=}"
        flags="$flags --remap-path-prefix=$(native_path "$prefix")=$replacement"
        if [ "$HOST_OPERATING_SYSTEM" = windows ]; then
            flags="$flags --remap-path-prefix=$(cygpath -m "$prefix")=$replacement"
        fi
    done
    printf '%s\n' "$flags"
}

features_of_variant() {
    local base_features="$1" variant="$2"
    case "$variant" in
        release) echo "$base_features" ;;
        test-support) echo "$base_features,test-support" ;;
        *) fail "unknown variant $variant" ;;
    esac
}

# cargo_build TARGET FEATURES VARIANT RUSTFLAGS [CRATE_TYPE] ; every crate type of the manifest, or CRATE_TYPE alone.
# Cargo drops the LTO of the release profile when an rlib is among the crate types, as in the manifest.
cargo_build() {
    local target="$1" features="$2" variant="$3" rustflags="$4" crate_type="${5:-}" subcommand=build
    [ -n "$crate_type" ] && subcommand=rustc
    echo "== cargo $subcommand --release --target $target --features $features${crate_type:+ --crate-type $crate_type}"
    (cd "$STAGED_WORKSPACE_DIRECTORY" && RUSTFLAGS="$rustflags" CARGO_TARGET_DIR="$(native_path "$NATIVE_BUILD_DIRECTORY/native-$variant")" \
        "$CARGO" "$subcommand" --release --locked -p wa_flightbox_ffi --target "$target" --features "$features" \
        ${crate_type:+--crate-type "$crate_type"})
}

target_output() {
    local variant="$1" target="$2" file_name="$3"
    printf '%s\n' "$NATIVE_BUILD_DIRECTORY/native-$variant/$target/release/$file_name"
}

record_size() {
    local sizes_file="$1" label="$2" library="$3"
    printf '%-44s %10d bytes\n' "$label" "$(wc -c <"$library")" | tee -a "$sizes_file"
}

build_android() {
    local variant="$1" output_directory="$2" sizes_file="$3"
    local ndk tool_directory abi target clang linker_variable features
    ndk="$(find_android_ndk)"
    tool_directory="$(ndk_tool_directory "$ndk")"
    features="$(features_of_variant jni "$variant")"
    for abi in "${ANDROID_ABIS[@]}"; do
        target="$(android_target_of_abi "$abi")"
        clang="$tool_directory/$(android_clang_prefix_of_abi "$abi")$ANDROID_API_LEVEL-clang"
        # The NDK drivers are .cmd scripts on Windows
        [ "$HOST_OPERATING_SYSTEM" = windows ] && clang="$clang.cmd"
        [ -f "$clang" ] || fail "no NDK clang $clang"
        linker_variable="CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER"
        export "$linker_variable=$(native_path "$clang")"
        cargo_build "$target" "$features" "$variant" \
            "-C link-arg=-Wl,-z,max-page-size=$REQUIRED_SEGMENT_ALIGNMENT -C link-arg=-Wl,-z,common-page-size=$REQUIRED_SEGMENT_ALIGNMENT $(reproducibility_rustflags)"
        mkdir -p "$output_directory/android/$abi"
        cp "$(target_output "$variant" "$target" libwa_flightbox_ffi.so)" "$output_directory/android/$abi/"
        record_size "$sizes_file" "android $abi" "$output_directory/android/$abi/libwa_flightbox_ffi.so"
    done
    ANDROID_LIBRARIES=("$output_directory"/android/*/libwa_flightbox_ffi.so)
    ANDROID_64_BIT_LIBRARIES=("$output_directory/android/arm64-v8a/libwa_flightbox_ffi.so" "$output_directory/android/x86_64/libwa_flightbox_ffi.so")
}

build_desktop() {
    local variant="$1" output_directory="$2" sizes_file="$3"
    local features host_target platform file_name
    features="$(features_of_variant jni "$variant")"
    host_target="$(rustc -vV | sed -n 's/^host: //p')"
    case "$HOST_OPERATING_SYSTEM" in
        windows)
            [ "$host_target" = x86_64-pc-windows-msvc ] || fail "unsupported Windows host target $host_target"
            platform=windows-x86_64
            file_name=wa_flightbox_ffi.dll
            ;;
        linux)
            case "$host_target" in
                x86_64-unknown-linux-gnu) platform=linux-x86_64 ;;
                aarch64-unknown-linux-gnu) platform=linux-aarch64 ;;
                *) fail "unsupported Linux host target $host_target" ;;
            esac
            file_name=libwa_flightbox_ffi.so
            ;;
        macos)
            platform=macos
            file_name=libwa_flightbox_ffi.dylib
            ;;
    esac
    mkdir -p "$output_directory/desktop/$platform"
    if [ "$HOST_OPERATING_SYSTEM" = macos ]; then
        local target slices=()
        for target in aarch64-apple-darwin x86_64-apple-darwin; do
            # Stripped below by the strip of Xcode: a dylib stripped by rustc 1.96.1 has a misaligned string table,
            # which the dyld of macOS 27 refuses to load. The install name is set, rustc recording the absolute path of
            # its output otherwise
            MACOSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET_VERSION" CARGO_PROFILE_RELEASE_STRIP=none \
                cargo_build "$target" "$features" "$variant" \
                "-C link-arg=-Wl,-install_name,@rpath/$file_name $(reproducibility_rustflags)"
            slices+=("$(target_output "$variant" "$target" "$file_name")")
        done
        lipo -create "${slices[@]}" -output "$output_directory/desktop/$platform/$file_name"
        strip -x "$output_directory/desktop/$platform/$file_name"
    else
        cargo_build "$host_target" "$features" "$variant" "$(reproducibility_rustflags)"
        cp "$(target_output "$variant" "$host_target" "$file_name")" "$output_directory/desktop/$platform/"
    fi
    record_size "$sizes_file" "desktop $platform" "$output_directory/desktop/$platform/$file_name"
    DESKTOP_LIBRARIES=("$output_directory/desktop/$platform/$file_name")
}

build_apple() {
    local variant="$1" output_directory="$2" sizes_file="$3"
    [ "$HOST_OPERATING_SYSTEM" = macos ] || fail "the Apple static libraries are built on macOS only"
    local features target
    features="$(features_of_variant c-abi "$variant")"
    # The static library alone, for LTO: the crate and its dependencies are then one object, which the minimum OS check
    # of build_xcframework.sh relies on, and the archive is about a third of its size without LTO
    for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin; do
        IPHONEOS_DEPLOYMENT_TARGET="$IPHONEOS_DEPLOYMENT_TARGET_VERSION" \
            MACOSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET_VERSION" \
            cargo_build "$target" "$features" "$variant" "$(reproducibility_rustflags)" staticlib
    done
    local library=libwa_flightbox_ffi.a
    mkdir -p "$output_directory/apple/ios-arm64" "$output_directory/apple/ios-arm64_x86_64-simulator" \
        "$output_directory/apple/macos-arm64_x86_64"
    cp "$(target_output "$variant" aarch64-apple-ios "$library")" "$output_directory/apple/ios-arm64/"
    lipo -create "$(target_output "$variant" aarch64-apple-ios-sim "$library")" \
        "$(target_output "$variant" x86_64-apple-ios "$library")" \
        -output "$output_directory/apple/ios-arm64_x86_64-simulator/$library"
    lipo -create "$(target_output "$variant" aarch64-apple-darwin "$library")" \
        "$(target_output "$variant" x86_64-apple-darwin "$library")" \
        -output "$output_directory/apple/macos-arm64_x86_64/$library"
    APPLE_LIBRARIES=("$output_directory"/apple/*/"$library")
    local slice
    for slice in "${APPLE_LIBRARIES[@]}"; do
        record_size "$sizes_file" "apple $(basename "$(dirname "$slice")")" "$slice"
    done
}

build() {
    local build_android_libraries=0 build_desktop_libraries=0 build_apple_libraries=0
    local variants="release test-support" output_root="$SCRIPT_DIRECTORY/build/native"
    while [ $# -gt 0 ]; do
        case "$1" in
            --android) build_android_libraries=1 ;;
            --desktop) build_desktop_libraries=1 ;;
            --apple) build_apple_libraries=1 ;;
            --variants) variants="$2"; shift ;;
            --output-dir) output_root="$2"; shift ;;
            *) fail "unknown option $1" ;;
        esac
        shift
    done
    if [ $((build_android_libraries + build_desktop_libraries + build_apple_libraries)) -eq 0 ]; then
        build_android_libraries=1
        build_desktop_libraries=1
        [ "$HOST_OPERATING_SYSTEM" = macos ] && build_apple_libraries=1
    fi
    if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
        SOURCE_DATE_EPOCH="$(git -C "$REPOSITORY_ROOT" log -1 --format=%ct 2>/dev/null || echo 0)"
    fi
    export SOURCE_DATE_EPOCH
    stage_workspace
    local variant
    for variant in $variants; do
        local output_directory="$output_root/$variant" sizes_file
        rm -rf "$output_directory"
        mkdir -p "$output_directory"
        sizes_file="$output_directory/sizes.txt"
        : >"$sizes_file"
        local libraries=()
        ANDROID_LIBRARIES=()
        ANDROID_64_BIT_LIBRARIES=()
        DESKTOP_LIBRARIES=()
        APPLE_LIBRARIES=()
        [ $build_android_libraries -eq 1 ] && build_android "$variant" "$output_directory" "$sizes_file"
        [ $build_desktop_libraries -eq 1 ] && build_desktop "$variant" "$output_directory" "$sizes_file"
        [ $build_apple_libraries -eq 1 ] && build_apple "$variant" "$output_directory" "$sizes_file"
        libraries=(${ANDROID_LIBRARIES[@]+"${ANDROID_LIBRARIES[@]}"} ${DESKTOP_LIBRARIES[@]+"${DESKTOP_LIBRARIES[@]}"} ${APPLE_LIBRARIES[@]+"${APPLE_LIBRARIES[@]}"})
        if [ "$variant" = release ]; then
            check_release "${libraries[@]}"
        else
            check_test_support "${libraries[@]}"
        fi
        if [ ${#ANDROID_64_BIT_LIBRARIES[@]} -gt 0 ]; then
            check_alignment "${ANDROID_64_BIT_LIBRARIES[@]}"
        fi
        echo "== $variant libraries in $output_directory"
    done
}

# check_reproducibility [PLATFORM OPTIONS...] ; two release builds from two copies of the sources at directories of
# different depths, each laid out as the repository (ports/ included, since the copied script finds the repository
# root from its own place) and with its own build directory, whose libraries must be identical byte for byte. The
# build directories sit beside the copies, not inside them, so that the paths of the build scripts linked by MSVC on
# Windows stay under its limit of 260 characters
check_reproducibility() {
    local work_directory="${WA_REPRODUCIBILITY_WORK_DIR:-$NATIVE_BUILD_DIRECTORY/native-reproducibility}"
    local first="$work_directory/first/wacl" second="$work_directory/second/deeper/path/wacl" copy build_count=0
    rm -rf "$work_directory"
    for copy in "$first" "$second"; do
        build_count=$((build_count + 1))
        mkdir -p "$copy/ports/reimplementations/rust" "$copy/ports/bindings/native_rust_ffi"
        (cd "$REPOSITORY_ROOT/ports/reimplementations/rust" && tar --exclude=./target --exclude=./fuzz/target -cf - .) |
            (cd "$copy/ports/reimplementations/rust" && tar -xf -)
        (cd "$SCRIPT_DIRECTORY" && tar --exclude=./target --exclude=./build -cf - .) |
            (cd "$copy/ports/bindings/native_rust_ffi" && tar -xf -)
        echo "== release build in $copy"
        # Each copy builds in its own directory, whatever WA_NATIVE_BUILD_DIR says for this run
        WA_NATIVE_BUILD_DIR="$work_directory/build$build_count" \
            bash "$copy/ports/bindings/native_rust_ffi/build_native_libraries.sh" build --variants release "$@"
    done
    local status=0 library relative_path compared_count=0
    while IFS= read -r library; do
        relative_path="${library#"$first/ports/bindings/native_rust_ffi/build/native/release/"}"
        compared_count=$((compared_count + 1))
        if cmp -s "$library" "$second/ports/bindings/native_rust_ffi/build/native/release/$relative_path"; then
            echo "identical: $relative_path"
        else
            echo "error: $relative_path differs between $first and $second" >&2
            status=1
        fi
    done < <(find "$first/ports/bindings/native_rust_ffi/build/native/release" -type f ! -name sizes.txt | sort)
    [ $compared_count -gt 0 ] || fail "no library was built"
    [ $status -eq 0 ] && echo "reproducibility check passed: $compared_count libraries"
    return $status
}

command="${1:-build}"
case "$command" in
    build) [ $# -gt 0 ] && shift; build "$@" ;;
    -h | --help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//' ;;
    --*) build "$@" ;;
    check-release) shift; check_release "$@" ;;
    check-test-support) shift; check_test_support "$@" ;;
    check-alignment) shift; check_alignment "$@" ;;
    check-reproducibility) shift; check_reproducibility "$@" ;;
    *) fail "unknown command $command (build, check-release, check-test-support, check-alignment, check-reproducibility)" ;;
esac
