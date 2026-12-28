#!/usr/bin/env bash
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build and test the TypeScript bindings over the WebAssembly build of the Rust flightbox library (OpenSpec change
# add-typescript-flightbox-wasm-bindings, design D13), on Linux, WSL, macOS or Windows (Git Bash), in this order:
#   1. tools and their versions;
#   2. the native Rust host tools (ports/reimplementations/rust), for the golden cases and the interop suite;
#   3. Rust checks of ports/bindings/typescript/rust: formatting, lints, no unsafe code, cargo deny, the lockfile
#      comparison with ports/reimplementations/rust/Cargo.lock, the host-target tests;
#   4. the wasm-bindgen-test suites under Node.js, with the verdicts of the native library, and the build capped
#      at 64 MiB of linear memory;
#   5. the release and test builds of the module (cargo, wasm-bindgen, wasm-opt), the release checks (feature
#      resolution, export allowlist, and the allowlist refusing the test build), the size record check, and the
#      reproducibility double build (in CI, or with WA_CHECK_REPRODUCIBILITY=1);
#   6. npm ci, tsc into dist/ and dist-test/, the package checks, Vitest under Node.js (26, then 22 if given) and
#      in Chromium, Firefox and WebKit, the browser page scenarios, Deno and Bun;
#   7. the 4 GiB + 17 bytes test, with WA_RUN_LARGE_PAYLOAD_TESTS=1;
#   8. the WASI build of the Rust host tools, with their Node.js launchers;
#   9. <build root>/interop_build_dirs.txt (the native and WASI tool directories, for WA_FLIGHTBOX_C_BUILD_DIR) and
#      <build root>/binding_outputs (cryptainers for WA_BINDING_OUTPUTS_DIR).
# Then, from the repository root:
#   WA_FLIGHTBOX_C_BUILD_DIR="$(cat <build root>/interop_build_dirs.txt)" \
#   WA_BINDING_OUTPUTS_DIR=<build root>/binding_outputs WA_RUST_TEST_DRIVER=<native driver> \
#   python -m pytest ports/bindings/golden_parity_cases ports/bindings/tests \
#       ports/reimplementations/c-language/tests/interop
#
# A step whose tool is missing is skipped with a message, unless WA_REQUIRE_ALL_STEPS=1. A failing step is reported
# and the next independent steps still run; the script then exits with status 1, listing every failed step.
#
# Options:
#   --build-only   steps 1, 5 and 6 up to tsc and the package checks (no tests)
#
# Environment variables (all optional):
#   WA_BUILD_ROOT          directory of the builds (default: ports/bindings/typescript/build)
#   WA_PYTHON              Python 3.11+ interpreter (default: python3, or python on Windows)
#   WA_NODE                Node.js 26 (default: node); WA_NODE_22, a Node.js 22 for a second Vitest pass
#   WA_DENO, WA_BUN        Deno and Bun (default: deno, bun)
#   WA_BINARYEN_DIR        an unpacked Binaryen version_133 (bin/wasm-opt); else WA_BINARYEN_ARCHIVE, its release
#                          tarball, else the tarball is downloaded (unless WA_NO_FETCH=1); a tarball is checked
#                          against the SHA-256 below before unpacking
#   WA_JOBS                cargo jobs (default: 6)
#   WA_RUN_LARGE_PAYLOAD_TESTS  1 to run the 4 GiB + 17 bytes test
#   WA_MEASURE_THROUGHPUT  1 to print the throughput of AES_EAX and CHACHA20_POLY1305 in Node.js and each browser
#   WA_CHECK_REPRODUCIBILITY    1 to build the release module twice in two directories and compare (default: 1 in
#                               CI, when CI=true)
#   WA_REQUIRE_ALL_STEPS   1 to fail instead of skipping a step (CI)
#   PLAYWRIGHT_BROWSERS_PATH    where Playwright's browsers are installed

set -uo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY_DIR="$(cd "$SOURCE_DIR/../../.." && pwd)"
WASM_WORKSPACE_DIR="$SOURCE_DIR/rust"
RUST_DIR="$REPOSITORY_DIR/ports/reimplementations/rust"
BUILD_ROOT="${WA_BUILD_ROOT:-$SOURCE_DIR/build}"
JOBS="${WA_JOBS:-6}"
REQUIRE_ALL_STEPS="${WA_REQUIRE_ALL_STEPS:-0}"
RUN_LARGE_PAYLOAD_TESTS="${WA_RUN_LARGE_PAYLOAD_TESTS:-0}"
if [ "${CI:-}" = "true" ]; then
    CHECK_REPRODUCIBILITY="${WA_CHECK_REPRODUCIBILITY:-1}"
else
    CHECK_REPRODUCIBILITY="${WA_CHECK_REPRODUCIBILITY:-0}"
fi
BUILD_ONLY=0
for argument in "$@"; do
    case "$argument" in
        --build-only) BUILD_ONLY=1 ;;
        *) echo "error: unknown argument $argument" >&2; exit 2 ;;
    esac
done

# Pinned tools (design D1, D12); the crate versions are those of rust/Cargo.lock
WASM_BINDGEN_VERSION="0.2.130"
BINARYEN_VERSION="version_133"
BINARYEN_SHA256_LINUX_X86_64="2dc9c7813f5375db93d96ead4b78222fcc3e2677bbb832297af4797782a37489"
BINARYEN_SHA256_WINDOWS_X86_64="17a2cbeac6b5693c5fbafab3838d3c65fd9c1eb38b05f5baec6c657e8c84995b"
BINARYEN_SHA256_MACOS_ARM64="ad66da82ac13f163e424b1643f16c6dfcccc98b5966296b43e52d3cab04f84a8"
BINARYEN_SHA256_MACOS_X86_64="13a9b90be775c6389ce3d1f879cb8627bea56708ba8c122983941d53a8199b95"
# The default features of wasm32-unknown-unknown since Rust 1.87 (design D1)
WASM_OPT_FEATURES=(--enable-bulk-memory --enable-multivalue --enable-mutable-globals
    --enable-nontrapping-float-to-int --enable-reference-types --enable-sign-ext)
WASM_TARGET="wasm32-unknown-unknown"

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) IS_WINDOWS=1; EXE=".exe"; PATH_SEPARATOR=";" ;;
    *) IS_WINDOWS=0; EXE=""; PATH_SEPARATOR=":" ;;
esac
if [ "$IS_WINDOWS" = "1" ]; then
    PYTHON="${WA_PYTHON:-python}"
else
    PYTHON="${WA_PYTHON:-python3}"
fi
NODE="${WA_NODE:-node}"
NODE_22="${WA_NODE_22:-}"
DENO="${WA_DENO:-deno}"
BUN="${WA_BUN:-bun}"

# native_path PATH ; the path as the platform's programs (Node.js, Python, rustc) take it in variables and files
native_path() {
    if [ "$IS_WINDOWS" = "1" ]; then
        cygpath -m "$1"
    else
        printf '%s\n' "$1"
    fi
}

# windows_path PATH ; the path as rustc prints it in panic locations (backslashes on Windows)
compiler_path() {
    if [ "$IS_WINDOWS" = "1" ]; then
        cygpath -w "$1"
    else
        printf '%s\n' "$1"
    fi
}

mkdir -p "$BUILD_ROOT"
BUILD_ROOT="$(cd "$BUILD_ROOT" && pwd)"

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
    if [ "${#FAILED_STEPS[@]}" -gt 0 ]; then
        exit 1
    fi
    exit 0
}

has_tool() {
    command -v "$1" >/dev/null 2>&1
}

# 1. TOOLS #

log_step "Tools"
for tool in cargo rustc "$PYTHON" "$NODE"; do
    if ! has_tool "$tool"; then
        echo "error: '$tool' not found (see the environment variables at the top of $0)" >&2
        exit 1
    fi
done
# wasm-bindgen-test-runner runs the tests under the `node` of PATH: the chosen Node.js comes first
if [ "$NODE" != "node" ]; then
    NODE_DIR="$(dirname "$(command -v "$NODE")")"
    export PATH="$NODE_DIR:$PATH"
fi
echo "Node.js $("$NODE" --version), $(cargo --version), $("$PYTHON" --version 2>&1)"

check_wasm_bindgen_tools() {
    local locked_version tool reported
    locked_version="$(grep -A1 '^name = "wasm-bindgen"$' "$WASM_WORKSPACE_DIR/Cargo.lock" | sed -n 's/^version = "\(.*\)"$/\1/p')"
    if [ "$locked_version" != "$WASM_BINDGEN_VERSION" ]; then
        echo "error: rust/Cargo.lock locks wasm-bindgen $locked_version, the script pins $WASM_BINDGEN_VERSION" >&2
        return 1
    fi
    for tool in wasm-bindgen wasm-bindgen-test-runner; do
        if ! has_tool "$tool"; then
            echo "error: $tool not found: cargo install --locked --version $WASM_BINDGEN_VERSION wasm-bindgen-cli" >&2
            return 1
        fi
        reported="$("$tool" --version | awk '{print $2}')"
        if [ "$reported" != "$WASM_BINDGEN_VERSION" ]; then
            echo "error: $tool $reported, but the wasm-bindgen crate is $WASM_BINDGEN_VERSION" >&2
            return 1
        fi
    done
    echo "wasm-bindgen-cli $WASM_BINDGEN_VERSION, as the crate"
}
if ! run_step "wasm-bindgen-cli version equal to the crate" check_wasm_bindgen_tools; then
    finish
fi

# The Binaryen tarball, checked against its pinned SHA-256 before unpacking
find_wasm_opt() {
    if [ -n "${WA_BINARYEN_DIR:-}" ]; then
        WASM_OPT="$WA_BINARYEN_DIR/bin/wasm-opt$EXE"
        echo "Binaryen from WA_BINARYEN_DIR (unpacked by the caller): $WA_BINARYEN_DIR"
    else
        local platform expected_sha256 archive actual_sha256 unpack_dir
        if [ "$IS_WINDOWS" = "1" ]; then
            platform="x86_64-windows"; expected_sha256="$BINARYEN_SHA256_WINDOWS_X86_64"
        elif [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ]; then
            platform="arm64-macos"; expected_sha256="$BINARYEN_SHA256_MACOS_ARM64"
        elif [ "$(uname -s)" = "Darwin" ]; then
            platform="x86_64-macos"; expected_sha256="$BINARYEN_SHA256_MACOS_X86_64"
        else
            platform="x86_64-linux"; expected_sha256="$BINARYEN_SHA256_LINUX_X86_64"
        fi
        unpack_dir="$BUILD_ROOT/tools/binaryen-$BINARYEN_VERSION-$platform"
        WASM_OPT="$unpack_dir/binaryen-$BINARYEN_VERSION/bin/wasm-opt$EXE"
        if [ ! -x "$WASM_OPT" ]; then
            archive="${WA_BINARYEN_ARCHIVE:-}"
            if [ -z "$archive" ]; then
                if [ "${WA_NO_FETCH:-0}" = "1" ]; then
                    echo "error: no Binaryen (WA_NO_FETCH=1, and neither WA_BINARYEN_DIR nor WA_BINARYEN_ARCHIVE)" >&2
                    return 1
                fi
                mkdir -p "$BUILD_ROOT/downloads"
                archive="$BUILD_ROOT/downloads/binaryen-$BINARYEN_VERSION-$platform.tar.gz"
                curl --fail --location --silent --show-error --output "$archive" \
                    "https://github.com/WebAssembly/binaryen/releases/download/$BINARYEN_VERSION/binaryen-$BINARYEN_VERSION-$platform.tar.gz" ||
                    return 1
            fi
            actual_sha256="$(sha256sum "$archive" | awk '{print $1}')"
            if [ "$actual_sha256" != "$expected_sha256" ]; then
                echo "error: $archive has SHA-256 $actual_sha256, $expected_sha256 expected" >&2
                return 1
            fi
            echo "$archive: SHA-256 $actual_sha256, as pinned"
            mkdir -p "$unpack_dir"
            tar -xzf "$archive" -C "$unpack_dir" || return 1
        fi
    fi
    if ! "$WASM_OPT" --version | grep -F "version ${BINARYEN_VERSION#version_}" >/dev/null; then
        echo "error: $WASM_OPT is not Binaryen $BINARYEN_VERSION: $("$WASM_OPT" --version)" >&2
        return 1
    fi
    "$WASM_OPT" --version
}
if ! run_step "Binaryen $BINARYEN_VERSION" find_wasm_opt; then
    finish
fi

# Paths of the outputs
NATIVE_TOOLS_DIR="$BUILD_ROOT/native_rust/debug"
NATIVE_DRIVER="$NATIVE_TOOLS_DIR/wa_flightbox_test_driver$EXE"
MODULE_DIR="$BUILD_ROOT/module"
WASI_TOOLS_DIR="$BUILD_ROOT/wasi_host_tools"
BINDING_OUTPUTS_DIR="$BUILD_ROOT/binding_outputs"

# 2. NATIVE RUST HOST TOOLS #

build_native_host_tools() {
    (cd "$RUST_DIR" && CARGO_TARGET_DIR="$BUILD_ROOT/native_rust" cargo build --locked -j "$JOBS" -p wa_flightbox_host_tools --features test-driver)
}
NATIVE_TOOLS_BUILT=0
if [ "$BUILD_ONLY" = "0" ] && run_step "Native Rust host tools" build_native_host_tools; then
    NATIVE_TOOLS_BUILT=1
fi

# 3. RUST CHECKS #

rust_formatting_and_lints() {
    (cd "$WASM_WORKSPACE_DIR" &&
        cargo fmt --all --check &&
        CARGO_TARGET_DIR="$WASM_WORKSPACE_DIR/target/lints" cargo clippy --locked -j "$JOBS" --workspace --all-targets \
            -- -D warnings &&
        CARGO_TARGET_DIR="$WASM_WORKSPACE_DIR/target/lints" cargo clippy --locked -j "$JOBS" -p wa_flightbox_wasm \
            --all-targets --target "$WASM_TARGET" --features test-support -- -D warnings)
}
no_unsafe_code() {
    "$PYTHON" "$SOURCE_DIR/scripts/check_no_unsafe_code.py" "$(native_path "$WASM_WORKSPACE_DIR")"
}
cargo_deny() {
    (cd "$WASM_WORKSPACE_DIR" && cargo deny --locked check advisories licenses bans sources)
}
lockfile_comparison() {
    "$PYTHON" "$REPOSITORY_DIR/ports/bindings/scripts/compare_locked_crate_versions.py" \
        "$(native_path "$WASM_WORKSPACE_DIR/Cargo.lock")"
}
host_tests() {
    (cd "$WASM_WORKSPACE_DIR" && cargo test --locked -j "$JOBS" --workspace)
}
if [ "$BUILD_ONLY" = "0" ]; then
    run_step "Rust formatting and lints" rust_formatting_and_lints
    run_step "No unsafe code" no_unsafe_code
    if has_tool cargo-deny; then
        run_step "cargo deny" cargo_deny
    else
        skip_step "cargo deny: cargo-deny not found"
    fi
    run_step "Lockfile comparison with ports/reimplementations/rust/Cargo.lock" lockfile_comparison
    run_step "Host-target tests" host_tests
fi

# 4. WASM-BINDGEN-TEST SUITES #

wasm_bindgen_tests() {
    local verdicts_path="$BUILD_ROOT/native_profile_verdicts.json"
    rm -f "$verdicts_path"
    (cd "$WASM_WORKSPACE_DIR" &&
        WA_NATIVE_PROFILE_VERDICTS="$(native_path "$verdicts_path")" cargo test --locked -j "$JOBS" \
            -p wa_flightbox_wasm --features test-support --test profile_verdicts &&
        WA_NATIVE_PROFILE_VERDICTS="$(native_path "$verdicts_path")" cargo test --locked --release -j "$JOBS" \
            --no-fail-fast -p wa_flightbox_wasm --target "$WASM_TARGET" --features test-support)
}
capped_memory_test() {
    (cd "$WASM_WORKSPACE_DIR" &&
        CARGO_TARGET_DIR="$WASM_WORKSPACE_DIR/target/capped_memory" \
            RUSTFLAGS="-C link-arg=--max-memory=67108864 --cfg wa_capped_linear_memory" \
            cargo test --locked --release -j "$JOBS" -p wa_flightbox_wasm --target "$WASM_TARGET" \
            --features test-support --test capped_memory_inline)
}
if [ "$BUILD_ONLY" = "0" ]; then
    run_step "wasm-bindgen-test suites under Node.js" wasm_bindgen_tests
    run_step "Out-of-memory test, linear memory capped at 64 MiB" capped_memory_test
fi

# 5. MODULE BUILDS AND RELEASE CHECKS #

# remap_flags WORKSPACE_ROOT ; no absolute path of the build machine in the module (design D7)
remap_flags() {
    local workspace_root="$1" cargo_home sysroot
    cargo_home="${CARGO_HOME:-$HOME/.cargo}"
    sysroot="$(cd "$WASM_WORKSPACE_DIR" && rustc --print sysroot)"
    printf -- '--remap-path-prefix=%s=/wacl --remap-path-prefix=%s=/cargo --remap-path-prefix=%s=/rustc' \
        "$(compiler_path "$workspace_root")" "$(compiler_path "$cargo_home")" "$sysroot"
}

# stage_module_workspace STAGE_DIR ; the module is built from a copy of the sources in STAGE_DIR, laid out as in
# ports/ (reimplementations/rust/ and bindings/typescript/rust/ at its root), under a generated cargo workspace manifest
# at STAGE_DIR whose root holds the library crates too. Cargo hashes the absolute path of a path dependency outside the
# workspace root into that crate's metadata, hence into symbol hashes and the function order of the module, while it
# hashes the path relative to the root otherwise: built from ports/bindings/typescript/rust/, the module would change
# with the directory of the checkout (design D7). The generated manifest is the workspace manifest of
# ports/bindings/typescript/rust/ with its paths rebased, the library crates being excluded from the members; the
# lockfile is the same.
stage_module_workspace() {
    local stage_dir="$1" manifest
    rm -rf "$stage_dir"
    mkdir -p "$stage_dir/reimplementations/rust" "$stage_dir/bindings/typescript/rust" || return 1
    (cd "$RUST_DIR" && tar --exclude=target -cf - .) | (cd "$stage_dir/reimplementations/rust" && tar -xf -) ||
        return 1
    (cd "$WASM_WORKSPACE_DIR" && tar --exclude=./target -cf - .) |
        (cd "$stage_dir/bindings/typescript/rust" && tar -xf -) || return 1
    # The manifest and lockfile of the workspace root are removed after the copy, not excluded from it: the tar of macOS
    # (bsdtar) matches --exclude=./Cargo.toml at any depth, and would drop the manifests of the crates too
    rm "$stage_dir/bindings/typescript/rust/Cargo.toml" "$stage_dir/bindings/typescript/rust/Cargo.lock" || return 1
    cp "$WASM_WORKSPACE_DIR/Cargo.lock" "$WASM_WORKSPACE_DIR/rust-toolchain.toml" "$stage_dir/" || return 1
    manifest="$stage_dir/Cargo.toml"
    sed -e 's#"\.\./\.\./\.\./reimplementations/#"reimplementations/#' \
        -e '/^\(default-\)\{0,1\}members = \[/s#"\([a-z_]*\)"#"bindings/typescript/rust/\1"#g' \
        -e 's#^members = \[\(.*\)\]$#members = [\1]\nexclude = ["reimplementations"]#' \
        "$WASM_WORKSPACE_DIR/Cargo.toml" >"$manifest" || return 1
    # The rebasing is checked rather than trusted: no path left relative to ports/bindings/typescript/rust/
    if grep -F '"../' "$manifest" || ! grep -Fx 'exclude = ["reimplementations"]' "$manifest" >/dev/null ||
        grep -E '^(default-)?members = ' "$manifest" | grep -E '"[a-z_]+"' >/dev/null; then
        echo "error: the staged workspace manifest $manifest is not rebased as expected" >&2
        return 1
    fi
}

# build_module OUTPUT_DIR [CARGO FEATURE ARGUMENTS...] ; staging in OUTPUT_DIR/workspace, cargo, wasm-bindgen,
# wasm-opt
build_module() {
    local output_dir="$1"
    shift 1
    local target_dir="$output_dir/cargo_target" stage_dir="$output_dir/workspace"
    rm -rf "$output_dir/glue" "$output_dir/wa_flightbox_wasm_bg.wasm"
    mkdir -p "$output_dir/glue"
    stage_module_workspace "$stage_dir" || return 1
    (cd "$stage_dir" &&
        CARGO_TARGET_DIR="$target_dir" RUSTFLAGS="$(remap_flags "$stage_dir")" \
            cargo build --locked --release -j "$JOBS" -p wa_flightbox_wasm --target "$WASM_TARGET" "$@") || return 1
    wasm-bindgen --target web --out-name wa_flightbox_wasm --remove-name-section --remove-producers-section \
        --out-dir "$output_dir/glue" "$target_dir/$WASM_TARGET/release/wa_flightbox_wasm.wasm" || return 1
    "$WASM_OPT" -Os "${WASM_OPT_FEATURES[@]}" "$output_dir/glue/wa_flightbox_wasm_bg.wasm" \
        -o "$output_dir/wa_flightbox_wasm_bg.wasm" || return 1
    cp "$output_dir/glue/wa_flightbox_wasm.js" "$output_dir/glue/wa_flightbox_wasm.d.ts" "$output_dir/" || return 1
    ls -l "$output_dir/wa_flightbox_wasm_bg.wasm" "$output_dir/wa_flightbox_wasm.js"
}
release_feature_check() {
    local tree_file="$BUILD_ROOT/release_feature_tree.txt"
    (cd "$WASM_WORKSPACE_DIR" && cargo tree --locked -p wa_flightbox_wasm --target "$WASM_TARGET" \
        -e normal,build,features >"$tree_file") || return 1
    if grep -E 'test-support|wa_flightbox_backend_conformance' "$tree_file"; then
        echo "error: the release feature resolution holds the test option (above)" >&2
        return 1
    fi
    # The search itself is checked: it finds the option in the test build's resolution
    (cd "$WASM_WORKSPACE_DIR" && cargo tree --locked -p wa_flightbox_wasm --target "$WASM_TARGET" \
        -e normal,build,features --features test-support) | grep -F wa_flightbox_backend_conformance >/dev/null ||
        { echo "error: the feature check finds no test option in the test build" >&2; return 1; }
    echo "the release resolution has neither test-support nor wa_flightbox_backend_conformance"
}
release_exports_check() {
    "$NODE" "$SOURCE_DIR/scripts/check_module_exports.mjs" "$(native_path "$MODULE_DIR/release/wa_flightbox_wasm_bg.wasm")" \
        "$(native_path "$WASM_WORKSPACE_DIR/release_exports.txt")" || return 1
    # And the test build fails the same check (spec "Release artifact without the test option")
    if "$NODE" "$SOURCE_DIR/scripts/check_module_exports.mjs" "$(native_path "$MODULE_DIR/test/wa_flightbox_wasm_bg.wasm")" \
        "$(native_path "$WASM_WORKSPACE_DIR/release_exports.txt")"; then
        echo "error: the test build passes the release export check" >&2
        return 1
    fi
    echo "the test build is refused by the release export check, as expected"
}
module_sizes() {
    "$WASM_OPT" -Oz "${WASM_OPT_FEATURES[@]}" "$MODULE_DIR/release/glue/wa_flightbox_wasm_bg.wasm" \
        -o "$MODULE_DIR/release/wa_flightbox_wasm_bg.Oz.wasm" || return 1
    "$NODE" "$SOURCE_DIR/scripts/module_sizes.mjs" check "$(native_path "$MODULE_DIR/release")" \
        "$(native_path "$SOURCE_DIR/README.md")" || return 1
    # The check itself is checked, on a copy padded by 15 % (spec "Size regression")
    "$NODE" "$SOURCE_DIR/scripts/module_sizes.mjs" self-test "$(native_path "$MODULE_DIR/release")" \
        "$(native_path "$SOURCE_DIR/README.md")"
}
# Two more release builds, each from its own staged copy of the sources and with its own cargo target directory, at
# paths of different lengths; their files are compared with each other and with the release build's
reproducibility_check() {
    local build_dir file
    for build_dir in "$BUILD_ROOT/reproducibility/a" "$BUILD_ROOT/reproducibility/b/deeper"; do
        rm -rf "$build_dir"
        build_module "$build_dir" || return 1
    done
    for file in wa_flightbox_wasm_bg.wasm wa_flightbox_wasm.js wa_flightbox_wasm.d.ts; do
        if ! cmp "$BUILD_ROOT/reproducibility/a/$file" "$BUILD_ROOT/reproducibility/b/deeper/$file"; then
            echo "error: two release builds in two directories differ ($file)" >&2
            return 1
        fi
        if ! cmp "$BUILD_ROOT/reproducibility/a/$file" "$MODULE_DIR/release/$file"; then
            echo "error: the release build and the builds in two other directories differ ($file)" >&2
            return 1
        fi
    done
    echo "identical .wasm and glue files from three directories, .wasm SHA-256" \
        "$(sha256sum "$MODULE_DIR/release/wa_flightbox_wasm_bg.wasm" | awk '{print $1}')"
}

MODULES_BUILT=0
if run_step "Release build of the module" build_module "$MODULE_DIR/release" &&
    run_step "Test build of the module (test-support)" build_module "$MODULE_DIR/test" --features test-support; then
    MODULES_BUILT=1
    run_step "Release check: feature resolution" release_feature_check
    run_step "Release check: exports allowlist" release_exports_check
    run_step "Module sizes against the README record" module_sizes
    if [ "$CHECK_REPRODUCIBILITY" = "1" ]; then
        run_step "Reproducibility: two release builds in two directories" reproducibility_check
    else
        echo "Reproducibility check not run (CI only, or WA_CHECK_REPRODUCIBILITY=1)"
    fi
fi

# 6. TYPESCRIPT LAYER AND ITS TESTS #

npm_ci() {
    (cd "$SOURCE_DIR" && npm ci --ignore-scripts --no-audit --no-fund) &&
        (cd "$SOURCE_DIR" && { npm audit --omit=dev || { echo "error: npm audit --omit=dev reported issues" >&2; return 1; }; }) &&
        { (cd "$SOURCE_DIR" && npm audit) || echo "(npm audit of the development dependencies, not fatal)"; }
}

# stage_and_compile VARIANT GLUE_DIR OUTPUT_DIR WITH_TESTING ; tsc over src/ and the variant's glue
stage_and_compile() {
    local variant="$1" glue_dir="$2" output_dir="$3" with_testing="$4"
    local stage_dir="$BUILD_ROOT/stage-$variant"
    rm -rf "$stage_dir" "$output_dir"
    mkdir -p "$stage_dir"
    local source_file
    for source_file in "$SOURCE_DIR"/src/*.ts; do
        case "$(basename "$source_file")" in
            wa_flightbox_wasm.d.ts | error_kinds.ts) ;;
            *) cp "$source_file" "$stage_dir/" ;;
        esac
    done
    if [ "$with_testing" = "1" ]; then
        cp -R "$SOURCE_DIR/src/testing" "$stage_dir/testing"
    fi
    cp "$glue_dir/wa_flightbox_wasm.d.ts" "$stage_dir/"
    "$NODE" "$SOURCE_DIR/scripts/generate_error_kinds.mjs" "$(native_path "$glue_dir/wa_flightbox_wasm.js")" \
        "$(native_path "$glue_dir/wa_flightbox_wasm_bg.wasm")" "$(native_path "$stage_dir/error_kinds.ts")" || return 1
    # The stage may be outside the source tree (WA_BUILD_ROOT), with neither the binding's package.json nor its
    # node_modules above it: the stage gets its own "type": "module", without which nodenext compiles the sources as
    # CommonJS, and typeRoots points at the binding's node_modules, where tsc finds @types/node
    printf '{ "type": "module" }\n' >"$stage_dir/package.json"
    cat >"$stage_dir/tsconfig.json" <<EOF
{
  "extends": "$(native_path "$SOURCE_DIR/tsconfig.json")",
  "compilerOptions": {
    "rootDir": ".", "outDir": "$(native_path "$output_dir")", "noEmit": false,
    "typeRoots": ["$(native_path "$SOURCE_DIR/node_modules/@types")"]
  },
  "include": ["./**/*.ts"]
}
EOF
    "$NODE" "$SOURCE_DIR/node_modules/typescript/bin/tsc" -p "$(native_path "$stage_dir/tsconfig.json")" || return 1
    cp "$glue_dir/wa_flightbox_wasm.js" "$glue_dir/wa_flightbox_wasm_bg.wasm" "$output_dir/"
}
typescript_build() {
    # The test glue and the generated error kinds in src/, for the type check of the sources as they are and for
    # editors; the release and test builds are compiled from staged copies with their own glue
    cp "$MODULE_DIR/test/wa_flightbox_wasm.js" "$MODULE_DIR/test/wa_flightbox_wasm.d.ts" "$SOURCE_DIR/src/" &&
        "$NODE" "$SOURCE_DIR/scripts/generate_error_kinds.mjs" "$(native_path "$MODULE_DIR/test/wa_flightbox_wasm.js")" \
            "$(native_path "$MODULE_DIR/test/wa_flightbox_wasm_bg.wasm")" "$(native_path "$SOURCE_DIR/src/error_kinds.ts")" &&
        (cd "$SOURCE_DIR" && "$NODE" node_modules/typescript/bin/tsc -p tsconfig.json --noEmit) &&
        stage_and_compile release "$MODULE_DIR/release" "$SOURCE_DIR/dist" 0 &&
        stage_and_compile test "$MODULE_DIR/test" "$SOURCE_DIR/dist-test" 1
}
package_checks() {
    "$NODE" "$SOURCE_DIR/scripts/check_package.mjs" "$(native_path "$SOURCE_DIR")"
}

TYPESCRIPT_BUILT=0
if [ "$MODULES_BUILT" = "1" ]; then
    if has_tool npm; then
        if run_step "npm ci --ignore-scripts" npm_ci && run_step "tsc into dist/ and dist-test/" typescript_build; then
            TYPESCRIPT_BUILT=1
            run_step "Package checks (manifest, files, entry points)" package_checks
        fi
    else
        skip_step "TypeScript layer: npm not found"
    fi
fi
if [ "$BUILD_ONLY" = "1" ]; then
    finish
fi

vitest_node() {
    local node="$1"
    mkdir -p "$BINDING_OUTPUTS_DIR"
    (cd "$SOURCE_DIR" && WA_BINDING_OUTPUTS_DIR="$(native_path "$BINDING_OUTPUTS_DIR")" \
        "$node" node_modules/vitest/vitest.mjs run --project node)
}
# browser_environment COMMAND... ; on macOS, the browsers get a home of their own: Playwright's Firefox reads
# ~/Library/Application Support/Firefox even with its own profile, which macOS 27 does not let it create or read,
# so that it exits at once with "Could not find profile folder" (microsoft/playwright#42768). macOS gives the
# Library and Downloads folders it creates there an ACL denying their deletion, which chmod -N removes first.
browser_environment() {
    if [ "$(uname -s)" = "Darwin" ]; then
        local browser_home="$BUILD_ROOT/browser_home"
        if [ -e "$browser_home" ]; then
            chmod -R -N "$browser_home" && rm -rf "$browser_home" || return 1
        fi
        mkdir -p "$browser_home" || return 1
        CFFIXED_USER_HOME="$browser_home" "$@"
    else
        "$@"
    fi
}
vitest_browsers() {
    (cd "$SOURCE_DIR" && browser_environment "$NODE" node_modules/vitest/vitest.mjs run --project chromium --project firefox --project webkit)
}
browser_page_scenarios() {
    (cd "$SOURCE_DIR" && browser_environment "$NODE" tests/browser_pages/run_page_scenarios.mjs)
}
deno_tests() {
    # --no-check: the sources are type-checked by tsc; Deno does not take the declarations beside the test build's
    # JavaScript files for their imports
    (cd "$SOURCE_DIR" && "$DENO" test --config deno.json --frozen --no-check --allow-read --allow-env --allow-run --allow-write tests/shared/ tests/runtimes/)
}
bun_tests() {
    (cd "$SOURCE_DIR" && "$BUN" test ./tests/shared/ ./tests/runtimes/)
}
throughput_measurements() {
    # One project at a time, so that the engines do not share the processors; the figures are printed only
    local project log
    for project in node-throughput chromium-throughput firefox-throughput webkit-throughput; do
        log="$BUILD_ROOT/throughput_$project.log"
        if ! (cd "$SOURCE_DIR" && NO_COLOR=1 browser_environment "$NODE" node_modules/vitest/vitest.mjs run --silent=false --project "$project") \
            >"$log" 2>&1 || ! grep -E 'throughput [A-Z0-9_]+ [0-9.]+ MiB/s' "$log"; then
            cat "$log"
            return 1
        fi
    done
}
have_playwright_browsers() {
    (cd "$SOURCE_DIR" && "$NODE" tests/browser_pages/check_browsers.mjs)
}

if [ "$TYPESCRIPT_BUILT" = "1" ]; then
    rm -rf "$BINDING_OUTPUTS_DIR"
    run_step "Vitest under Node.js $("$NODE" --version)" vitest_node "$NODE"
    if [ -n "$NODE_22" ] && has_tool "$NODE_22"; then
        run_step "Vitest under Node.js $("$NODE_22" --version)" vitest_node "$NODE_22"
    else
        skip_step "Vitest under Node.js 22: WA_NODE_22 not set"
    fi
    if have_playwright_browsers; then
        run_step "Vitest in Chromium, Firefox and WebKit" vitest_browsers
        run_step "Browser page scenarios (CSP, MIME type, Vite page, Worker)" browser_page_scenarios
    else
        skip_step "Browser tests: Playwright browsers not installed (npx playwright install)"
    fi
    if has_tool "$DENO"; then
        run_step "Deno $("$DENO" --version | head -n 1 | awk '{print $2}')" deno_tests
    else
        skip_step "Deno tests: deno not found"
    fi
    if has_tool "$BUN"; then
        run_step "Bun $("$BUN" --version)" bun_tests
    else
        skip_step "Bun tests: bun not found"
    fi
    if [ "${WA_MEASURE_THROUGHPUT:-0}" = "1" ]; then
        run_step "Throughput in Node.js, Chromium, Firefox and WebKit" throughput_measurements
    fi
fi

# 7. 4 GIB + 17 BYTES #

large_payload_test() {
    # The golden profile synthetic_all_payload_algos: AES_CBC, AES_EAX and CHACHA20_POLY1305 layers
    local reference_path="$BUILD_ROOT/large_payload_reference.json" profile_path="$BUILD_ROOT/large_payload_profile.cbor"
    "$NODE" -e '
        const [casesPath, profilePath] = process.argv.slice(1);
        const cases = JSON.parse(require("fs").readFileSync(casesPath, "utf8"));
        const found = cases.find((goldenCase) => goldenCase.name.startsWith("synthetic_all_payload_algos/"));
        require("fs").writeFileSync(profilePath, Buffer.from(found.profile_cbor_base64, "base64"));
    ' "$(native_path "$REPOSITORY_DIR/ports/bindings/golden_parity_cases/cases.json")" \
        "$(native_path "$profile_path")" || return 1
    (cd "$WASM_WORKSPACE_DIR" && cargo run --locked --release -j "$JOBS" -p large_payload_reference -- \
        --profile-file "$(native_path "$profile_path")") >"$reference_path" || return 1
    cat "$reference_path"
    (cd "$SOURCE_DIR" && WA_RUN_LARGE_PAYLOAD_TESTS=1 WA_LARGE_PAYLOAD_REFERENCE="$(native_path "$reference_path")" \
        WA_LARGE_PAYLOAD_PROFILE="$(native_path "$profile_path")" \
        "$NODE" node_modules/vitest/vitest.mjs run --project node-large-payload)
}
if [ "$RUN_LARGE_PAYLOAD_TESTS" = "1" ]; then
    if [ "$TYPESCRIPT_BUILT" = "1" ]; then
        run_step "4 GiB + 17 bytes through the module" large_payload_test
    fi
else
    echo
    echo "4 GiB + 17 bytes test not run (WA_RUN_LARGE_PAYLOAD_TESTS=1 runs it)"
fi

# 8. WASI HOST TOOLS #

wasi_host_tools() {
    rustup target add --toolchain 1.96.1 wasm32-wasip1 &&
        (cd "$RUST_DIR" && CARGO_TARGET_DIR="$BUILD_ROOT/wasi_rust" cargo build --locked --release -j "$JOBS" \
            -p wa_flightbox_host_tools --features test-driver --target wasm32-wasip1) || return 1
    rm -rf "$WASI_TOOLS_DIR"
    mkdir -p "$WASI_TOOLS_DIR"
    local tool
    for tool in wa_flightbox_test_driver wa_flightbox_encrypt_file_cli; do
        cp "$BUILD_ROOT/wasi_rust/wasm32-wasip1/release/$tool.wasm" "$SOURCE_DIR/interop/$tool.mjs" "$WASI_TOOLS_DIR/" ||
            return 1
    done
    cp "$SOURCE_DIR/interop/wasi_launcher.mjs" "$WASI_TOOLS_DIR/" || return 1
    local build_info
    build_info="$(cd "$WASI_TOOLS_DIR" && "$NODE" --no-warnings wa_flightbox_test_driver.mjs build-info)" || return 1
    echo "$build_info"
    case "$build_info" in
        *'"target_architecture":"wasm32"'* | *'"target_architecture": "wasm32"'*) ;;
        *) echo "error: the WASI driver does not report target_architecture wasm32" >&2; return 1 ;;
    esac
}
WASI_BUILT=0
if has_tool rustup; then
    if run_step "WASI build of the Rust host tools, with their launchers" wasi_host_tools; then
        WASI_BUILT=1
    fi
else
    skip_step "WASI host tools: rustup not found"
fi

# 9. INTEROP LIST AND BINDING OUTPUTS #

log_step "Interop build list"
INTEROP_BUILD_DIRS=""
if [ "$NATIVE_TOOLS_BUILT" = "1" ]; then
    INTEROP_BUILD_DIRS="$(native_path "$NATIVE_TOOLS_DIR")"
fi
if [ "$WASI_BUILT" = "1" ]; then
    INTEROP_BUILD_DIRS="${INTEROP_BUILD_DIRS:+$INTEROP_BUILD_DIRS$PATH_SEPARATOR}$(native_path "$WASI_TOOLS_DIR")"
fi
printf '%s\n' "$INTEROP_BUILD_DIRS" >"$BUILD_ROOT/interop_build_dirs.txt"
echo "$BUILD_ROOT/interop_build_dirs.txt: $INTEROP_BUILD_DIRS"
echo "WA_BINDING_OUTPUTS_DIR=$(native_path "$BINDING_OUTPUTS_DIR")"
echo "WA_RUST_TEST_DRIVER=$(native_path "$NATIVE_DRIVER")"

finish
