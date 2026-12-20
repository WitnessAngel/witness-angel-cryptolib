#!/usr/bin/env bash
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build and test the flightbox Go encryptor (design D16), on Linux, WSL, macOS or Windows Git Bash:
#   - gofmt, go vet, the dependency allowlist check, go mod verify, the retired API names check
#     (scripts/flightbox/check_retired_api_names.py --tree go);
#   - go test, then go test -race (needs cgo and a C compiler);
#   - the 32-bit tests (GOARCH=386, on amd64 Linux and Windows);
#   - the runtime/secret variant (GOEXPERIMENT=runtimesecret, on linux/amd64 and linux/arm64);
#   - the linux/arm and linux/arm64 tests under qemu-user, when installed;
#   - fuzz smoke runs of each fuzz target;
#   - CGO_ENABLED=0 builds of the tools for every GOOS/GOARCH pair of the specification, with their sizes;
#   - the cryptainers of the 386 test driver compared with those of the amd64 one, on every valid device profile
#     sample, in each format, inline and offloaded, and as flightbox files;
#   - govulncheck, at a pinned version.
# The tools of the host build are then usable by the interop tests, the list (with the Rust and C builds that
# exist) being also written to <build root>/interop_build_dirs.txt:
#   WA_FLIGHTBOX_C_BUILD_DIR=<printed value> pytest ports/reimplementations/c-language/tests/interop
#
# The steps needing optional tools or platforms (a C compiler for -race, a 64-bit x86 host for the 386 steps,
# linux/amd64 or linux/arm64 for runtime/secret, qemu-user, network access for govulncheck, Python for the retired
# API names check and the 386/amd64 comparison) are skipped with a message when unavailable, unless
# WA_REQUIRE_ALL_STEPS=1.
#
# Environment variables (all optional):
#   WA_BUILD_ROOT          directory of the builds (default: ports/reimplementations/go/build)
#   WA_PYTHON              Python interpreter, for the retired API names check and to extract the device profile
#                          samples (default: python3)
#   WA_FUZZ_SECONDS        duration of each fuzz run (default: 60)
#   WA_FUZZ_PARALLEL       fuzzing workers (default: 4)
#   WA_RUST_BUILD_ROOT     builds of the Rust tools to add to the interop list when they exist
#                          (default: ports/reimplementations/rust/target/all)
#   WA_C_BUILD_ROOT        builds of the C tree to add to the interop list when they exist
#                          (default: ports/reimplementations/c-language/build)
#   WA_REQUIRE_ALL_STEPS   1 to fail instead of skipping a step (CI)
# The Go environment (GOROOT, GOPATH, GOCACHE, GOFLAGS, GOTOOLCHAIN) is the caller's; GOTOOLCHAIN=local is advised,
# so that go.mod cannot make the go command download another toolchain.

set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY_DIR="$(cd "$SOURCE_DIR/../../.." && pwd)"
BUILD_ROOT="${WA_BUILD_ROOT:-$SOURCE_DIR/build}"
PYTHON="${WA_PYTHON:-python3}"
FUZZ_SECONDS="${WA_FUZZ_SECONDS:-60}"
FUZZ_PARALLEL="${WA_FUZZ_PARALLEL:-4}"
REQUIRE_ALL_STEPS="${WA_REQUIRE_ALL_STEPS:-0}"
GOVULNCHECK_VERSION="v1.10.0"
# The GOOS/GOARCH pairs of the requirement "Portability" of the specification (GOARM=7 for linux/arm)
CROSS_BUILD_PAIRS=(linux/amd64 linux/arm64 linux/arm linux/386 linux/riscv64 windows/amd64 darwin/arm64)
FUZZ_TARGETS=(
    "./internal/encoding FuzzWACBORSubprofileDecoder"
    "./internal/encoding FuzzNativeMetadataConversion"
    "./internal/core FuzzDeviceProfileLoader"
)

for tool in go gofmt; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: '$tool' not found (see the environment variables at the top of $0)" >&2
        exit 1
    fi
done
# Python is only needed by the retired API names check and the 386/amd64 comparison, skipped without it
HAVE_PYTHON=0
if command -v "$PYTHON" >/dev/null 2>&1; then
    HAVE_PYTHON=1
fi

mkdir -p "$BUILD_ROOT"
BUILD_ROOT="$(cd "$BUILD_ROOT" && pwd)"
cd "$SOURCE_DIR"
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-mod=readonly"

HOST_GOOS="$(go env GOHOSTOS)"
HOST_GOARCH="$(go env GOHOSTARCH)"
EXECUTABLE_SUFFIX=""
PATH_LIST_SEPARATOR=":"
if [ "$HOST_GOOS" = "windows" ]; then
    EXECUTABLE_SUFFIX=".exe"
    PATH_LIST_SEPARATOR=";"
fi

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

# native_path PATH ; the path as the tools and Python of the host see it
native_path() {
    if [ "$HOST_GOOS" = "windows" ] && command -v cygpath >/dev/null 2>&1; then
        cygpath -w "$1"
    else
        echo "$1"
    fi
}

# STATIC CHECKS #

log_step "go version, gofmt, go vet, dependency allowlist, go mod verify"
go version
unformatted_files="$(gofmt -l .)"
if [ -n "$unformatted_files" ]; then
    echo "error: files not formatted by gofmt:" >&2
    echo "$unformatted_files" >&2
    exit 1
fi
# The test driver only builds with the wa_test_driver tag
go vet -tags wa_test_driver ./...
bash ./check_dependency_allowlist.sh
go mod verify

log_step "Retired API names"
if [ "$HAVE_PYTHON" = "1" ]; then
    # The names that the unified encryptor API replaced must not come back in the public package
    "$PYTHON" -I "$(native_path "$REPOSITORY_DIR/scripts/flightbox/check_retired_api_names.py")" --tree go
else
    skip_step "retired API names check: Python interpreter '$PYTHON' not found (WA_PYTHON)"
fi

# TESTS #

log_step "go test"
CGO_ENABLED=0 go test -count=1 ./...

log_step "go test -race"
if [ "$(go env CGO_ENABLED)" = "1" ] && command -v "$(go env CC)" >/dev/null 2>&1; then
    CGO_ENABLED=1 go test -count=1 -race ./...
else
    skip_step "go test -race: cgo is disabled or the C compiler '$(go env CC)' is missing"
fi

CAN_RUN_386=0
if [ "$HOST_GOARCH" = "amd64" ] && { [ "$HOST_GOOS" = "linux" ] || [ "$HOST_GOOS" = "windows" ]; }; then
    CAN_RUN_386=1
fi
log_step "go test, GOARCH=386 (32-bit int)"
if [ "$CAN_RUN_386" = "1" ]; then
    CGO_ENABLED=0 GOARCH=386 go test -count=1 ./...
else
    skip_step "GOARCH=386 tests: only on amd64 Linux or Windows hosts"
fi

log_step "go test, GOEXPERIMENT=runtimesecret"
if [ "$HOST_GOOS" = "linux" ] && { [ "$HOST_GOARCH" = "amd64" ] || [ "$HOST_GOARCH" = "arm64" ]; }; then
    secret_test_log="$BUILD_ROOT/runtimesecret_test.log"
    GOEXPERIMENT=runtimesecret CGO_ENABLED=0 go test -count=1 ./...
    GOEXPERIMENT=runtimesecret CGO_ENABLED=0 go test -count=1 -v -run '^TestSecretErasureVariant$' \
        ./internal/core >"$secret_test_log"
    if ! grep -F "runtime/secret erasure enabled: true" "$secret_test_log" >/dev/null; then
        cat "$secret_test_log"
        echo "error: the runtimesecret build does not run inside secret.Do" >&2
        exit 1
    fi
    echo "runtime/secret erasure enabled: true"
else
    skip_step "runtimesecret variant: runtime/secret only works on linux/amd64 and linux/arm64"
fi

for qemu_pair in "arm qemu-arm" "arm64 qemu-aarch64"; do
    read -r qemu_goarch qemu_command <<< "$qemu_pair"
    log_step "go test, linux/$qemu_goarch under qemu-user"
    if [ "$HOST_GOOS" = "linux" ] && [ "$HOST_GOARCH" = "$qemu_goarch" ]; then
        echo "linux/$qemu_goarch is the host: tested natively above"
    elif [ "$HOST_GOOS" = "linux" ]; then
        qemu_executable=""
        for candidate in "$qemu_command" "$qemu_command-static"; do
            if command -v "$candidate" >/dev/null 2>&1; then
                qemu_executable="$candidate"
                break
            fi
        done
        if [ -n "$qemu_executable" ]; then
            CGO_ENABLED=0 GOOS=linux GOARCH="$qemu_goarch" GOARM=7 go test -count=1 -exec "$qemu_executable" ./...
        else
            skip_step "linux/$qemu_goarch tests: neither $qemu_command nor $qemu_command-static found (qemu-user)"
        fi
    else
        skip_step "linux/$qemu_goarch tests: qemu-user is only used on Linux hosts"
    fi
done

# FUZZING #

log_step "Fuzz targets, $FUZZ_SECONDS s each"
for fuzz_target in "${FUZZ_TARGETS[@]}"; do
    read -r fuzz_package fuzz_function <<< "$fuzz_target"
    echo "Fuzzing $fuzz_function for $FUZZ_SECONDS s"
    # A failing input is written under testdata/fuzz/ of the package, where it becomes a regression test
    CGO_ENABLED=0 go test -run '^$' -fuzz "^$fuzz_function\$" -fuzztime "${FUZZ_SECONDS}s" \
        -parallel "$FUZZ_PARALLEL" "$fuzz_package"
done

# CROSS-COMPILATION #

log_step "CGO_ENABLED=0 builds of the tools"
for pair in "${CROSS_BUILD_PAIRS[@]}"; do
    goos="${pair%/*}"
    goarch="${pair#*/}"
    output_dir="$BUILD_ROOT/${goos}_${goarch}"
    rm -rf "$output_dir"
    mkdir -p "$output_dir"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOARM=7 go build -trimpath -o "$output_dir/" ./cmd/...
    for tool_path in "$output_dir"/*; do
        echo "$pair $(basename "$tool_path"): $(wc -c <"$tool_path" | tr -d ' ') bytes"
    done
done
HOST_TOOLS_DIR="$BUILD_ROOT/host"
rm -rf "$HOST_TOOLS_DIR"
mkdir -p "$HOST_TOOLS_DIR"
# The host tools of the interop tests: the CLI, and the test driver
CGO_ENABLED=0 go build -trimpath -tags wa_test_driver -o "$HOST_TOOLS_DIR/" ./cmd/...

# SAME BYTES ON 32 AND 64 BITS #

log_step "Cryptainers of the 386 and amd64 test drivers"
if [ "$CAN_RUN_386" = "1" ] && [ "$HAVE_PYTHON" = "0" ]; then
    skip_step "386/amd64 comparison: Python interpreter '$PYTHON' not found (WA_PYTHON)"
elif [ "$CAN_RUN_386" = "1" ]; then
    parity_dir="$BUILD_ROOT/parity_386_amd64"
    rm -rf "$parity_dir"
    mkdir -p "$parity_dir/profiles"
    for goarch in 386 amd64; do
        CGO_ENABLED=0 GOOS="$HOST_GOOS" GOARCH="$goarch" go build -trimpath -tags wa_test_driver \
            -o "$parity_dir/$goarch/" ./cmd/wa_flightbox_test_driver
    done
    "$PYTHON" -I - "$(native_path "$SOURCE_DIR/../rust/test_vectors/device_profile_samples.json")" \
        "$(native_path "$parity_dir/profiles")" <<'EOF'
import json, pathlib, sys
samples = json.loads(pathlib.Path(sys.argv[1]).read_text())
for sample in samples:
    if sample["expected_status"] == "WA_STATUS_OK":
        pathlib.Path(sys.argv[2], sample["name"] + ".cbor").write_bytes(bytes.fromhex(sample["cbor"]))
EOF
    head -c 70000 /dev/urandom >"$parity_dir/payload.bin"
    comparison_count=0
    for profile_path in "$parity_dir"/profiles/*.cbor; do
        # A flightbox file holds WA-CBOR documents only
        for parity_case in "json inline" "json offloaded" "cbor inline" "cbor offloaded" "cbor flightbox"; do
            read -r document_format location <<< "$parity_case"
            for goarch in 386 amd64; do
                arguments=(encrypt-cryptainer --profile "$(native_path "$profile_path")"
                    --input "$(native_path "$parity_dir/payload.bin")"
                    --format "$document_format" --chunk-size 1000 --seed 7 --time 17000000000000)
                rm -f "$parity_dir/$goarch.payload"
                if [ "$location" = "flightbox" ]; then
                    arguments+=(--output-flightbox "$(native_path "$parity_dir/$goarch.cryptainer")")
                else
                    arguments+=(--output-cryptainer "$(native_path "$parity_dir/$goarch.cryptainer")")
                fi
                if [ "$location" = "offloaded" ]; then
                    arguments+=(--output-payload "$(native_path "$parity_dir/$goarch.payload")")
                fi
                "$parity_dir/$goarch/wa_flightbox_test_driver$EXECUTABLE_SUFFIX" "${arguments[@]}" \
                    >"$parity_dir/$goarch.json"
            done
            case_name="$(basename "$profile_path") $document_format $location"
            if ! grep -F '"status": "WA_STATUS_OK"' "$parity_dir/amd64.json" >/dev/null; then
                cat "$parity_dir/amd64.json"
                echo "error: $case_name: no cryptainer" >&2
                exit 1
            fi
            for output_name in json cryptainer; do
                cmp "$parity_dir/386.$output_name" "$parity_dir/amd64.$output_name"
            done
            if [ "$location" = "offloaded" ]; then
                cmp "$parity_dir/386.payload" "$parity_dir/amd64.payload"
            fi
            comparison_count=$((comparison_count + 1))
        done
    done
    echo "386 and amd64 drivers: identical outputs on $comparison_count cryptainers"
else
    skip_step "386/amd64 comparison: only on amd64 Linux or Windows hosts"
fi

# SUPPLY CHAIN #

log_step "govulncheck $GOVULNCHECK_VERSION"
GOVULNCHECK_BIN_DIR="$BUILD_ROOT/govulncheck_$GOVULNCHECK_VERSION"
GOVULNCHECK="$GOVULNCHECK_BIN_DIR/govulncheck$EXECUTABLE_SUFFIX"
if [ ! -x "$GOVULNCHECK" ]; then
    # Outside the module, so that x/vuln stays out of its module graph; checked against the Go checksum database
    (cd "$BUILD_ROOT" && GOFLAGS= GOBIN="$(native_path "$GOVULNCHECK_BIN_DIR")" CGO_ENABLED=0 \
        go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION") || true
fi
if [ -x "$GOVULNCHECK" ]; then
    "$GOVULNCHECK" ./...
else
    skip_step "govulncheck: cannot install golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION (network?)"
fi

log_step "All builds and tests passed"
if [ "${#SKIPPED_STEPS[@]}" -ne 0 ]; then
    echo "Skipped steps:"
    printf '  - %s\n' "${SKIPPED_STEPS[@]}"
fi
# The Rust and C builds join the interop tests when they exist: parity between the implementations is then checked
INTEROP_BUILD_DIRS="$(native_path "$HOST_TOOLS_DIR")"
RUST_BUILD_ROOT="${WA_RUST_BUILD_ROOT:-$REPOSITORY_DIR/ports/reimplementations/rust/target/all}"
C_BUILD_ROOT="${WA_C_BUILD_ROOT:-$REPOSITORY_DIR/ports/reimplementations/c-language/build}"
for other_build_dir in "$RUST_BUILD_ROOT/rustcrypto/debug" "$RUST_BUILD_ROOT/wolfcrypt/debug" \
    "$C_BUILD_ROOT/gcc_mbedtls" "$C_BUILD_ROOT/gcc_wolfcrypt"; do
    if [ -x "$other_build_dir/wa_flightbox_test_driver$EXECUTABLE_SUFFIX" ]; then
        INTEROP_BUILD_DIRS="$INTEROP_BUILD_DIRS$PATH_LIST_SEPARATOR$(native_path "$other_build_dir")"
    fi
done
echo "$INTEROP_BUILD_DIRS" >"$BUILD_ROOT/interop_build_dirs.txt"
echo "Interop builds: WA_FLIGHTBOX_C_BUILD_DIR=$INTEROP_BUILD_DIRS"
