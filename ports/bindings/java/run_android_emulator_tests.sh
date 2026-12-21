#!/usr/bin/env bash
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Run the Android test app (design D17, task 7.3) on the emulator or device that `adb` sees, once booted: the
# instrumented tests of the debug build, then the R8 release build, and pull the cryptainers that both made into
# OUTPUT_DIR/instrumented and OUTPUT_DIR/r8, for ports/bindings/tests/test_binding_outputs_decryption.py.
#
# Usage: run_android_emulator_tests.sh OUTPUT_DIR
# Prerequisite: ./gradlew :android-test-app:assembleDebug :android-test-app:assembleDebugAndroidTest
# :android-test-app:assembleRelease, in ports/bindings/java. The tests are run with `am instrument -w` on the installed
# APKs, since connectedAndroidTest uninstalls the app, and its outputs with it. It is the sequence of the manual runs
# of tasks 4.13 and 7.4, which passed on API 24 and API 36 (16 KB pages) emulators and on a physical phone.

set -euo pipefail

OUTPUT_DIR="${1:?usage: $0 OUTPUT_DIR}"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APK_DIR="$SOURCE_DIR/android-test-app/build/outputs/apk"
PACKAGE="org.witnessangel.flightbox.testapp"
APP_OUTPUTS="/sdcard/Android/data/$PACKAGE/files/binding-outputs"

mkdir -p "$OUTPUT_DIR"
rm -rf "$OUTPUT_DIR/instrumented" "$OUTPUT_DIR/r8"
mkdir -p "$OUTPUT_DIR/instrumented" "$OUTPUT_DIR/r8"

adb wait-for-device
until [ "$(adb shell getprop sys.boot_completed | tr -d '\r')" = 1 ]; do sleep 5; done
echo "API level: $(adb shell getprop ro.build.version.sdk | tr -d '\r'), page size: $(adb shell getconf PAGE_SIZE | tr -d '\r')"

wait_for_manifest() {
    for _ in $(seq 60); do
        adb shell "test -s $APP_OUTPUTS/manifest.json" && return 0
        sleep 2
    done
    echo "error: $APP_OUTPUTS/manifest.json was not written" >&2
    return 1
}

uninstall_all() {
    adb uninstall "$PACKAGE" >/dev/null 2>&1 || true
    adb uninstall "$PACKAGE.test" >/dev/null 2>&1 || true
}

# 1. The instrumented tests of the debug build (golden cases, lifecycle, outputs with a manifest.json)
uninstall_all
adb install -r "$APK_DIR/debug/android-test-app-debug.apk"
adb install -r "$APK_DIR/androidTest/debug/android-test-app-debug-androidTest.apk"
# `am instrument` exits with 0 whatever the result: the report is checked
adb shell am instrument -w "$PACKAGE.test/androidx.test.runner.AndroidJUnitRunner" | tee "$OUTPUT_DIR/instrument.log"
grep -q '^OK (' "$OUTPUT_DIR/instrument.log" || { echo "error: the instrumented tests did not all pass" >&2; exit 1; }
wait_for_manifest
adb pull "$APP_OUTPUTS/." "$OUTPUT_DIR/instrumented"

# 2. The R8 release build, shrunk with no rule of its own: its activity creates a cryptainer and a flightbox file, and
# logs their sizes, a profile error and the build information of the wrapper
uninstall_all
adb logcat -c
adb install -r "$APK_DIR/release/android-test-app-release.apk"
adb shell am start -W -n "$PACKAGE/.CryptainerCreationActivity"
wait_for_manifest
adb logcat -d -s WaFlightboxTestApp:* | tee "$OUTPUT_DIR/r8_logcat.txt"
grep -q 'cryptainer [0-9]* bytes' "$OUTPUT_DIR/r8_logcat.txt" || { echo "error: no cryptainer logged by the R8 build" >&2; exit 1; }
grep -q 'flightbox file [0-9]* bytes' "$OUTPUT_DIR/r8_logcat.txt" || { echo "error: no flightbox file logged by the R8 build" >&2; exit 1; }
grep -q 'DECODING_ERROR' "$OUTPUT_DIR/r8_logcat.txt" || { echo "error: no profile error logged by the R8 build" >&2; exit 1; }
grep -q '"implementation":"java".*"backend":"RUSTCRYPTO".*"test_support":false' "$OUTPUT_DIR/r8_logcat.txt" || { echo "error: no release build information logged by the R8 build" >&2; exit 1; }
# Let the files be fully written
sleep 5
adb pull "$APP_OUTPUTS/." "$OUTPUT_DIR/r8"
uninstall_all
