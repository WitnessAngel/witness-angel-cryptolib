// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * The version and the build information of the wrapper (capability flightbox-encryptor-api, "Version and build
 * information").
 */
public final class FlightboxLibrary {
    /** The implementation name of the Java binding in build information. */
    static final String IMPLEMENTATION = "java";

    /** The version of the wrapper, bumped by hand: a unit test compares it with the Gradle version and the README. */
    private static final String VERSION = "0.1.0";

    private static final Pattern VERSION_PATTERN = Pattern.compile("\"version\"\\s*:\\s*\"([^\"\\\\]+)\"");
    private static final Pattern BACKEND_PATTERN = Pattern.compile("\"backend\"\\s*:\\s*\"([^\"\\\\]+)\"");
    private static final Pattern DOCUMENT_FORMATS_PATTERN =
            Pattern.compile("\"document_formats\"\\s*:\\s*\\[([^\\]]*)\\]");
    private static final Pattern TEST_SUPPORT_PATTERN = Pattern.compile("\"test_support\"\\s*:\\s*(true|false)");

    private static @Nullable BuildInformation buildInformation;

    private FlightboxLibrary() {}

    /**
     * The version of the wrapper. It does not load the native library.
     *
     * @return the version, such as {@code 0.1.0}
     */
    public static String getVersion() {
        return VERSION;
    }

    /**
     * The build information of the wrapper and of its native library, which is loaded by the first call.
     *
     * @return the build information, the same object at every call
     * @throws UnsatisfiedLinkError when the native library cannot be loaded
     */
    public static synchronized BuildInformation getBuildInformation() {
        BuildInformation information = buildInformation;
        if (information == null) {
            NativeLibraryLoader.ensureLoaded();
            information = parseNativeBuildInformation(NativeBridge.buildInformation());
            buildInformation = information;
        }
        return information;
    }

    /**
     * The build information of the wrapper over the JSON object of the native library, whose {@code version} is that
     * of the native library.
     *
     * @throws IllegalStateException when a field is missing or unknown
     */
    static BuildInformation parseNativeBuildInformation(String nativeInformation) {
        String nativeLibraryVersion = group(VERSION_PATTERN, nativeInformation);
        String backend = group(BACKEND_PATTERN, nativeInformation);
        List<DocumentFormat> documentFormats = new ArrayList<>();
        for (String name : group(DOCUMENT_FORMATS_PATTERN, nativeInformation).split(",")) {
            String trimmedName = name.trim();
            if (trimmedName.equals("\"json\"")) {
                documentFormats.add(DocumentFormat.EXTENDED_JSON);
            } else if (trimmedName.equals("\"cbor\"")) {
                documentFormats.add(DocumentFormat.CBOR);
            } else if (!trimmedName.isEmpty()) {
                throw new IllegalStateException(
                        "unknown document format " + trimmedName + " in the build information " + nativeInformation);
            }
        }
        boolean testSupport = Boolean.parseBoolean(group(TEST_SUPPORT_PATTERN, nativeInformation));
        return new BuildInformation(VERSION, nativeLibraryVersion, backend, documentFormats, testSupport);
    }

    private static String group(Pattern pattern, String nativeInformation) {
        Matcher matcher = pattern.matcher(nativeInformation);
        if (!matcher.find()) {
            throw new IllegalStateException(
                    "no " + pattern.pattern() + " in the build information of the native library " + nativeInformation);
        }
        return matcher.group(1);
    }
}
