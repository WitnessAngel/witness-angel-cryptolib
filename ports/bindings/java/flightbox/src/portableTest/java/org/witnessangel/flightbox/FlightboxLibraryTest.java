// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.Test;

/** The version and the build information (capability flightbox-encryptor-api, "Version and build information"). */
public class FlightboxLibraryTest {
    private static final Pattern NATIVE_VERSION_PATTERN = Pattern.compile("\"version\":\"([^\"]+)\"");

    @Test
    public void theVersionIsASemanticVersion() {
        assertTrue(FlightboxLibrary.getVersion(), FlightboxLibrary.getVersion().matches("[0-9]+\\.[0-9]+\\.[0-9]+"));
    }

    /** The version of the wrapper is the one stated by the README, and that of the Gradle build. */
    @Test
    public void theVersionIsTheOneOfTheReadmeAndOfGradle() throws Exception {
        String readmePath = System.getProperty("wa.flightbox.readme");
        String gradleVersion = System.getProperty("wa.flightbox.gradle.version");
        // Not set on Android, where the sources are not at hand
        assumeNotNull(readmePath, gradleVersion);
        String readme = new String(Files.readAllBytes(new File(readmePath).toPath()), StandardCharsets.UTF_8);
        Matcher statement = Pattern.compile("(?m)^Library version: `([^`]+)`").matcher(readme);
        assertTrue("no version statement in the README", statement.find());
        assertEquals(FlightboxLibrary.getVersion(), statement.group(1));
        assertFalse("several version statements in the README", statement.find());
        assertEquals(FlightboxLibrary.getVersion(), gradleVersion);
    }

    /** Scenario "Build information of a release binding", with the variant of the library under test. */
    @Test
    public void theBuildInformationDescribesTheWrapperAndItsNativeLibrary() {
        BuildInformation information = FlightboxLibrary.getBuildInformation();
        assertSame(information, FlightboxLibrary.getBuildInformation());
        assertEquals("java", information.getImplementation());
        assertEquals(FlightboxLibrary.getVersion(), information.getVersion());
        Matcher nativeVersion = NATIVE_VERSION_PATTERN.matcher(NativeBridge.buildInformation());
        assertTrue(nativeVersion.find());
        assertEquals(nativeVersion.group(1), information.getNativeLibraryVersion());
        assertEquals("RUSTCRYPTO", information.getBackend());
        assertEquals(Arrays.asList(DocumentFormat.EXTENDED_JSON, DocumentFormat.CBOR), information.getDocumentFormats());
        assertThrows(UnsupportedOperationException.class, () -> information.getDocumentFormats().clear());
        String variant = System.getProperty("wa.flightbox.native.variant");
        if (variant != null) {
            assertEquals(variant.equals("test-support"), information.isTestSupport());
        }
        assertEquals(information.isTestSupport(), FlightboxTestSupport.isTestSupportBuild());
        assertEquals(
                "{\"implementation\":\"java\",\"version\":\"" + FlightboxLibrary.getVersion()
                        + "\",\"native_library_version\":\"" + information.getNativeLibraryVersion()
                        + "\",\"backend\":\"RUSTCRYPTO\",\"document_formats\":[\"json\",\"cbor\"],\"test_support\":"
                        + information.isTestSupport() + "}",
                information.toString());
    }

    @Test
    public void theNativeBuildInformationIsParsed() {
        BuildInformation release = FlightboxLibrary.parseNativeBuildInformation(
                "{\"implementation\":\"rust\",\"version\":\"9.8.7\",\"native_library_version\":\"9.8.7\","
                        + "\"backend\":\"RUSTCRYPTO\",\"document_formats\":[\"cbor\"],\"edges\":[\"jni\"],"
                        + "\"test_support\":false}");
        assertEquals("java", release.getImplementation());
        assertEquals(FlightboxLibrary.getVersion(), release.getVersion());
        assertEquals("9.8.7", release.getNativeLibraryVersion());
        assertEquals("RUSTCRYPTO", release.getBackend());
        assertEquals(Arrays.asList(DocumentFormat.CBOR), release.getDocumentFormats());
        assertFalse(release.isTestSupport());
        BuildInformation testSupport = FlightboxLibrary.parseNativeBuildInformation(
                "{\"version\": \"9.8.7\", \"backend\": \"RUSTCRYPTO\", \"document_formats\": [\"json\", \"cbor\"],"
                        + " \"test_support\": true, \"test_support_marker\": \"X\"}");
        assertTrue(testSupport.isTestSupport());
        assertEquals(Arrays.asList(DocumentFormat.EXTENDED_JSON, DocumentFormat.CBOR), testSupport.getDocumentFormats());
        assertNotEquals(release, testSupport);
        assertEquals(testSupport, FlightboxLibrary.parseNativeBuildInformation(
                "{\"version\":\"9.8.7\",\"backend\":\"RUSTCRYPTO\",\"document_formats\":[\"json\",\"cbor\"],"
                        + "\"test_support\":true}"));
        assertThrows(IllegalStateException.class, () -> FlightboxLibrary.parseNativeBuildInformation("{}"));
        assertThrows(IllegalStateException.class, () -> FlightboxLibrary.parseNativeBuildInformation(
                "{\"version\":\"1.0.0\",\"backend\":\"B\",\"document_formats\":[\"xml\"],\"test_support\":false}"));
    }
}
