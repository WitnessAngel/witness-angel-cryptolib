// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The build information of the wrapper and of the native library it loaded, immutable, given by {@link
 * FlightboxLibrary#getBuildInformation()}. Its fields are those of the build information of every flightbox
 * implementation ({@code implementation}, {@code version}, {@code backend}, {@code document_formats}, {@code
 * test_support}), plus the version of the native library, as {@link #toString()} shows them.
 */
public final class BuildInformation {
    private final String version;
    private final String nativeLibraryVersion;
    private final String backend;
    private final List<DocumentFormat> documentFormats;
    private final boolean testSupport;

    BuildInformation(
            String version,
            String nativeLibraryVersion,
            String backend,
            List<DocumentFormat> documentFormats,
            boolean testSupport) {
        this.version = version;
        this.nativeLibraryVersion = nativeLibraryVersion;
        this.backend = backend;
        this.documentFormats = Collections.unmodifiableList(new ArrayList<>(documentFormats));
        this.testSupport = testSupport;
    }

    /**
     * The implementation.
     *
     * @return {@code java}
     */
    public String getImplementation() {
        return FlightboxLibrary.IMPLEMENTATION;
    }

    /**
     * The version of the wrapper.
     *
     * @return {@link FlightboxLibrary#getVersion()}
     */
    public String getVersion() {
        return version;
    }

    /**
     * The version of the native library, that of the Rust flightbox library it is built from.
     *
     * @return the version, such as {@code 0.1.0}
     */
    public String getNativeLibraryVersion() {
        return nativeLibraryVersion;
    }

    /**
     * The crypto backend of the native library.
     *
     * @return the backend name, {@code RUSTCRYPTO}
     */
    public String getBackend() {
        return backend;
    }

    /**
     * The document formats that the native library writes.
     *
     * @return an unmodifiable list, both formats in every build
     */
    public List<DocumentFormat> getDocumentFormats() {
        return documentFormats;
    }

    /**
     * Whether the native library is a test-support build, with the deterministic generator of the test drivers and
     * other test-only natives. Apps ship release builds only.
     *
     * @return true for a test-support build
     */
    public boolean isTestSupport() {
        return testSupport;
    }

    /** The name of a document format in the build information: {@code json} or {@code cbor}. */
    static String documentFormatName(DocumentFormat format) {
        return format == DocumentFormat.CBOR ? "cbor" : "json";
    }

    @Override
    public boolean equals(@Nullable Object other) {
        if (!(other instanceof BuildInformation)) {
            return false;
        }
        BuildInformation information = (BuildInformation) other;
        return version.equals(information.version)
                && nativeLibraryVersion.equals(information.nativeLibraryVersion)
                && backend.equals(information.backend)
                && documentFormats.equals(information.documentFormats)
                && testSupport == information.testSupport;
    }

    @Override
    public int hashCode() {
        return Objects.hash(version, nativeLibraryVersion, backend, documentFormats, testSupport);
    }

    /**
     * The build information as a JSON object, with the keys of every flightbox implementation: {@code
     * {"implementation":"java","version":"0.1.0","native_library_version":"0.1.0","backend":"RUSTCRYPTO",
     * "document_formats":["json","cbor"],"test_support":false}}.
     *
     * @return the JSON text
     */
    @Override
    public String toString() {
        StringBuilder formats = new StringBuilder();
        for (DocumentFormat format : documentFormats) {
            formats.append(formats.length() == 0 ? "\"" : ",\"").append(documentFormatName(format)).append('"');
        }
        // The values are versions and names of the build, without quotes nor backslashes
        return "{\"implementation\":\"" + getImplementation() + "\",\"version\":\"" + version
                + "\",\"native_library_version\":\"" + nativeLibraryVersion + "\",\"backend\":\"" + backend
                + "\",\"document_formats\":[" + formats + "],\"test_support\":" + testSupport + "}";
    }
}
