// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The cryptainers that the tests make with platform randomness, kept with a manifest.json for the pytest check
 * ports/bindings/tests/test_binding_outputs_decryption.py, which decrypts them with wacryptolib.
 *
 * <p>The directory is the system property {@code wa.flightbox.binding.outputs.dir} on the JVM (none: nothing is
 * kept), and the {@code binding-outputs} external files directory of the app under test on Android, found by
 * reflection so that these tests compile without the Android libraries. It is emptied at the first output of the
 * process; the manifest is rewritten after each output.
 */
final class BindingOutputs {
    static final String DIRECTORY_PROPERTY = "wa.flightbox.binding.outputs.dir";

    private static final List<String> entries = new ArrayList<>();
    private static @Nullable File directory;
    private static boolean directoryLookedUp;

    private BindingOutputs() {}

    /** The output directory, or null when outputs are not kept. */
    static synchronized @Nullable File directory() {
        if (!directoryLookedUp) {
            directoryLookedUp = true;
            File found = findDirectory();
            if (found != null) {
                deleteContents(found);
                if (!found.isDirectory() && !found.mkdirs()) {
                    throw new IllegalStateException("cannot create " + found);
                }
                directory = found;
            }
        }
        return directory;
    }

    private static @Nullable File findDirectory() {
        String property = System.getProperty(DIRECTORY_PROPERTY);
        if (property != null && !property.isEmpty()) {
            return new File(property);
        }
        if (!"Dalvik".equals(System.getProperty("java.vm.name"))) {
            return null;
        }
        try {
            Object instrumentation = Class.forName("androidx.test.platform.app.InstrumentationRegistry")
                    .getMethod("getInstrumentation")
                    .invoke(null);
            Object context = instrumentation.getClass().getMethod("getTargetContext").invoke(instrumentation);
            return (File) context.getClass().getMethod("getExternalFilesDir", String.class).invoke(context, "binding-outputs");
        } catch (ReflectiveOperationException error) {
            throw new IllegalStateException("no external files directory for the binding outputs", error);
        }
    }

    private static void deleteContents(File root) {
        File[] children = root.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            if (child.isDirectory()) {
                deleteContents(child);
            }
            if (!child.delete()) {
                throw new IllegalStateException("cannot delete " + child);
            }
        }
    }

    /**
     * Keep a cryptainer, and its payload ciphertext when offloaded.
     *
     * @param name the name of the output, unique in the process, made of letters, digits and underscores
     * @param profileName the profile of the interop suite the cryptainer was made from
     * @param cryptainer the finished cryptainer
     * @param payloadCiphertext the payload ciphertext, or null when inline
     * @param metadataName the metadata sample of the interop suite the cryptainer holds, or null for none
     * @param payload the payload the cryptainer must decrypt to
     */
    static synchronized void keep(
            String name,
            String profileName,
            FinishedCryptainer cryptainer,
            byte @Nullable [] payloadCiphertext,
            @Nullable String metadataName,
            byte[] payload)
            throws IOException {
        File root = directory();
        if (root == null) {
            return;
        }
        String cryptainerName = name + cryptainer.getCryptainerSuffix();
        write(new File(root, cryptainerName), cryptainer.toByteArray());
        String payloadFileName = null;
        if (payloadCiphertext != null) {
            payloadFileName = cryptainerName + CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX;
            write(new File(root, payloadFileName), payloadCiphertext);
        }
        keepFiles(name, profileName, cryptainerName, payloadFileName, metadataName, payload);
    }

    /** Keep files already written into {@link #directory()}, named relative to it. */
    static synchronized void keepFiles(
            String name,
            String profileName,
            String cryptainerName,
            @Nullable String payloadFileName,
            @Nullable String metadataName,
            byte[] payload)
            throws IOException {
        File root = directory();
        if (root == null) {
            return;
        }
        entries.add("{\"name\": " + TestJson.quote(name)
                + ", \"profile_name\": " + TestJson.quote(profileName)
                + ", \"cryptainer\": " + TestJson.quote(cryptainerName)
                + ", \"payload_file\": " + (payloadFileName == null ? "null" : TestJson.quote(payloadFileName))
                + ", \"metadata_name\": " + (metadataName == null ? "null" : TestJson.quote(metadataName))
                + ", \"payload_sha256\": " + TestJson.quote(TestData.sha256Hex(payload)) + "}");
        StringBuilder manifest = new StringBuilder("{\"outputs\": [\n");
        for (int index = 0; index < entries.size(); index++) {
            manifest.append(index == 0 ? "  " : ",\n  ").append(entries.get(index));
        }
        manifest.append("\n]}\n");
        write(new File(root, "manifest.json"), manifest.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static void write(File file, byte[] bytes) throws IOException {
        try (OutputStream output = new FileOutputStream(file)) {
            output.write(bytes);
        }
    }
}
