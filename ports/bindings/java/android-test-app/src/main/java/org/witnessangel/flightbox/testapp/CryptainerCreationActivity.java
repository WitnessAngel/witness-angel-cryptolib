// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.witnessangel.flightbox.CryptainerEncryptor;
import org.witnessangel.flightbox.CryptainerFiles;
import org.witnessangel.flightbox.CryptainerLayout;
import org.witnessangel.flightbox.CryptainerMetadata;
import org.witnessangel.flightbox.DeviceProfile;
import org.witnessangel.flightbox.DocumentFormat;
import org.witnessangel.flightbox.EncryptorOptions;
import org.witnessangel.flightbox.FlightboxException;
import org.witnessangel.flightbox.FlightboxLibrary;

/**
 * Creates a cryptainer and a flightbox file with operating-system randomness and triggers a profile error, logging them
 * under the tag {@value #LOG_TAG} with the build information of the wrapper: the check of the R8 release build (Java
 * spec, "Shrunk app", and scenario "Build information of a release binding" of the flightbox-encryptor-api spec). The
 * flightbox file is written by the file helper into the app's internal files directory, where Android 10 and later
 * refuse hard links, so that its renaming fallback runs. Both are written with a manifest.json into the external files
 * directory {@code binding-outputs}, for the decryption check of wacryptolib.
 */
public final class CryptainerCreationActivity extends Activity {
    static final String LOG_TAG = "WaFlightboxTestApp";
    private static final String PROFILE_NAME = "synthetic_all_payload_algos";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        String result;
        try {
            result = createCryptainerAndTriggerProfileError();
        } catch (Exception | LinkageError error) {
            result = "FAILED " + error;
            Log.e(LOG_TAG, result, error);
        }
        Log.i(LOG_TAG, result);
        view.setText(result);
        setContentView(view);
    }

    private String createCryptainerAndTriggerProfileError() throws Exception {
        byte[] profileCbor = readAsset(PROFILE_NAME + ".cbor");
        byte[] payload = new byte[70001];
        for (int index = 0; index < payload.length; index++) {
            payload[index] = (byte) (index * 31 + (index >>> 8));
        }
        byte[] cryptainer;
        File flightboxDirectory = new File(getFilesDir(), "flightbox-files");
        deleteFiles(flightboxDirectory);
        if (!flightboxDirectory.mkdirs()) {
            throw new IOException("cannot create " + flightboxDirectory);
        }
        File flightboxFile;
        try (DeviceProfile profile = DeviceProfile.load(profileCbor)) {
            EncryptorOptions options = EncryptorOptions.defaults().withDocumentFormat(DocumentFormat.CBOR);
            cryptainer = CryptainerEncryptor.encryptPayloadInOneCall(profile, asciiMetadata(), options, payload);
            flightboxFile = CryptainerFiles.encryptToFiles(profile, asciiMetadata(), options,
                    new ByteArrayInputStream(payload), flightboxDirectory, "r8_release_app.mp4",
                    CryptainerLayout.FLIGHTBOX_FILE).getCryptainerFile();
        }
        // Renamed to its final name, without the temporary ~ file left
        String[] listing = flightboxDirectory.list();
        String flightboxName = "r8_release_app.mp4" + CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX;
        if (listing == null
                || !Arrays.asList(listing).equals(Arrays.asList(flightboxName))
                || !flightboxFile.getName().equals(flightboxName)) {
            throw new IOException("unexpected flightbox files " + Arrays.toString(listing) + " for " + flightboxFile);
        }
        byte[] flightboxFileBytes = readFile(flightboxFile);
        deleteFiles(flightboxDirectory);
        File outputs = getExternalFilesDir("binding-outputs");
        if (outputs == null) {
            throw new IOException("no external files directory");
        }
        String cryptainerName = "r8_release_app" + DocumentFormat.CBOR.getCryptainerSuffix();
        write(new File(outputs, cryptainerName), cryptainer);
        write(new File(outputs, flightboxName), flightboxFileBytes);
        String manifest = "{\"outputs\": [" + manifestEntry("r8_release_app", cryptainerName, payload) + ", "
                + manifestEntry("r8_release_app_flightbox_file", flightboxName, payload) + "]}\n";
        write(new File(outputs, "manifest.json"), manifest.getBytes(StandardCharsets.UTF_8));

        String profileError;
        try (DeviceProfile ignored = DeviceProfile.load(Arrays.copyOf(profileCbor, profileCbor.length / 2))) {
            profileError = "none";
        } catch (FlightboxException error) {
            profileError = error.getClass().getName() + " " + error.getStatus() + " " + error.getStatusName();
        }
        return "cryptainer " + cryptainer.length + " bytes; flightbox file " + flightboxFileBytes.length
                + " bytes; profile error " + profileError + "; build information "
                + FlightboxLibrary.getBuildInformation();
    }

    /** An entry of the manifest.json, for a cryptainer or a flightbox file without payload file. */
    private static String manifestEntry(String name, String cryptainerName, byte[] payload)
            throws NoSuchAlgorithmException {
        return "{\"name\": \"" + name + "\", \"profile_name\": \"" + PROFILE_NAME + "\", \"cryptainer\": \""
                + cryptainerName + "\", \"payload_file\": null, \"metadata_name\": \"ascii\","
                + " \"payload_sha256\": \"" + sha256(payload) + "\"}";
    }

    /** Delete a directory and the files it holds, if it exists. */
    private static void deleteFiles(File directory) throws IOException {
        File[] files = directory.listFiles();
        if (files != null) {
            for (File file : files) {
                if (!file.delete()) {
                    throw new IOException("cannot delete " + file);
                }
            }
        }
        if (directory.exists() && !directory.delete()) {
            throw new IOException("cannot delete " + directory);
        }
    }

    private static byte[] readFile(File file) throws IOException {
        try (InputStream input = new FileInputStream(file)) {
            return readAll(input);
        }
    }

    /** The metadata sample "ascii" of the interop suite. */
    static CryptainerMetadata asciiMetadata() throws FlightboxException {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("device_id", "fb-07");
        metadata.put("sequence", 42);
        metadata.put("negative", -(1L << 40));
        metadata.put("flags", Arrays.asList(true, false, null));
        metadata.put("recording_uid", UUID.fromString("12345678-1234-4234-8234-123456789abc"));
        metadata.put("raw", new byte[] {0x00, 0x01, (byte) 0xfe, (byte) 0xff});
        metadata.put("empty", new LinkedHashMap<String, Object>());
        return CryptainerMetadata.of(metadata);
    }

    private byte[] readAsset(String name) throws IOException {
        try (InputStream input = getAssets().open(name)) {
            return readAll(input);
        }
    }

    private static byte[] readAll(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int length;
        while ((length = input.read(buffer)) > 0) {
            output.write(buffer, 0, length);
        }
        return output.toByteArray();
    }

    private static void write(File file, byte[] bytes) throws IOException {
        try (OutputStream output = new FileOutputStream(file)) {
            output.write(bytes);
        }
    }

    private static String sha256(byte[] bytes) throws NoSuchAlgorithmException {
        StringBuilder text = new StringBuilder();
        for (byte value : MessageDigest.getInstance("SHA-256").digest(bytes)) {
            text.append(String.format("%02x", value & 0xff));
        }
        return text.toString();
    }
}
