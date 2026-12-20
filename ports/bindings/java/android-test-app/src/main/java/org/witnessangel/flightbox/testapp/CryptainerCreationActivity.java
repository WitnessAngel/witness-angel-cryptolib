// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.File;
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
import org.witnessangel.flightbox.CryptainerMetadata;
import org.witnessangel.flightbox.DeviceProfile;
import org.witnessangel.flightbox.DocumentFormat;
import org.witnessangel.flightbox.EncryptorOptions;
import org.witnessangel.flightbox.FlightboxException;
import org.witnessangel.flightbox.FlightboxLibrary;

/**
 * Creates a cryptainer with operating-system randomness and triggers a profile error, logging both under the tag
 * {@value #LOG_TAG} with the build information of the wrapper: the check of the R8 release build (Java spec, "Shrunk
 * app", and scenario "Build information of a release binding" of the flightbox-encryptor-api spec). The cryptainer is written with a
 * manifest.json into the external files directory {@code binding-outputs}, for the decryption check of wacryptolib.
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
        try (DeviceProfile profile = DeviceProfile.load(profileCbor)) {
            EncryptorOptions options = EncryptorOptions.defaults().withDocumentFormat(DocumentFormat.CBOR);
            cryptainer = CryptainerEncryptor.encryptPayloadInOneCall(profile, asciiMetadata(), options, payload);
        }
        File outputs = getExternalFilesDir("binding-outputs");
        if (outputs == null) {
            throw new IOException("no external files directory");
        }
        String cryptainerName = "r8_release_app" + DocumentFormat.CBOR.getCryptainerSuffix();
        write(new File(outputs, cryptainerName), cryptainer);
        String manifest = "{\"outputs\": [{\"name\": \"r8_release_app\", \"profile_name\": \"" + PROFILE_NAME
                + "\", \"cryptainer\": \"" + cryptainerName + "\", \"payload_file\": null, \"metadata_name\": \"ascii\","
                + " \"payload_sha256\": \"" + sha256(payload) + "\"}]}\n";
        write(new File(outputs, "manifest.json"), manifest.getBytes(StandardCharsets.UTF_8));

        String profileError;
        try (DeviceProfile ignored = DeviceProfile.load(Arrays.copyOf(profileCbor, profileCbor.length / 2))) {
            profileError = "none";
        } catch (FlightboxException error) {
            profileError = error.getClass().getName() + " " + error.getStatus() + " " + error.getStatusName();
        }
        return "cryptainer " + cryptainer.length + " bytes; profile error " + profileError + "; build information "
                + FlightboxLibrary.getBuildInformation();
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
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int length;
            while ((length = input.read(buffer)) > 0) {
                output.write(buffer, 0, length);
            }
            return output.toByteArray();
        }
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
