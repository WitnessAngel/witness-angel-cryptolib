// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.Test;

/**
 * The golden parity cases of the FFI layer (ports/bindings/golden_parity_cases/cases.json) through the Java API of a
 * test build: every cryptainer and payload ciphertext equal to the golden bytes, and every flightbox file equal to the
 * golden file as a whole, with each chunk size of the case, and through the other input forms.
 */
public class GoldenCaseReplayTest {
    @Test
    public void everyGoldenCaseGivesTheGoldenBytesWithEveryChunkSize() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        List<TestData.GoldenCase> cases = TestData.goldenCases();
        assertEquals(69, cases.size());
        List<String> failures = new ArrayList<>();
        int replays = 0;
        for (TestData.GoldenCase goldenCase : cases) {
            try (DeviceProfile profile = DeviceProfile.load(goldenCase.profileCbor)) {
                CryptainerMetadata metadata = goldenCase.metadataCbor == null
                        ? null
                        : CryptainerMetadata.fromWaCbor(goldenCase.metadataCbor);
                for (int chunkSize : goldenCase.chunkSizes) {
                    if (goldenCase.flightboxFile != null) {
                        replays++;
                        replayFlightboxFile(goldenCase, profile, metadata, chunkSize, failures);
                        continue;
                    }
                    byte[][] outputs = TestEnvironment.encryptDeterministically(
                            profile,
                            metadata,
                            TestEnvironment.options(goldenCase.documentFormat),
                            goldenCase.offloaded,
                            goldenCase.payload,
                            chunkSize,
                            goldenCase.seed);
                    replays++;
                    if (!Arrays.equals(goldenCase.cryptainer, outputs[0])) {
                        failures.add(goldenCase.name + " chunk size " + chunkSize + ": cryptainer differs");
                    }
                    if (!Arrays.equals(goldenCase.payloadCiphertext, outputs[1])) {
                        failures.add(goldenCase.name + " chunk size " + chunkSize + ": payload ciphertext differs");
                    }
                }
            }
        }
        assertTrue(failures.size() + " failures:\n" + String.join("\n", failures), failures.isEmpty());
        // 48 inline and offloaded cases with five chunk sizes each, and 21 flightbox file cases with one
        assertEquals(48 * 5 + 21, replays);
    }

    /** Scenario "Golden flightbox replay" of the Java spec: the whole file, byte for byte. */
    private static void replayFlightboxFile(
            TestData.GoldenCase goldenCase,
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            int chunkSize,
            List<String> failures)
            throws FlightboxException, IOException {
        byte[] goldenFile = goldenCase.flightboxFile;
        assertTrue(goldenCase.name, goldenFile != null && goldenCase.offloaded);
        assertEquals(goldenCase.name, DocumentFormat.CBOR, goldenCase.documentFormat);
        FlightboxFiles.RecordingOutput output = TestEnvironment.encryptFlightboxFileDeterministically(
                profile, metadata, EncryptorOptions.defaults(), goldenCase.payload, chunkSize, goldenCase.seed);
        byte[] file = output.toByteArray();
        if (!Arrays.equals(goldenFile, file)) {
            failures.add(goldenCase.name + " chunk size " + chunkSize + ": flightbox file differs");
            return;
        }
        FlightboxFiles.Items items = FlightboxFiles.split(file);
        if (!Arrays.equals(goldenCase.cryptainer, items.tail)) {
            failures.add(goldenCase.name + ": the tail is not the golden cryptainer");
        }
        if (!Arrays.equals(goldenCase.payloadCiphertext, items.payloadCiphertext())) {
            failures.add(goldenCase.name + ": the chunks do not hold the golden payload ciphertext");
        }
        if (output.commitCount() != 2) {
            failures.add(goldenCase.name + ": " + output.events);
        }
    }

    @Test
    public void goldenMetadataTreesEncodeToTheGoldenBytes() throws Exception {
        int checked = 0;
        for (TestData.GoldenCase goldenCase : TestData.goldenCases()) {
            if (goldenCase.metadataCbor == null) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, @Nullable Object> tree = (Map<String, @Nullable Object>) TestData.metadataTree(goldenCase.metadataDescription);
            assertArrayEquals(goldenCase.name, goldenCase.metadataCbor, CryptainerMetadata.of(tree).toWaCbor());
            assertArrayEquals(goldenCase.name, goldenCase.metadataCbor, CryptainerMetadata.of(TestData.asciiMetadata()).toWaCbor());
            checked++;
        }
        // 24 inline and offloaded cases, and 3 flightbox file cases
        assertEquals(27, checked);
    }

    /** The golden cases with metadata given as a Java map, and the payload as a stream and as buffers. */
    @Test
    public void otherInputFormsGiveTheGoldenBytes() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        for (TestData.GoldenCase goldenCase : TestData.goldenCases()) {
            if (!goldenCase.name.startsWith("synthetic_all_payload_algos/")) {
                continue;
            }
            CryptainerMetadata metadata = goldenCase.metadataDescription == null
                    ? null
                    : CryptainerMetadata.of(TestJson.asObject(TestData.metadataTree(goldenCase.metadataDescription)));
            try (DeviceProfile profile = DeviceProfile.load(goldenCase.profileCbor)) {
                for (int form = 0; form < 3; form++) {
                    ByteArrayOutputStream payloadStream = new ByteArrayOutputStream();
                    FlightboxFiles.RecordingOutput flightboxFileOutput = new FlightboxFiles.RecordingOutput();
                    EncryptorOptions options = TestEnvironment.options(goldenCase.documentFormat);
                    try (CryptainerEncryptor encryptor = goldenCase.flightboxFile != null
                            ? FlightboxTestSupport.createDeterministicFlightboxFile(
                                    profile, metadata, options, flightboxFileOutput, goldenCase.seed,
                                    goldenCase.startTime)
                            : goldenCase.offloaded
                            ? FlightboxTestSupport.createDeterministicOffloaded(
                                    profile, metadata, options, payloadStream, goldenCase.seed, goldenCase.startTime)
                            : FlightboxTestSupport.createDeterministicInline(
                                    profile, metadata, options, goldenCase.seed, goldenCase.startTime)) {
                        if (form == 0) {
                            encryptor.encryptAll(new ByteArrayInputStream(goldenCase.payload));
                        } else if (form == 1) {
                            java.nio.ByteBuffer buffer = java.nio.ByteBuffer.allocateDirect(goldenCase.payload.length);
                            buffer.put(goldenCase.payload);
                            ((java.nio.Buffer) buffer).flip();
                            encryptor.encryptChunk(buffer);
                        } else {
                            encryptor.encryptChunk(java.nio.ByteBuffer.wrap(goldenCase.payload).asReadOnlyBuffer());
                        }
                        assertArrayEquals(goldenCase.name + " form " + form, goldenCase.cryptainer,
                                encryptor.finalizeCryptainer().toByteArray());
                    }
                    if (goldenCase.flightboxFile != null) {
                        // A chunk item follows each chunk call, and the payload is given here in other calls than
                        // in the golden case: the items match, and the whole file when the calls match too
                        String label = goldenCase.name + " form " + form;
                        byte[] file = flightboxFileOutput.toByteArray();
                        FlightboxFiles.Items expected = FlightboxFiles.split(goldenCase.flightboxFile);
                        FlightboxFiles.Items actual = FlightboxFiles.split(file);
                        assertArrayEquals(label, expected.head, actual.head);
                        assertArrayEquals(label, expected.payloadCiphertext(), actual.payloadCiphertext());
                        assertArrayEquals(label, expected.tail, actual.tail);
                        if (expected.chunks.size() == actual.chunks.size()) {
                            assertArrayEquals(label, goldenCase.flightboxFile, file);
                        }
                    } else {
                        assertArrayEquals(goldenCase.name + " form " + form, goldenCase.payloadCiphertext,
                                payloadStream.toByteArray());
                    }
                }
            }
        }
    }
}
