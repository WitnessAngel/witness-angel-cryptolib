// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.FileOutputStream;
import org.junit.Test;

/**
 * Scenario "Offloaded encryption into streams" of the Java spec: a corpus profile, an offloaded encryptor writing to
 * a {@code FileOutputStream}, a 1 MiB payload in 4096-byte array chunks, the cryptainer written to another
 * {@code FileOutputStream}, in each document format. wacryptolib decrypts the outputs (the pytest check of the binding
 * outputs), every profile of the golden cases being used once.
 */
public class StreamOutputsTest {
    @Test
    public void offloadedEncryptionIntoFileStreams() throws Exception {
        File outputs = BindingOutputs.directory();
        File target;
        if (outputs == null) {
            target = File.createTempFile("wa-flightbox-streams-", "");
            assertTrue(target.delete() && target.mkdir());
        } else {
            target = outputs;
        }
        byte[] payload = TestData.generatedPayload(1 << 20);
        int written = 0;
        for (String profileName : TestData.goldenProfileNames()) {
            try (DeviceProfile profile = DeviceProfile.load(TestData.goldenProfile(profileName))) {
                for (DocumentFormat format : DocumentFormat.values()) {
                    String name = "streams_" + profileName + "_" + (format == DocumentFormat.CBOR ? "cbor" : "json");
                    File cryptainerFile = new File(target, name + format.getCryptainerSuffix());
                    File payloadFile = new File(cryptainerFile.getPath() + CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX);
                    try (FileOutputStream payloadStream = new FileOutputStream(payloadFile);
                            CryptainerEncryptor encryptor = CryptainerEncryptor.createOffloaded(
                                    profile, CryptainerMetadata.of(TestData.nonAsciiMetadata()),
                                    TestEnvironment.options(format), payloadStream)) {
                        TestEnvironment.feedInChunks(encryptor, payload, 4096);
                        FinishedCryptainer cryptainer = encryptor.finalizeCryptainer();
                        try (FileOutputStream cryptainerStream = new FileOutputStream(cryptainerFile)) {
                            cryptainer.writeTo(cryptainerStream);
                        }
                        // The stream given is not closed by the encryptor
                        payloadStream.write(new byte[0]);
                        payloadStream.getFD().sync();
                    }
                    assertTrue(payloadFile.length() + " bytes", payloadFile.length() >= payload.length);
                    BindingOutputs.keepFiles(
                            name, profileName, cryptainerFile.getName(), payloadFile.getName(), "non_ascii", payload);
                    if (outputs == null) {
                        assertTrue(cryptainerFile.delete() && payloadFile.delete());
                    }
                    written++;
                }
            }
        }
        if (outputs == null) {
            assertTrue(target.delete());
        }
        assertEquals(2 * TestData.goldenProfileNames().size(), written);
    }
}
