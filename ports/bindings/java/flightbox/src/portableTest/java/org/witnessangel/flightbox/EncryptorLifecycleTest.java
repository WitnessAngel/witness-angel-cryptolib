// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;
import org.junit.Test;

/** The encryptor lifecycle, failed state, thread safety and reclamation (tasks 4.6 and 4.7). */
public class EncryptorLifecycleTest {
    private static final int LARGE_CHUNK_SIZE = 70001;

    /** Scenario "Try-with-resources" of the Java spec. */
    @Test
    public void tryWithResourcesClosesTheEncryptor() throws Exception {
        CryptainerEncryptor kept;
        byte[] payload = TestData.generatedPayload(5000);
        FinishedCryptainer cryptainer;
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile();
                CryptainerEncryptor encryptor = CryptainerEncryptor.createInline(
                        profile, CryptainerMetadata.of(TestData.asciiMetadata()), EncryptorOptions.defaults())) {
            kept = encryptor;
            assertFalse(encryptor.isClosed());
            assertFalse(encryptor.isOffloaded());
            assertSame(DocumentFormat.EXTENDED_JSON, encryptor.getDocumentFormat());
            encryptor.encryptChunk(payload);
            cryptainer = encryptor.finalizeCryptainer();
            assertTrue(encryptor.isClosed());
        }
        assertTrue(kept.isClosed());
        assertSame(FlightboxStatus.WRONG_STATE,
                assertThrows(FlightboxException.class, () -> kept.encryptChunk(new byte[1])).getStatus());
        assertSame(FlightboxStatus.WRONG_STATE, assertThrows(FlightboxException.class, kept::finalizeCryptainer).getStatus());
        kept.close();

        assertSame(DocumentFormat.EXTENDED_JSON, cryptainer.getDocumentFormat());
        assertEquals(".crypt.json", cryptainer.getCryptainerSuffix());
        byte[] document = cryptainer.toByteArray();
        assertEquals(document.length, cryptainer.getDocumentLength());
        assertNotSame(document, cryptainer.toByteArray());
        document[0] ^= 1;
        assertFalse(document[0] == cryptainer.toByteArray()[0]);
        ByteArrayOutputStream written = new ByteArrayOutputStream();
        cryptainer.writeTo(written);
        assertArrayEquals(cryptainer.toByteArray(), written.toByteArray());
        BindingOutputs.keep(
                "try_with_resources_json_inline",
                TestEnvironment.CORPUS_PROFILE_NAME,
                cryptainer,
                null,
                "ascii",
                payload);
    }

    @Test
    public void closeIsIdempotentInEveryState() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            CryptainerEncryptor unused = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults());
            unused.close();
            unused.close();
            assertTrue(unused.isClosed());
            CryptainerEncryptor fed = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults());
            fed.encryptChunk(new byte[100]);
            fed.close();
            assertSame(FlightboxStatus.WRONG_STATE, assertThrows(FlightboxException.class, fed::finalizeCryptainer).getStatus());
            fed.close();
            CryptainerEncryptor finished = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults());
            finished.finalizeCryptainer();
            finished.close();
            assertSame(FlightboxStatus.WRONG_STATE, assertThrows(FlightboxException.class, finished::finalizeCryptainer).getStatus());
        }
    }

    @Test
    public void encryptPayloadInOneCallGivesAnInlineDocument() throws Exception {
        byte[] payload = TestData.generatedPayload(LARGE_CHUNK_SIZE);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (DocumentFormat format : DocumentFormat.values()) {
                byte[] document = CryptainerEncryptor.encryptPayloadInOneCall(
                        profile, CryptainerMetadata.of(TestData.nonAsciiMetadata()), TestEnvironment.options(format),
                        payload);
                BindingOutputs.keep(
                        "one_call_" + (format == DocumentFormat.CBOR ? "cbor" : "json"),
                        TestEnvironment.CORPUS_PROFILE_NAME,
                        new FinishedCryptainer(document, format, false),
                        null,
                        "non_ascii",
                        payload);
            }
        }
    }

    @Test
    public void invalidOptionsAreRefusedAtCreation() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (int sliceSize : new int[] {0, -16, 17, 4095}) {
                FlightboxException error = assertThrows(
                        FlightboxException.class,
                        () -> CryptainerEncryptor.createInline(
                                profile, null, EncryptorOptions.defaults().withPayloadProcessingSliceSize(sliceSize)));
                assertSame("slice size " + sliceSize, FlightboxStatus.INVALID_ARGUMENT, error.getStatus());
            }
            assertThrows(NullPointerException.class,
                    () -> CryptainerEncryptor.createOffloaded(profile, null, EncryptorOptions.defaults(), DeviceProfileTest.nullValue()));
            assertThrows(NullPointerException.class,
                    () -> CryptainerEncryptor.createInline(profile, null, DeviceProfileTest.nullValue()));
        }
    }

    /** Scenario "Failing payload stream" of the Java spec. */
    @Test
    public void aFailingPayloadStreamFailsTheEncryptor() throws Exception {
        IOException streamError = new IOException("disk full");
        OutputStream failingStream = new OutputStream() {
            @Override
            public void write(int value) throws IOException {
                throw streamError;
            }

            @Override
            public void write(byte[] bytes, int offset, int length) throws IOException {
                throw streamError;
            }
        };
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile();
                CryptainerEncryptor encryptor = CryptainerEncryptor.createOffloaded(
                        profile, null, EncryptorOptions.defaults(), failingStream)) {
            byte[] chunk = TestData.generatedPayload(LARGE_CHUNK_SIZE);
            assertSame(streamError, assertThrows(IOException.class, () -> encryptor.encryptChunk(chunk)));
            assertTrue(encryptor.isClosed());
            assertSame(FlightboxStatus.WRONG_STATE,
                    assertThrows(FlightboxException.class, () -> encryptor.encryptChunk(chunk)).getStatus());
            assertSame(FlightboxStatus.WRONG_STATE, assertThrows(FlightboxException.class, encryptor::finalizeCryptainer).getStatus());
        }
    }

    /** Scenario "Bad slice of an array" of the Java spec, and null arguments. */
    @Test
    public void aBadSliceLeavesTheEncryptorUsable() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile();
                CryptainerEncryptor encryptor = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults())) {
            byte[] eightBytes = new byte[8];
            assertThrows(IndexOutOfBoundsException.class, () -> encryptor.encryptChunk(eightBytes, 10, 10));
            assertThrows(IndexOutOfBoundsException.class, () -> encryptor.encryptChunk(eightBytes, -1, 2));
            assertThrows(IndexOutOfBoundsException.class, () -> encryptor.encryptChunk(eightBytes, 4, -1));
            assertThrows(IndexOutOfBoundsException.class, () -> encryptor.encryptChunk(eightBytes, 1, Integer.MAX_VALUE));
            assertThrows(NullPointerException.class, () -> encryptor.encryptChunk(DeviceProfileTest.<byte[]>nullValue()));
            assertThrows(NullPointerException.class,
                    () -> encryptor.encryptChunk(DeviceProfileTest.<java.nio.ByteBuffer>nullValue()));
            assertThrows(NullPointerException.class,
                    () -> encryptor.encryptAll(DeviceProfileTest.<java.io.InputStream>nullValue()));
            assertFalse(encryptor.isClosed());
            encryptor.encryptChunk(eightBytes, 0, 8);
            encryptor.encryptChunk(eightBytes, 8, 0);
            assertTrue(encryptor.finalizeCryptainer().getDocumentLength() > 0);
        }
    }

    /** Scenario "Panic contained" of the FFI spec, through the JNI edge. */
    @Test
    public void aNativePanicIsTheInternalErrorThenTheWrongState() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile();
                CryptainerEncryptor encryptor = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults())) {
            encryptor.encryptChunk(new byte[10]);
            assertSame(FlightboxStatus.INTERNAL_ERROR,
                    assertThrows(FlightboxException.class, () -> FlightboxTestSupport.triggerPanic(encryptor)).getStatus());
            assertSame(FlightboxStatus.WRONG_STATE,
                    assertThrows(FlightboxException.class, () -> encryptor.encryptChunk(new byte[10])).getStatus());
            assertSame(FlightboxStatus.WRONG_STATE, assertThrows(FlightboxException.class, encryptor::finalizeCryptainer).getStatus());
        }
    }

    /** Scenario "Encryptor handed between threads" of the Java spec. */
    @Test
    public void anEncryptorHandedBetweenThreadsMakesAValidCryptainer() throws Exception {
        byte[] payload = TestData.generatedPayload(300000);
        ByteArrayOutputStream payloadStream = new ByteArrayOutputStream();
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            AtomicReference<@Nullable CryptainerEncryptor> created = new AtomicReference<>();
            AtomicReference<@Nullable FinishedCryptainer> finished = new AtomicReference<>();
            AtomicReference<@Nullable Throwable> failure = new AtomicReference<>();
            runInThread(failure, () -> created.set(CryptainerEncryptor.createOffloaded(
                    profile,
                    CryptainerMetadata.of(TestData.asciiMetadata()),
                    TestEnvironment.options(DocumentFormat.CBOR),
                    payloadStream)));
            CryptainerEncryptor encryptor = created.get();
            runInThread(failure, () -> TestEnvironment.feedInChunks(encryptor, payload, 4096));
            runInThread(failure, () -> finished.set(encryptor.finalizeCryptainer()));
            assertTrue(encryptor.isClosed());
            FinishedCryptainer cryptainer = finished.get();
            assertSame(DocumentFormat.CBOR, cryptainer.getDocumentFormat());
            BindingOutputs.keep(
                    "three_threads_cbor_offloaded",
                    TestEnvironment.CORPUS_PROFILE_NAME,
                    cryptainer,
                    payloadStream.toByteArray(),
                    "ascii",
                    payload);
        }
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void runInThread(AtomicReference<@Nullable Throwable> failure, ThrowingRunnable body)
            throws Exception {
        Thread thread = new Thread(() -> {
            try {
                body.run();
            } catch (Throwable error) {
                failure.set(error);
            }
        });
        thread.start();
        thread.join();
        Throwable error = failure.get();
        if (error instanceof Exception) {
            throw (Exception) error;
        }
        if (error != null) {
            throw new AssertionError(error);
        }
    }

    /** Scenario "Close racing with chunks" of the Java spec. */
    @Test
    public void closeRacingWithChunksNeverUsesAReleasedEncryptor() throws Exception {
        byte[] chunk = TestData.generatedPayload(20000);
        List<Throwable> unexpected = new ArrayList<>();
        AtomicInteger succeeded = new AtomicInteger();
        AtomicInteger refused = new AtomicInteger();
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (int round = 0; round < 50; round++) {
                ByteArrayOutputStream payloadStream = new ByteArrayOutputStream();
                CryptainerEncryptor encryptor = round % 2 == 0
                        ? CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults())
                        : CryptainerEncryptor.createOffloaded(profile, null, EncryptorOptions.defaults(), payloadStream);
                CountDownLatch started = new CountDownLatch(2);
                AtomicBoolean stop = new AtomicBoolean();
                List<Thread> feeders = new ArrayList<>();
                for (int feederIndex = 0; feederIndex < 2; feederIndex++) {
                    Thread feeder = new Thread(() -> {
                        started.countDown();
                        while (!stop.get()) {
                            try {
                                encryptor.encryptChunk(chunk, 3, chunk.length - 3);
                                succeeded.incrementAndGet();
                            } catch (FlightboxException error) {
                                if (error.getStatus() != FlightboxStatus.WRONG_STATE) {
                                    synchronized (unexpected) {
                                        unexpected.add(error);
                                    }
                                }
                                refused.incrementAndGet();
                                return;
                            } catch (Throwable error) {
                                synchronized (unexpected) {
                                    unexpected.add(error);
                                }
                                return;
                            }
                        }
                    });
                    feeder.start();
                    feeders.add(feeder);
                }
                started.await();
                Thread.sleep(round % 5);
                encryptor.close();
                for (Thread feeder : feeders) {
                    feeder.join(60000);
                }
                stop.set(true);
                assertTrue(encryptor.isClosed());
            }
        }
        assertTrue(unexpected.toString(), unexpected.isEmpty());
        assertEquals(100, refused.get());
        assertTrue(succeeded.get() > 0);
    }

    /** Scenario "Forgotten encryptor" of the Java spec. */
    @Test
    public void forgottenEncryptorsAreReleasedAtALaterCreation() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        try (DeviceProfile profile = DeviceProfile.load(TestData.deviceProfileSample("minimal_rsa_authenticator"))) {
            long liveBefore = FlightboxTestSupport.liveEncryptorCount();
            createForgottenEncryptors(profile, 1000);
            assertTrue(FlightboxTestSupport.liveEncryptorCount() >= liveBefore + 1000);
            long liveAfter = Long.MAX_VALUE;
            for (int attempt = 0; attempt < 200 && liveAfter > liveBefore; attempt++) {
                Runtime.getRuntime().gc();
                Thread.sleep(20);
                CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults()).close();
                liveAfter = FlightboxTestSupport.liveEncryptorCount();
            }
            assertTrue("still " + (liveAfter - liveBefore) + " live encryptors", liveAfter <= liveBefore);
        }
    }

    /** Separate, so that no reference to the encryptors stays in the frame of the test. */
    private static void createForgottenEncryptors(DeviceProfile profile, int count)
            throws FlightboxException, IOException {
        for (int index = 0; index < count; index++) {
            CryptainerEncryptor encryptor = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults());
            encryptor.encryptChunk(new byte[] {(byte) index}, 0, 1);
        }
    }

    @Test
    public void forgottenProfilesAreReleasedAtALaterCreation() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        byte[] cbor = TestData.deviceProfileSample("minimal_rsa_authenticator");
        long liveBefore = FlightboxTestSupport.liveProfileCount();
        for (int index = 0; index < 200; index++) {
            DeviceProfile.load(cbor);
        }
        assertTrue(FlightboxTestSupport.liveProfileCount() >= liveBefore + 200);
        long liveAfter = Long.MAX_VALUE;
        for (int attempt = 0; attempt < 200 && liveAfter > liveBefore; attempt++) {
            Runtime.getRuntime().gc();
            Thread.sleep(20);
            DeviceProfile.load(cbor).close();
            liveAfter = FlightboxTestSupport.liveProfileCount();
        }
        assertTrue("still " + (liveAfter - liveBefore) + " live profiles", liveAfter <= liveBefore);
    }
}
