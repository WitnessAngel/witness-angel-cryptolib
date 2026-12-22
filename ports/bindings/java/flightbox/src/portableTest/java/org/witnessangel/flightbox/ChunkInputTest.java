// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.After;
import org.junit.Test;

/**
 * The chunk inputs (tasks 3.4 and 4.7): every form gives the bytes of byte array chunks, buffers' positions advance to
 * their limits, the copies of read-only buffers and the window arrays of streams are zero-filled, a buffer of any kind
 * is one chunk call, and byte array chunks go through a scratch buffer of at most 64 KiB that holds only zeros between
 * calls.
 */
public class ChunkInputTest {
    private static final long SEED = 4242;
    private static final int PAYLOAD_SIZE = 3 * CryptainerEncryptor.WINDOW_SIZE + 12345;
    private static final int OFFSET = 7;

    @After
    public void removeObserver() {
        CryptainerEncryptor.zeroFilledWindowObserver = null;
    }

    /** The output of the payload in 4096-byte array chunks, with the deterministic generator. */
    private static byte[][] referenceOutput(DeviceProfile profile, boolean offloaded, byte[] payload) throws Exception {
        return TestEnvironment.encryptDeterministically(
                profile, null, TestEnvironment.options(DocumentFormat.CBOR), offloaded, payload, 4096, SEED);
    }

    private interface ChunkFeeder {
        void feed(CryptainerEncryptor encryptor, byte[] payload) throws Exception;
    }

    private static byte[][] outputWith(DeviceProfile profile, boolean offloaded, byte[] payload, ChunkFeeder feeder)
            throws Exception {
        ByteArrayOutputStream payloadStream = new ByteArrayOutputStream();
        EncryptorOptions options = TestEnvironment.options(DocumentFormat.CBOR);
        long startTime = FlightboxTestSupport.DEFAULT_START_TIME;
        try (CryptainerEncryptor encryptor = offloaded
                ? FlightboxTestSupport.createDeterministicOffloaded(profile, null, options, payloadStream, SEED, startTime)
                : FlightboxTestSupport.createDeterministicInline(profile, null, options, SEED, startTime)) {
            feeder.feed(encryptor, payload);
            return new byte[][] {encryptor.finalizeCryptainer().toByteArray(), payloadStream.toByteArray()};
        }
    }

    /** Buffers holding {@code payload[from, to)} as their remaining bytes, at a non-zero position. */
    private static ByteBuffer directBuffer(byte[] payload, int from, int to) {
        ByteBuffer buffer = ByteBuffer.allocateDirect(OFFSET + (to - from) + 5);
        ((Buffer) buffer).position(OFFSET);
        buffer.put(payload, from, to - from);
        ((Buffer) buffer).limit(OFFSET + (to - from));
        ((Buffer) buffer).position(OFFSET);
        return buffer;
    }

    private static ByteBuffer heapBuffer(byte[] payload, int from, int to) {
        // A slice of a wrapped array: a non-zero array offset, and a non-zero position within the slice
        byte[] backing = new byte[3 + OFFSET + (to - from) + 5];
        System.arraycopy(payload, from, backing, 3 + OFFSET, to - from);
        ByteBuffer wrapped = ByteBuffer.wrap(backing);
        ((Buffer) wrapped).position(3);
        ByteBuffer slice = wrapped.slice();
        ((Buffer) slice).limit(OFFSET + (to - from));
        ((Buffer) slice).position(OFFSET);
        return slice;
    }

    private static ByteBuffer readOnlyBuffer(byte[] payload, int from, int to) {
        return heapBuffer(payload, from, to).asReadOnlyBuffer();
    }

    private interface BufferMaker {
        ByteBuffer make(byte[] payload, int from, int to);
    }

    private static ChunkFeeder bufferFeeder(BufferMaker maker, int chunkSize) {
        return (encryptor, payload) -> {
            for (int from = 0; from < payload.length; from += chunkSize) {
                int to = Math.min(payload.length, from + chunkSize);
                ByteBuffer buffer = maker.make(payload, from, to);
                int limit = buffer.limit();
                encryptor.encryptChunk(buffer);
                assertEquals(limit, buffer.position());
                assertEquals(limit, buffer.limit());
            }
        };
    }

    /** Scenario "Buffer input" of the Java spec. */
    @Test
    public void everyBufferKindGivesTheBytesOfArrayChunks() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        byte[] payload = TestData.generatedPayload(PAYLOAD_SIZE);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (boolean offloaded : new boolean[] {false, true}) {
                byte[][] reference = referenceOutput(profile, offloaded, payload);
                BufferMaker[] makers = {ChunkInputTest::directBuffer, ChunkInputTest::heapBuffer, ChunkInputTest::readOnlyBuffer};
                for (int makerIndex = 0; makerIndex < makers.length; makerIndex++) {
                    for (int chunkSize : new int[] {1000, CryptainerEncryptor.WINDOW_SIZE + 1, PAYLOAD_SIZE}) {
                        byte[][] output = outputWith(profile, offloaded, payload, bufferFeeder(makers[makerIndex], chunkSize));
                        String label = "buffer kind " + makerIndex + ", chunk size " + chunkSize + ", offloaded " + offloaded;
                        assertArrayEquals(label, reference[0], output[0]);
                        assertArrayEquals(label, reference[1], output[1]);
                    }
                }
                // Array ranges at non-zero offsets, and empty chunks of every form
                byte[][] ranges = outputWith(profile, offloaded, payload, (encryptor, bytes) -> {
                    byte[] padded = new byte[bytes.length + 20];
                    System.arraycopy(bytes, 0, padded, 11, bytes.length);
                    encryptor.encryptChunk(padded, 11, 5);
                    encryptor.encryptChunk(new byte[0]);
                    encryptor.encryptChunk(ByteBuffer.allocateDirect(0));
                    // Through Buffer: ByteBuffer.limit(int) returning ByteBuffer is not in the Android API of level 24
                    ByteBuffer emptyReadOnly = ByteBuffer.allocate(4).asReadOnlyBuffer();
                    ((Buffer) emptyReadOnly).limit(0);
                    encryptor.encryptChunk(emptyReadOnly);
                    encryptor.encryptChunk(padded, 16, bytes.length - 5);
                });
                assertArrayEquals(reference[0], ranges[0]);
                assertArrayEquals(reference[1], ranges[1]);
            }
        }
    }

    /**
     * One call with a buffer of more than 64 KiB writes one chunk of a flightbox file, whatever the kind of buffer:
     * the file is the one of the same call with an array (FMT section 11.1, at most one chunk per chunk call).
     */
    @Test
    public void aBufferOfAnyKindIsOneChunkOfAFlightboxFile() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        byte[] payload = TestData.generatedPayload(PAYLOAD_SIZE);
        ChunkFeeder[] feeders = {
            CryptainerEncryptor::encryptChunk,
            bufferFeeder(ChunkInputTest::directBuffer, PAYLOAD_SIZE),
            bufferFeeder(ChunkInputTest::heapBuffer, PAYLOAD_SIZE),
            bufferFeeder(ChunkInputTest::readOnlyBuffer, PAYLOAD_SIZE),
        };
        byte @Nullable [] reference = null;
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (int feederIndex = 0; feederIndex < feeders.length; feederIndex++) {
                String label = "feeder " + feederIndex;
                FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
                try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicFlightboxFile(
                        profile, null, EncryptorOptions.defaults(), output, SEED,
                        FlightboxTestSupport.DEFAULT_START_TIME)) {
                    int eventCount = output.events.size();
                    feeders[feederIndex].feed(encryptor, payload);
                    List<String> callEvents = output.events.subList(eventCount, output.events.size());
                    assertEquals(label + ": " + callEvents, 1, callEvents.size());
                    assertTrue(label + ": " + callEvents, callEvents.get(0).startsWith("write "));
                    int chunkCount = FlightboxFiles.split(output.toByteArray()).chunks.size();
                    assertEquals(label, 1, chunkCount);
                    encryptor.finalizeCryptainer();
                }
                byte[] file = output.toByteArray();
                FlightboxFiles.split(file);
                if (reference == null) {
                    reference = file;
                } else {
                    assertArrayEquals(label, reference, file);
                }
            }
        }
    }

    @Test
    public void readOnlyBufferCopiesAndStreamWindowsAreZeroFilled() throws Exception {
        List<byte[]> windows = new ArrayList<>();
        List<Boolean> zeroFilled = new ArrayList<>();
        CryptainerEncryptor.zeroFilledWindowObserver = window -> {
            windows.add(window);
            boolean zeros = true;
            for (byte value : window) {
                zeros &= value == 0;
            }
            zeroFilled.add(zeros);
        };
        byte[] payload = TestData.generatedPayload(PAYLOAD_SIZE);
        for (int index = 0; index < payload.length; index++) {
            payload[index] |= 1;
        }
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile();
                CryptainerEncryptor encryptor = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults())) {
            encryptor.encryptChunk(readOnlyBuffer(payload, 0, payload.length));
            encryptor.encryptAll(new java.io.ByteArrayInputStream(payload));
            encryptor.finalizeCryptainer();
        }
        assertEquals(2, windows.size());
        // The whole read-only buffer copied at once, then the window of the stream
        assertEquals(PAYLOAD_SIZE, windows.get(0).length);
        assertEquals(CryptainerEncryptor.WINDOW_SIZE, windows.get(1).length);
        assertEquals("[true, true]", zeroFilled.toString());
    }

    /** An input stream giving 1 to 7 bytes per read, recording its end and its closing. */
    private static final class ShortReadInputStream extends InputStream {
        private final byte[] bytes;
        private int position;
        private int readCount;
        boolean endReached;
        boolean closed;

        ShortReadInputStream(byte[] bytes) {
            this.bytes = bytes;
        }

        @Override
        public int read() {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] target, int offset, int length) {
            if (position == bytes.length) {
                endReached = true;
                return -1;
            }
            readCount++;
            int count = Math.min(Math.min(length, 1 + readCount % 7), bytes.length - position);
            if (readCount % 11 == 0) {
                return 0;
            }
            System.arraycopy(bytes, position, target, offset, count);
            position += count;
            return count;
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    /** Scenario "Stream input" of the Java spec. */
    @Test
    public void aStreamWithShortReadsGivesTheBytesOfOneArray() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        byte[] payload = TestData.generatedPayload(20000);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (boolean offloaded : new boolean[] {false, true}) {
                byte[][] oneArray = outputWith(profile, offloaded, payload, CryptainerEncryptor::encryptChunk);
                ShortReadInputStream stream = new ShortReadInputStream(payload);
                byte[][] streamed = outputWith(profile, offloaded, payload, (encryptor, bytes) -> encryptor.encryptAll(stream));
                assertArrayEquals(oneArray[0], streamed[0]);
                assertArrayEquals(oneArray[1], streamed[1]);
                assertTrue(stream.endReached);
                assertFalse(stream.closed);
            }
        }
    }

    @Test
    public void aFailingSourceFailsTheEncryptor() throws Exception {
        IOException sourceError = new IOException("source failed");
        InputStream failing = new InputStream() {
            private int calls;

            @Override
            public int read() throws IOException {
                throw sourceError;
            }

            @Override
            public int read(byte[] target, int offset, int length) throws IOException {
                if (calls++ < 3) {
                    target[offset] = 1;
                    return 1;
                }
                throw sourceError;
            }
        };
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile();
                CryptainerEncryptor encryptor = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults())) {
            assertSame(sourceError, assertThrows(IOException.class, () -> encryptor.encryptAll(failing)));
            assertTrue(encryptor.isClosed());
            assertSame(FlightboxStatus.WRONG_STATE,
                    assertThrows(FlightboxException.class, () -> encryptor.encryptChunk(new byte[1])).getStatus());
        }
    }

    /** The scratch buffer of the JNI edge (task 3.4): byte array chunks copied in windows of at most 64 KiB. */
    @Test
    public void arrayChunksGoThroughABoundedScratchBufferHoldingOnlyZeros() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        byte[] payload = TestData.generatedPayload(1 << 20);
        for (int index = 0; index < payload.length; index++) {
            payload[index] |= 1;
        }
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile();
                CryptainerEncryptor direct = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults());
                CryptainerEncryptor copied = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults())) {
            ByteBuffer buffer = ByteBuffer.allocateDirect(payload.length);
            buffer.put(payload);
            ((Buffer) buffer).flip();
            direct.encryptChunk(buffer);
            assertEquals(0, FlightboxTestSupport.scratchBufferLength(direct));

            assertEquals(0, FlightboxTestSupport.scratchBufferLength(copied));
            copied.encryptChunk(payload, 1, payload.length - 1);
            int length = FlightboxTestSupport.scratchBufferLength(copied);
            assertTrue("scratch buffer of " + length + " bytes", length > 0 && length <= 65536);
            assertTrue(FlightboxTestSupport.scratchBufferHoldsOnlyZeros(copied));
            copied.encryptChunk(payload, 0, 100);
            assertTrue(FlightboxTestSupport.scratchBufferLength(copied) <= 65536);
            assertTrue(FlightboxTestSupport.scratchBufferHoldsOnlyZeros(copied));
        }
    }
}
