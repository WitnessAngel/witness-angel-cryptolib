// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.Test;

/**
 * Flightbox file encryptors (task 8.1, java-flightbox-bindings and flightbox-encryptor-api specs): the bytes and the
 * commit points of the file, the failures of the output, and the ready-made outputs over a file.
 */
public class FlightboxFileTest {
    /** A golden case whose payload is cut in chunks of 17 bytes. */
    private static final String GOLDEN_CASE_NAME = "synthetic_all_payload_algos/cbor/flightbox_file/no_metadata/chunks_17";

    private static TestData.GoldenCase goldenCase(String name) {
        for (TestData.GoldenCase goldenCase : TestData.goldenCases()) {
            if (goldenCase.name.equals(name)) {
                return goldenCase;
            }
        }
        throw new AssertionError("no golden case " + name);
    }

    private static byte[] read(File file) throws IOException {
        try (InputStream input = new FileInputStream(file)) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[65536];
            int length;
            while ((length = input.read(buffer)) > 0) {
                output.write(buffer, 0, length);
            }
            return output.toByteArray();
        }
    }

    private static File temporaryFile() throws IOException {
        File file = File.createTempFile("wa-flightbox-file-", CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX);
        file.deleteOnExit();
        return file;
    }

    /** The events of a file whose head and tail were committed, and whose chunk calls committed nothing. */
    private static void assertCommitPoints(List<String> events) {
        assertTrue(events.toString(), events.size() >= 4);
        assertTrue(events.toString(), events.get(0).startsWith("write "));
        assertEquals(events.toString(), "commit", events.get(1));
        for (String event : events.subList(2, events.size() - 2)) {
            assertTrue(events.toString(), event.startsWith("write "));
        }
        assertTrue(events.toString(), events.get(events.size() - 2).startsWith("write "));
        assertEquals(events.toString(), "commit", events.get(events.size() - 1));
    }

    @Test
    public void theHeadAndTheTailAreCommittedAndNothingElse() throws Exception {
        byte[] payload = TestData.generatedPayload(200000);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
            try (CryptainerEncryptor encryptor = CryptainerEncryptor.createFlightboxFile(
                    profile, CryptainerMetadata.of(TestData.asciiMetadata()), EncryptorOptions.defaults(), output)) {
                // Before createFlightboxFile returns: the label and the head, committed
                assertEquals(2, output.events.size());
                assertEquals("commit", output.events.get(1));
                byte[] head = output.toByteArray();
                FlightboxFiles.Items startedItems = FlightboxFiles.split(head);
                assertTrue(startedItems.chunks.isEmpty());
                assertNull(startedItems.tail);
                TestEnvironment.feedInChunks(encryptor, payload, 65536);
                assertEquals(1, output.commitCount());
                FinishedCryptainer cryptainer = encryptor.finalizeCryptainer();
                FlightboxFiles.Items items = FlightboxFiles.split(output.toByteArray());
                assertCommitPoints(output.events);
                assertArrayEquals(items.tail, cryptainer.toByteArray());
                assertEquals(".flightbox", cryptainer.getCryptainerSuffix());
                assertTrue(items.payloadCiphertext().length >= payload.length);
            }
        }
    }

    @Test
    public void eachChunkCallWritesAtMostOneChunk() throws Exception {
        byte[] payload = TestData.generatedPayload(5000);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (int chunkSize : new int[] {1, 15, 16, 17, 4099}) {
                FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
                try (CryptainerEncryptor encryptor = CryptainerEncryptor.createFlightboxFile(
                        profile, null, EncryptorOptions.defaults(), output)) {
                    for (int offset = 0; offset < payload.length; offset += chunkSize) {
                        int eventCount = output.events.size();
                        encryptor.encryptChunk(payload, offset, Math.min(chunkSize, payload.length - offset));
                        assertTrue("chunk size " + chunkSize, output.events.size() - eventCount <= 1);
                    }
                    encryptor.finalizeCryptainer();
                }
                FlightboxFiles.split(output.toByteArray());
                assertCommitPoints(output.events);
            }
        }
    }

    /** Scenario "Commit failure at creation" of the Java spec, for the write and the commit of the head. */
    @Test
    public void aFailingOutputAtCreationGivesNoEncryptor() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (boolean failingCommit : new boolean[] {true, false}) {
                long liveBefore = TestEnvironment.isTestSupportBuild() ? FlightboxTestSupport.liveEncryptorCount() : 0;
                FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
                if (failingCommit) {
                    output.failingCommit = 1;
                } else {
                    output.failingWrite = 1;
                }
                FlightboxException error = assertThrows(FlightboxException.class,
                        () -> CryptainerEncryptor.createFlightboxFile(profile, null, EncryptorOptions.defaults(), output));
                assertSame(FlightboxStatus.SINK_WRITE_FAILURE, error.getStatus());
                assertTrue(error.getCause() instanceof IOException);
                String failure = failingCommit ? "commit 1 failed" : "write 1 failed";
                assertEquals(failure, error.getCause().getMessage());
                assertTrue(error.getMessage(), error.getMessage().startsWith("WA_STATUS_SINK_WRITE_FAILURE: "));
                assertTrue(error.getMessage(), error.getMessage().endsWith(": " + failure));
                assertEquals(failingCommit ? 1 : 0, output.events.size());
                if (TestEnvironment.isTestSupportBuild()) {
                    assertEquals(liveBefore, FlightboxTestSupport.liveEncryptorCount());
                }
            }
        }
    }

    @Test
    public void aFailingChunkWriteFailsTheEncryptor() throws Exception {
        byte[] payload = TestData.generatedPayload(200000);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
            output.failingWrite = 3;
            try (CryptainerEncryptor encryptor = CryptainerEncryptor.createFlightboxFile(
                    profile, null, EncryptorOptions.defaults(), output)) {
                encryptor.encryptChunk(payload, 0, 65536);
                IOException error = assertThrows(IOException.class, () -> encryptor.encryptChunk(payload, 65536, 65536));
                assertEquals("write 3 failed", error.getMessage());
                assertTrue(encryptor.isClosed());
                List<String> eventsAtFailure = Arrays.asList(output.events.toArray(new String[0]));
                FlightboxException late = assertThrows(FlightboxException.class, encryptor::finalizeCryptainer);
                assertSame(FlightboxStatus.WRONG_STATE, late.getStatus());
                // After a failure nothing more is written, in particular no tail
                assertEquals(eventsAtFailure, output.events);
                FlightboxFiles.Items items = FlightboxFiles.split(output.toByteArray());
                assertEquals(1, items.chunks.size());
                assertNull(items.tail);
            }
        }
    }

    @Test
    public void aFailingOutputAtFinalizationIsThrown() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (boolean failingCommit : new boolean[] {true, false}) {
                FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
                if (failingCommit) {
                    output.failingCommit = 2;
                } else {
                    output.failingWrite = 2;
                }
                try (CryptainerEncryptor encryptor = CryptainerEncryptor.createFlightboxFile(
                        profile, null, EncryptorOptions.defaults(), output)) {
                    IOException error = assertThrows(IOException.class, encryptor::finalizeCryptainer);
                    assertEquals(failingCommit ? "commit 2 failed" : "write 2 failed", error.getMessage());
                    assertTrue(encryptor.isClosed());
                    assertSame(FlightboxStatus.WRONG_STATE,
                            assertThrows(FlightboxException.class, encryptor::finalizeCryptainer).getStatus());
                    assertEquals(failingCommit ? 3 : 2, output.events.size());
                }
            }
        }
    }

    /** The document format, offloaded and flightbox file getters, before, during and after the recording. */
    @Test
    public void theGettersHoldInEveryState() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (DocumentFormat format : DocumentFormat.values()) {
                FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
                CryptainerEncryptor encryptor = CryptainerEncryptor.createFlightboxFile(
                        profile, null, TestEnvironment.options(format), output);
                for (int state = 0; state < 4; state++) {
                    if (state == 1) {
                        encryptor.encryptChunk(new byte[100]);
                    } else if (state == 2) {
                        assertEquals(CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX,
                                encryptor.finalizeCryptainer().getCryptainerSuffix());
                    } else if (state == 3) {
                        encryptor.close();
                    }
                    assertTrue(encryptor.isFlightboxFile());
                    assertTrue(encryptor.isOffloaded());
                    assertSame(DocumentFormat.CBOR, encryptor.getDocumentFormat());
                }
            }
            try (CryptainerEncryptor inline = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults());
                    CryptainerEncryptor offloaded = CryptainerEncryptor.createOffloaded(
                            profile, null, EncryptorOptions.defaults(), new ByteArrayOutputStream())) {
                assertFalse(inline.isFlightboxFile());
                assertFalse(offloaded.isFlightboxFile());
                assertTrue(offloaded.isOffloaded());
                assertFalse(inline.finalizeCryptainer().getCryptainerSuffix().equals(".flightbox"));
            }
        }
    }

    /** Scenario "Oversized metadata" of the flightbox-file-format spec. */
    @Test
    public void oversizedMetadataIsRefusedBeforeAnyWrite() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            Map<String, Object> metadata = Collections.singletonMap("blob", new byte[16 * 1024 * 1024]);
            FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
            FlightboxException error = assertThrows(FlightboxException.class, () -> CryptainerEncryptor.createFlightboxFile(
                    profile, CryptainerMetadata.of(metadata), EncryptorOptions.defaults(), output));
            assertSame(FlightboxStatus.INVALID_PROFILE, error.getStatus());
            assertTrue(output.events.isEmpty());
        }
    }

    /**
     * Scenario "FileChannel destination" of the Java spec: the channel, wrapped to count its forces, is forced once
     * after the head and once after the tail; the file is decrypted by wacryptolib through the binding outputs.
     */
    @Test
    public void theFileChannelIsForcedAfterTheHeadAndAfterTheTail() throws Exception {
        File outputs = BindingOutputs.directory();
        File file = outputs == null ? temporaryFile() : new File(outputs, "flightbox_file_channel.flightbox");
        byte[] payload = TestData.generatedPayload(150001);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile();
                RandomAccessFile randomAccessFile = new RandomAccessFile(file, "rw");
                CountingFileChannel channel = new CountingFileChannel(randomAccessFile.getChannel())) {
            try (CryptainerEncryptor encryptor = CryptainerEncryptor.createFlightboxFile(
                    profile, CryptainerMetadata.of(TestData.asciiMetadata()), EncryptorOptions.defaults(),
                    FlightboxFileOutput.of(channel))) {
                assertEquals(1, channel.forceCount);
                assertTrue(channel.forcedMetadata);
                encryptor.encryptAll(new ByteArrayInputStream(payload));
                assertEquals(1, channel.forceCount);
                encryptor.finalizeCryptainer();
                assertEquals(2, channel.forceCount);
            }
            assertTrue(channel.isOpen());
        }
        FlightboxFiles.Items items = FlightboxFiles.split(read(file));
        assertTrue(items.tail != null);
        if (outputs != null) {
            BindingOutputs.keepFiles(
                    "flightbox_file_channel",
                    TestEnvironment.CORPUS_PROFILE_NAME,
                    file.getName(),
                    null,
                    "ascii",
                    payload);
        }
    }

    /** The output over a FileOutputStream writes the golden file, and leaves the stream open. */
    @Test
    public void theFileOutputStreamGetsTheGoldenFile() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        TestData.GoldenCase goldenCase = goldenCase(GOLDEN_CASE_NAME);
        File file = temporaryFile();
        try (DeviceProfile profile = DeviceProfile.load(goldenCase.profileCbor);
                FileOutputStream stream = new FileOutputStream(file)) {
            try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicFlightboxFile(
                    profile, null, EncryptorOptions.defaults(), FlightboxFileOutput.of(stream), goldenCase.seed,
                    goldenCase.startTime)) {
                TestEnvironment.feedInChunks(encryptor, goldenCase.payload, goldenCase.chunkSizes[0]);
                encryptor.finalizeCryptainer();
            }
            stream.write(new byte[0]); // Still open
        }
        assertArrayEquals(goldenCase.flightboxFile, read(file));
        assertTrue(file.delete());
    }

    /** The Extended JSON format of the options, their default, and WA-CBOR give the same WA-CBOR file. */
    @Test
    public void everyDocumentFormatOfTheOptionsGivesTheGoldenFile() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        TestData.GoldenCase goldenCase = goldenCase(GOLDEN_CASE_NAME);
        try (DeviceProfile profile = DeviceProfile.load(goldenCase.profileCbor)) {
            for (DocumentFormat format : DocumentFormat.values()) {
                FlightboxFiles.RecordingOutput output = TestEnvironment.encryptFlightboxFileDeterministically(
                        profile, null, TestEnvironment.options(format), goldenCase.payload, goldenCase.chunkSizes[0],
                        goldenCase.seed);
                assertArrayEquals(format.toString(), goldenCase.flightboxFile, output.toByteArray());
            }
        }
    }

    /**
     * The deterministic creations count their random calls (the test driver's {@code random_call_count}), which the
     * chunk calls leave unchanged: a flightbox file draws as an offloaded WA-CBOR cryptainer, and an encryptor of the
     * operating system randomness counts none.
     */
    @Test
    public void deterministicCreationsCountTheirRandomCalls() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        TestData.GoldenCase goldenCase = goldenCase(GOLDEN_CASE_NAME);
        EncryptorOptions options = TestEnvironment.options(DocumentFormat.CBOR);
        try (DeviceProfile profile = DeviceProfile.load(goldenCase.profileCbor)) {
            long flightboxFileCount;
            try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicFlightboxFile(
                    profile, null, options, new FlightboxFiles.RecordingOutput(), goldenCase.seed,
                    goldenCase.startTime)) {
                flightboxFileCount = FlightboxTestSupport.randomCallCount(encryptor);
                TestEnvironment.feedInChunks(encryptor, goldenCase.payload, goldenCase.chunkSizes[0]);
                assertEquals(flightboxFileCount, FlightboxTestSupport.randomCallCount(encryptor));
                encryptor.finalizeCryptainer();
                FlightboxException finished =
                        assertThrows(FlightboxException.class, () -> FlightboxTestSupport.randomCallCount(encryptor));
                assertSame(FlightboxStatus.WRONG_STATE, finished.getStatus());
            }
            assertTrue(String.valueOf(flightboxFileCount), flightboxFileCount > 0);

            try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicOffloaded(
                    profile, null, options, new ByteArrayOutputStream(), goldenCase.seed, goldenCase.startTime)) {
                assertEquals(flightboxFileCount, FlightboxTestSupport.randomCallCount(encryptor));
            }
            try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicInline(
                    profile, null, options, goldenCase.seed, goldenCase.startTime)) {
                assertTrue(FlightboxTestSupport.randomCallCount(encryptor) > 0);
            }
            try (CryptainerEncryptor encryptor =
                    CryptainerEncryptor.createOffloaded(profile, null, options, new ByteArrayOutputStream())) {
                assertEquals(0, FlightboxTestSupport.randomCallCount(encryptor));
            }
        }
    }

    /** A recording closed before its finalization is a prefix of the finished file, ending at a chunk, with no tail. */
    @Test
    public void anAbandonedRecordingIsAPrefixOfTheFinishedFile() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        TestData.GoldenCase goldenCase = goldenCase(GOLDEN_CASE_NAME);
        byte[] goldenFile = goldenCase.flightboxFile;
        assertTrue(goldenFile != null);
        try (DeviceProfile profile = DeviceProfile.load(goldenCase.profileCbor)) {
            FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
            try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicFlightboxFile(
                    profile, null, EncryptorOptions.defaults(), output, goldenCase.seed, goldenCase.startTime)) {
                TestEnvironment.feedInChunks(encryptor, Arrays.copyOf(goldenCase.payload, 17 * 40), 17);
            }
            byte[] abandoned = output.toByteArray();
            assertEquals(1, output.commitCount());
            assertArrayEquals(Arrays.copyOf(goldenFile, abandoned.length), abandoned);
            FlightboxFiles.Items items = FlightboxFiles.split(abandoned);
            assertNull(items.tail);
            assertTrue(FlightboxFiles.split(goldenFile).itemEnds.contains(abandoned.length));
        }
    }

    /** A FileChannel delegating to another one, counting its forces. */
    private static final class CountingFileChannel extends FileChannel {
        private final FileChannel channel;
        int forceCount;
        boolean forcedMetadata;

        CountingFileChannel(FileChannel channel) {
            this.channel = channel;
        }

        @Override
        public void force(boolean metadata) throws IOException {
            forceCount++;
            forcedMetadata = metadata;
            channel.force(metadata);
        }

        @Override
        public int read(ByteBuffer destination) throws IOException {
            return channel.read(destination);
        }

        @Override
        public long read(ByteBuffer[] destinations, int offset, int length) throws IOException {
            return channel.read(destinations, offset, length);
        }

        @Override
        public int write(ByteBuffer source) throws IOException {
            return channel.write(source);
        }

        @Override
        public long write(ByteBuffer[] sources, int offset, int length) throws IOException {
            return channel.write(sources, offset, length);
        }

        @Override
        public long position() throws IOException {
            return channel.position();
        }

        @Override
        public FileChannel position(long newPosition) throws IOException {
            channel.position(newPosition);
            return this;
        }

        @Override
        public long size() throws IOException {
            return channel.size();
        }

        @Override
        public FileChannel truncate(long size) throws IOException {
            channel.truncate(size);
            return this;
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) throws IOException {
            return channel.transferTo(position, count, target);
        }

        @Override
        public long transferFrom(ReadableByteChannel source, long position, long count) throws IOException {
            return channel.transferFrom(source, position, count);
        }

        @Override
        public int read(ByteBuffer destination, long position) throws IOException {
            return channel.read(destination, position);
        }

        @Override
        public int write(ByteBuffer source, long position) throws IOException {
            return channel.write(source, position);
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) throws IOException {
            return channel.map(mode, position, size);
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) throws IOException {
            return channel.lock(position, size, shared);
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) throws IOException {
            return channel.tryLock(position, size, shared);
        }

        @Override
        protected void implCloseChannel() throws IOException {
            channel.close();
        }
    }
}
