// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.Locale;

/**
 * The cost of the Java wrapper on chunk encryption (task 4.12), to compare with the Rust benchmark of task 3.11
 * ({@code cargo bench --bench chunk_encryption_overhead} in ports/bindings/native_rust_ffi): offloaded encryptors,
 * created, fed 64 MiB in chunks of 4 KiB, 64 KiB and 1 MiB, and finished, with the default options, their payload
 * ciphertext written to a stream that only counts it, through
 *
 * <ul>
 *   <li>{@code byte[]} chunks, copied by the native layer in 64 KiB windows;
 *   <li>direct {@code ByteBuffer} chunks, read in place.
 * </ul>
 *
 * <p>Run by {@code ./gradlew :flightbox:benchmarkChunkEncryption}, against the release library. Each figure is the
 * best of several runs, after warm-up runs. Not a test: it asserts nothing.
 */
public final class ChunkEncryptionBenchmark {
    private static final int PAYLOAD_LENGTH = 64 << 20;
    private static final int[] CHUNK_LENGTHS = {4 << 10, 64 << 10, 1 << 20};
    private static final int WARM_UP_RUN_COUNT = 2;
    private static final int RUN_COUNT = 7;
    private static final String[] SAMPLE_NAMES = {"empty_plaintext_signatures", "nested_all_layer_kinds"};

    private ChunkEncryptionBenchmark() {}

    /** A payload stream counting what it receives, the lowest cost a caller can have. */
    private static final class CountingStream extends OutputStream {
        long count;

        @Override
        public void write(int value) {
            count++;
        }

        @Override
        public void write(byte[] bytes, int offset, int length) {
            count += length;
        }
    }

    private interface ChunkFeeder {
        void feed(CryptainerEncryptor encryptor, int chunkLength) throws Exception;
    }

    public static void main(String[] arguments) throws Exception {
        byte[] chunkArray = new byte[CHUNK_LENGTHS[CHUNK_LENGTHS.length - 1]];
        for (int index = 0; index < chunkArray.length; index++) {
            chunkArray[index] = (byte) (index * 31 + 7);
        }
        ByteBuffer directChunk = ByteBuffer.allocateDirect(chunkArray.length);
        directChunk.put(chunkArray);
        ChunkFeeder arrayFeeder = (encryptor, chunkLength) -> {
            for (int done = 0; done < PAYLOAD_LENGTH; done += chunkLength) {
                encryptor.encryptChunk(chunkArray, 0, chunkLength);
            }
        };
        ChunkFeeder directFeeder = (encryptor, chunkLength) -> {
            for (int done = 0; done < PAYLOAD_LENGTH; done += chunkLength) {
                directChunk.clear().limit(chunkLength);
                encryptor.encryptChunk(directChunk);
            }
        };
        System.out.printf(Locale.ROOT, "Java %s (%s), %s %s, payload of %d MiB, best of %d runs after %d warm-up runs,"
                        + " MiB/s%n",
                System.getProperty("java.version"), System.getProperty("java.vm.name"), System.getProperty("os.name"),
                System.getProperty("os.arch"), PAYLOAD_LENGTH >> 20, RUN_COUNT, WARM_UP_RUN_COUNT);
        System.out.printf(Locale.ROOT, "%-28s %8s %10s %10s%n", "profile", "chunk", "byte[]", "direct");
        for (String sampleName : SAMPLE_NAMES) {
            try (DeviceProfile profile = DeviceProfile.load(TestData.deviceProfileSample(sampleName))) {
                for (int chunkLength : CHUNK_LENGTHS) {
                    double arrayRate = bestRate(profile, chunkLength, arrayFeeder);
                    double directRate = bestRate(profile, chunkLength, directFeeder);
                    System.out.printf(Locale.ROOT, "%-28s %5d KiB %10.1f %10.1f%n",
                            sampleName, chunkLength >> 10, arrayRate, directRate);
                }
            }
        }
    }

    private static double bestRate(DeviceProfile profile, int chunkLength, ChunkFeeder feeder) throws Exception {
        long bestNanoseconds = Long.MAX_VALUE;
        for (int run = 0; run < WARM_UP_RUN_COUNT + RUN_COUNT; run++) {
            CountingStream payloadStream = new CountingStream();
            long start = System.nanoTime();
            try (CryptainerEncryptor encryptor = CryptainerEncryptor.createOffloaded(
                    profile, null, EncryptorOptions.defaults(), payloadStream)) {
                feeder.feed(encryptor, chunkLength);
                if (encryptor.finalizeCryptainer().getDocumentLength() == 0 || payloadStream.count < PAYLOAD_LENGTH) {
                    throw new IllegalStateException("nothing encrypted");
                }
            }
            long elapsed = System.nanoTime() - start;
            if (run >= WARM_UP_RUN_COUNT) {
                bestNanoseconds = Math.min(bestNanoseconds, elapsed);
            }
        }
        return (PAYLOAD_LENGTH / 1048576.0) / (bestNanoseconds / 1e9);
    }
}
