// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * Flightbox files in the tests: the items of a file (section 1 of docs/specifications/flightbox_file_format.md),
 * split with the writer rules checked, and an output in memory recording the order of its writes and commits.
 */
final class FlightboxFiles {
    /** The label of a flightbox file (section 2). */
    static final byte[] LABEL = {
        (byte) 0xD9, (byte) 0xD9, (byte) 0xF8, (byte) 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52
    };

    private FlightboxFiles() {}

    /** The items of a flightbox file. */
    static final class Items {
        final byte[] head;
        final List<byte[]> chunks;
        /** The tail, or null for an unfinished file. */
        final byte @Nullable [] tail;
        /** The offset of each item end after the head: of each chunk, then of the tail if any. */
        final List<Integer> itemEnds;

        Items(byte[] head, List<byte[]> chunks, byte @Nullable [] tail, List<Integer> itemEnds) {
            this.head = head;
            this.chunks = Collections.unmodifiableList(chunks);
            this.tail = tail;
            this.itemEnds = Collections.unmodifiableList(itemEnds);
        }

        /** The payload ciphertext: the concatenation of the chunks. */
        byte[] payloadCiphertext() {
            return TestData.concatenate(chunks.toArray(new byte[0][]));
        }
    }

    /**
     * Split a flightbox file written by the library, checking the writer rules: the label, a head, chunks of
     * definite length in shortest form and never empty, then at most a tail, and nothing after it.
     */
    static Items split(byte[] file) {
        assertTrue("shorter than the label", file.length >= LABEL.length);
        assertArrayEquals("label", LABEL, Arrays.copyOf(file, LABEL.length));
        int headEnd = itemEnd(file, LABEL.length);
        assertEquals("the head is a map", 5, (file[LABEL.length] & 0xff) >> 5);
        byte[] head = Arrays.copyOfRange(file, LABEL.length, headEnd);
        List<byte[]> chunks = new ArrayList<>();
        List<Integer> itemEnds = new ArrayList<>();
        byte[] tail = null;
        int offset = headEnd;
        while (offset < file.length) {
            assertTrue("an item after the tail at " + offset, tail == null);
            int majorType = (file[offset] & 0xff) >> 5;
            int end = itemEnd(file, offset);
            if (majorType == 2) {
                int headerSize = headerSize(file[offset] & 0x1f);
                int length = end - offset - headerSize;
                assertTrue("an empty chunk at " + offset, length > 0);
                assertEquals("the chunk length of " + offset + " in shortest form", shortestHeaderSize(length), headerSize);
                chunks.add(Arrays.copyOfRange(file, offset + headerSize, end));
            } else {
                assertEquals("a map at " + offset, 5, majorType);
                tail = Arrays.copyOfRange(file, offset, end);
            }
            itemEnds.add(end);
            offset = end;
        }
        return new Items(head, chunks, tail, itemEnds);
    }

    private static int headerSize(int additionalInformation) {
        if (additionalInformation < 24) {
            return 1;
        }
        switch (additionalInformation) {
            case 24:
                return 2;
            case 25:
                return 3;
            case 26:
                return 5;
            case 27:
                return 9;
            default:
                throw new AssertionError("an indefinite length or a reserved value: " + additionalInformation);
        }
    }

    private static int shortestHeaderSize(long length) {
        return length < 24 ? 1 : length < 0x100 ? 2 : length < 0x10000 ? 3 : length < 0x100000000L ? 5 : 9;
    }

    /** The offset of the end of the CBOR data item at {@code offset}, of definite lengths only. */
    private static int itemEnd(byte[] data, int offset) {
        int initialByte = data[offset] & 0xff;
        int majorType = initialByte >> 5;
        int headerSize = headerSize(initialByte & 0x1f);
        long argument = initialByte & 0x1f;
        if (headerSize > 1) {
            argument = 0;
            for (int index = 1; index < headerSize; index++) {
                argument = (argument << 8) | (data[offset + index] & 0xff);
            }
        }
        int end = offset + headerSize;
        switch (majorType) {
            case 2:
            case 3:
                end = Math.addExact(end, Math.toIntExact(argument));
                break;
            case 4:
                for (long index = 0; index < argument; index++) {
                    end = itemEnd(data, end);
                }
                break;
            case 5:
                for (long index = 0; index < 2 * argument; index++) {
                    end = itemEnd(data, end);
                }
                break;
            case 6:
                end = itemEnd(data, end);
                break;
            default:
                break;
        }
        assertTrue("an item cut at " + offset, end <= data.length);
        return end;
    }

    /**
     * An output in memory recording its events: {@code write <size>} and {@code commit}, and failing, when asked, at
     * the given write or commit (counted from 1).
     */
    static final class RecordingOutput implements FlightboxFileOutput {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final List<String> events = new ArrayList<>();
        int failingWrite;
        int failingCommit;
        private int writeCount;
        private int commitCount;

        @Override
        public void write(byte[] written) throws IOException {
            writeCount++;
            if (writeCount == failingWrite) {
                throw new IOException("write " + writeCount + " failed");
            }
            events.add("write " + written.length);
            bytes.write(written);
        }

        @Override
        public void commit() throws IOException {
            commitCount++;
            if (commitCount == failingCommit) {
                throw new IOException("commit " + commitCount + " failed");
            }
            events.add("commit");
        }

        byte[] toByteArray() {
            return bytes.toByteArray();
        }

        int commitCount() {
            int count = 0;
            for (String event : events) {
                if (event.equals("commit")) {
                    count++;
                }
            }
            return count;
        }
    }
}
