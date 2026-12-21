// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.util.Objects;

/**
 * The destination of a flightbox file encryptor ({@link CryptainerEncryptor#createFlightboxFile}): the bytes of the
 * file are written to it in order, and it commits them to the storage device when asked, exactly twice (section 11.1
 * of {@code docs/specifications/flightbox_file_format.md}):
 *
 * <ol>
 *   <li>at the end of the creation, after the label and the head, before {@code createFlightboxFile} returns;
 *   <li>at the end of the finalization, after the last chunk and the tail, before {@code finalizeCryptainer} returns.
 * </ol>
 *
 * <p>Between them, each chunk call writes at most one chunk of the file, and no commit is asked. An output may commit
 * more often on its own, which does not change the bytes. An output without a meaningful commit (a test in memory, a
 * storage written through) implements {@link #commit()} as doing nothing, explicitly.
 *
 * <p>{@link #of(FileChannel)} and {@link #of(FileOutputStream)} are the outputs over an open file, committed with
 * {@link FileChannel#force(boolean) force(true)}. The naming rules of the file (a temporary name ending with {@code ~},
 * renamed once finished) are the caller's, or those of {@link CryptainerFiles#encryptToFiles}.
 */
public interface FlightboxFileOutput {
    /**
     * Write bytes of the file, after those written before. They should be handed to the operating system before this
     * method returns, so that a crashed process loses none of them.
     *
     * @param bytes the bytes to write, a new array that the output may keep
     * @throws IOException when the bytes cannot be written; the encryptor then fails
     */
    void write(byte[] bytes) throws IOException;

    /**
     * Commit every byte written so far to the storage device, such as {@code fsync()} does.
     *
     * @throws IOException when the bytes cannot be committed; the encryptor then fails
     */
    void commit() throws IOException;

    /**
     * The output over an open file channel, which writes at the position of the channel, commits with {@link
     * FileChannel#force(boolean) force(true)}, and never closes the channel.
     *
     * @param channel the channel, open for writing
     * @return the output
     */
    static FlightboxFileOutput of(FileChannel channel) {
        return new FileChannelOutput(Objects.requireNonNull(channel, "channel"));
    }

    /**
     * The output over an open file stream, through its channel ({@link FileOutputStream#getChannel()}): it writes at
     * the position of the stream, commits with {@link FileChannel#force(boolean) force(true)}, and never closes the
     * stream.
     *
     * @param stream the stream
     * @return the output
     */
    static FlightboxFileOutput of(FileOutputStream stream) {
        return new FileChannelOutput(Objects.requireNonNull(stream, "stream").getChannel());
    }
}
