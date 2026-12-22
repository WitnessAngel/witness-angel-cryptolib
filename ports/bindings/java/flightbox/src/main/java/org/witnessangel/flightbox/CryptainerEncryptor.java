// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The encryptor of one cryptainer: created from a device profile (step 1 of the encryptor specification), fed the
 * payload chunk by chunk (step 2), then finalized (step 3, {@link #finalizeCryptainer()}), which gives the
 * cryptainer document.
 *
 * <p>With an offloaded payload, the payload ciphertext is written to the stream given at creation, in order, as the
 * chunks are encrypted, and the stream is never closed by the encryptor. With an inline payload, the payload
 * ciphertext is inside the document. A flightbox file encryptor ({@link #createFlightboxFile}) writes a whole
 * flightbox file to its {@link FlightboxFileOutput} as it encrypts: the label and the head at creation, at most one
 * chunk per chunk call, and the last chunk and the tail at finalization, committing the output after the head and
 * after the tail.
 *
 * <p>Every call is blocking and CPU-bound: large chunks must not be encrypted on the Android main thread. Calls are
 * serialized, so an encryptor can be handed between threads; no call needs a particular thread. {@link #close()} must
 * be called, for instance through try-with-resources or Kotlin's {@code use {}}, for the secrets of an unfinished
 * encryptor to be wiped promptly: an encryptor dropped without closing is released only after garbage collection,
 * at a later creation of a profile or encryptor, or never if none follows.
 */
public final class CryptainerEncryptor implements AutoCloseable {
    /** The suffix of an offloaded payload file, after the cryptainer suffix: {@code .payload}. */
    public static final String OFFLOADED_PAYLOAD_SUFFIX = ".payload";

    /** The suffix of a flightbox file: {@code .flightbox}. */
    public static final String FLIGHTBOX_FILE_SUFFIX = ".flightbox";

    /**
     * The suffix of the temporary name of a flightbox file being written, after the flightbox file suffix: {@code ~}
     * (section 5.1 of the flightbox file format specification).
     */
    public static final String TEMPORARY_FILE_SUFFIX = "~";

    /** The size of the window arrays through which streams are read. */
    static final int WINDOW_SIZE = 64 * 1024;

    /**
     * Tests only: shown every window array, and every copy of a read-only heap buffer, once zero-filled, to check that
     * it was.
     */
    static volatile @Nullable WindowObserver zeroFilledWindowObserver;

    /** Tests only: an observer of the window arrays and of the copies of read-only heap buffers once zero-filled. */
    interface WindowObserver {
        void windowZeroFilled(byte[] window);
    }

    private final NativeObjectReference nativeObject;
    private final DocumentFormat documentFormat;
    private final @Nullable OutputStream payloadStream;
    private final @Nullable FlightboxFileOutput flightboxFileOutput;

    private CryptainerEncryptor(
            long handle,
            DocumentFormat documentFormat,
            @Nullable OutputStream payloadStream,
            @Nullable FlightboxFileOutput flightboxFileOutput) {
        this.nativeObject = NativeObjectReference.track(this, handle, NativeObjectReference.Kind.ENCRYPTOR);
        this.documentFormat = documentFormat;
        this.payloadStream = payloadStream;
        this.flightboxFileOutput = flightboxFileOutput;
    }

    /**
     * An encryptor whose payload ciphertext is inside the cryptainer document.
     *
     * @param profile the device profile
     * @param metadata the metadata of the cryptainer, or null for none
     * @param options the options
     * @return the encryptor
     * @throws FlightboxException when the metadata or the options are refused, or the profile is closed
     *     (wrong-state status)
     */
    public static CryptainerEncryptor createInline(
            DeviceProfile profile, @Nullable CryptainerMetadata metadata, EncryptorOptions options)
            throws FlightboxException {
        return create(profile, metadata, options, null, NativeBridge::createEncryptor);
    }

    /**
     * An encryptor whose payload ciphertext is written to {@code payloadStream}, in order, by the chunk calls and by
     * {@link #finalizeCryptainer()}, and stored in the {@code .payload} file next to the cryptainer file.
     *
     * @param profile the device profile
     * @param metadata the metadata of the cryptainer, or null for none
     * @param options the options
     * @param payloadStream the stream receiving the payload ciphertext; it is flushed by {@link
     *     #finalizeCryptainer()}, never closed
     * @return the encryptor
     * @throws FlightboxException when the metadata or the options are refused, or the profile is closed
     *     (wrong-state status)
     */
    public static CryptainerEncryptor createOffloaded(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            OutputStream payloadStream)
            throws FlightboxException {
        Objects.requireNonNull(payloadStream, "payloadStream");
        return create(profile, metadata, options, payloadStream, NativeBridge::createEncryptor);
    }

    /**
     * An encryptor writing a flightbox file to {@code output} (section 11 of {@code
     * docs/specifications/flightbox_file_format.md}): the label and the head are written, then committed, before this
     * method returns; each chunk call writes at most one chunk of the file, holding the payload ciphertext it
     * produced; {@link #finalizeCryptainer()} writes the last chunk and the tail, then commits. The documents of the
     * file are WA-CBOR, whichever document format the options hold, Extended JSON (their default) or WA-CBOR; the
     * encryptor reports WA-CBOR, and {@link #isOffloaded()} as true, since its documents carry the offloaded marker.
     *
     * <p>The random draws are those of {@link #createOffloaded} in WA-CBOR, so that the tail is the cryptainer document
     * of an offloaded encryptor of the same randomness, and the chunks hold its payload ciphertext. Whenever a call has
     * returned, the bytes written form a loadable unfinished file; after a failure nothing more is written, in
     * particular no tail.
     *
     * @param profile the device profile
     * @param metadata the metadata of the cryptainer, or null for none
     * @param options the options; their document format is replaced by WA-CBOR
     * @param output the destination of the file, never closed by the encryptor
     * @return the encryptor, whose label and head are written and committed
     * @throws FlightboxException when the metadata or the options are refused (nothing is then written), the
     *     documents would exceed 16 MiB (invalid profile status, nothing written), the profile is closed (wrong-state
     *     status), or the output fails to write or commit the head: the sink write failure status, with the {@code
     *     IOException} of the output as its cause, the native encryptor being released
     */
    public static CryptainerEncryptor createFlightboxFile(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            FlightboxFileOutput output)
            throws FlightboxException {
        return createFlightboxFile(profile, metadata, options, output, NativeBridge::createFlightboxFileEncryptor);
    }

    /**
     * Encrypt a whole payload into an inline cryptainer document, in one call.
     *
     * @param profile the device profile
     * @param metadata the metadata of the cryptainer, or null for none
     * @param options the options
     * @param payload the payload
     * @return the cryptainer document
     * @throws FlightboxException when the metadata or the options are refused, or the profile is closed
     */
    public static byte[] encryptPayloadInOneCall(
            DeviceProfile profile, @Nullable CryptainerMetadata metadata, EncryptorOptions options, byte[] payload)
            throws FlightboxException {
        Objects.requireNonNull(payload, "payload");
        try (CryptainerEncryptor encryptor = createInline(profile, metadata, options)) {
            encryptor.encryptChunk(payload);
            return encryptor.finalizeCryptainer().toByteArray();
        } catch (IOException error) {
            // Inline: no stream is written
            throw new IllegalStateException(error);
        }
    }

    /** The native creation of an encryptor, through the release or the test-support natives. */
    interface NativeCreation {
        long create(
                long profileHandle,
                byte @Nullable [] metadataCbor,
                int documentFormat,
                int payloadProcessingSliceSize,
                boolean offloaded)
                throws FlightboxException;
    }

    static CryptainerEncryptor create(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            @Nullable OutputStream payloadStream,
            NativeCreation creation)
            throws FlightboxException {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(options, "options");
        NativeLibraryLoader.ensureLoaded();
        NativeObjectReference.releaseCollectedObjects();
        byte[] metadataCbor = metadata == null ? null : metadata.waCborBytes();
        DocumentFormat documentFormat = options.getDocumentFormat();
        long handle = profile.withHandle(profileHandle -> creation.create(
                profileHandle,
                metadataCbor,
                documentFormat.getCode(),
                options.getPayloadProcessingSliceSize(),
                payloadStream != null));
        return new CryptainerEncryptor(handle, documentFormat, payloadStream, null);
    }

    /** The native creation of a flightbox file encryptor, through the release or the test-support natives. */
    interface NativeFlightboxFileCreation {
        long create(
                long profileHandle, byte @Nullable [] metadataCbor, int documentFormat, int payloadProcessingSliceSize)
                throws FlightboxException;
    }

    static CryptainerEncryptor createFlightboxFile(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            FlightboxFileOutput output,
            NativeFlightboxFileCreation creation)
            throws FlightboxException {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(output, "output");
        NativeLibraryLoader.ensureLoaded();
        NativeObjectReference.releaseCollectedObjects();
        byte[] metadataCbor = metadata == null ? null : metadata.waCborBytes();
        // The native layer takes WA-CBOR only, so the default format of the options, Extended JSON, is replaced too
        DocumentFormat documentFormat = DocumentFormat.CBOR;
        long handle = profile.withHandle(profileHandle -> creation.create(
                profileHandle, metadataCbor, documentFormat.getCode(), options.getPayloadProcessingSliceSize()));
        CryptainerEncryptor encryptor = new CryptainerEncryptor(handle, documentFormat, null, output);
        boolean committed = false;
        try {
            byte[] head = NativeBridge.flightboxFileHead(handle);
            if (head == null) {
                throw new FlightboxException(FlightboxStatus.INTERNAL_ERROR, "");
            }
            // Section 5.1, step 1: the label and the head on the storage device before any ciphertext
            output.write(head);
            output.commit();
            committed = true;
        } catch (IOException error) {
            throw new FlightboxException(FlightboxStatus.SINK_WRITE_FAILURE, error);
        } finally {
            if (!committed) {
                encryptor.nativeObject.release();
            }
        }
        return encryptor;
    }

    /**
     * The document format of the cryptainer.
     *
     * @return the format, WA-CBOR for a flightbox file
     */
    public DocumentFormat getDocumentFormat() {
        return documentFormat;
    }

    /**
     * Whether the payload ciphertext is written to a stream rather than inside the document.
     *
     * @return true for an offloaded payload ciphertext, and for a flightbox file, whose documents carry the offloaded
     *     marker
     */
    public boolean isOffloaded() {
        return payloadStream != null || flightboxFileOutput != null;
    }

    /**
     * Whether the encryptor writes a flightbox file ({@link #createFlightboxFile}), in any state.
     *
     * @return true for a flightbox file encryptor
     */
    public boolean isFlightboxFile() {
        return flightboxFileOutput != null;
    }

    /**
     * Encrypt a whole array.
     *
     * @param chunk the bytes to encrypt
     * @throws FlightboxException when the encryptor is closed, finished or failed (wrong-state status), or fails
     * @throws IOException thrown by the payload stream or the flightbox file output, unchanged; the encryptor is then
     *     failed, every later call throwing the wrong-state exception
     */
    public synchronized void encryptChunk(byte[] chunk) throws FlightboxException, IOException {
        Objects.requireNonNull(chunk, "chunk");
        encryptArrayRange(openHandle(), chunk, 0, chunk.length);
    }

    /**
     * Encrypt {@code length} bytes of an array from {@code offset}.
     *
     * @param chunk the array
     * @param offset the index of the first byte to encrypt
     * @param length the number of bytes to encrypt
     * @throws FlightboxException when the encryptor is closed, finished or failed (wrong-state status), or fails
     * @throws IndexOutOfBoundsException when the range is outside the array, before any native call and without
     *     changing the state of the encryptor
     * @throws IOException thrown by the payload stream or the flightbox file output, unchanged; the encryptor is then
     *     failed
     */
    public synchronized void encryptChunk(byte[] chunk, int offset, int length)
            throws FlightboxException, IOException {
        Objects.requireNonNull(chunk, "chunk");
        if (offset < 0 || length < 0 || offset > chunk.length - length) {
            throw new IndexOutOfBoundsException(
                    "range [" + offset + ", " + offset + " + " + length + ") out of bounds for length " + chunk.length);
        }
        encryptArrayRange(openHandle(), chunk, offset, length);
    }

    /**
     * Encrypt the remaining bytes of a buffer, whose position then advances to its limit. Direct buffers are read in
     * place and must not be modified during the call; heap buffers through their array; read-only heap buffers,
     * which give no access to their array, through a copy of their remaining bytes, zero-filled after use. Whatever
     * the kind of buffer, this is one chunk call, a flightbox file getting at most one chunk from it.
     *
     * @param chunk the buffer whose remaining bytes are encrypted
     * @throws FlightboxException when the encryptor is closed, finished or failed (wrong-state status), or fails
     * @throws IOException thrown by the payload stream or the flightbox file output, unchanged; the encryptor is then
     *     failed
     */
    public synchronized void encryptChunk(ByteBuffer chunk) throws FlightboxException, IOException {
        Objects.requireNonNull(chunk, "chunk");
        long handle = openHandle();
        int position = chunk.position();
        int length = chunk.remaining();
        if (chunk.isDirect()) {
            writePayloadCiphertext(NativeBridge.encryptChunkFromDirectBuffer(handle, chunk, position, length));
        } else if (chunk.hasArray()) {
            encryptArrayRange(handle, chunk.array(), chunk.arrayOffset() + position, length);
        } else {
            // One copy and one native call, so that the call is one chunk call whatever its length
            byte[] copy = new byte[length];
            try {
                chunk.duplicate().get(copy);
                encryptArrayRange(handle, copy, 0, length);
            } finally {
                zeroFill(copy);
            }
        }
        // Through Buffer: ByteBuffer.position(int) returning ByteBuffer is not in the Android API of level 24
        ((Buffer) chunk).position(chunk.limit());
    }

    /**
     * Encrypt everything a stream gives until its end, through a window array zero-filled afterwards. The stream is
     * not closed.
     *
     * @param source the stream to read to its end
     * @throws FlightboxException when the encryptor is closed, finished or failed (wrong-state status), or fails
     * @throws IOException thrown by the source, the payload stream or the flightbox file output, unchanged; the
     *     encryptor is then failed
     */
    public synchronized void encryptAll(InputStream source) throws FlightboxException, IOException {
        Objects.requireNonNull(source, "source");
        long handle = openHandle();
        byte[] window = new byte[WINDOW_SIZE];
        try {
            while (true) {
                int length;
                try {
                    length = source.read(window);
                } catch (IOException | RuntimeException error) {
                    nativeObject.release();
                    throw error;
                }
                if (length < 0) {
                    return;
                }
                if (length > 0) {
                    encryptArrayRange(handle, window, 0, length);
                }
            }
        } finally {
            zeroFill(window);
        }
    }

    private static void zeroFill(byte[] window) {
        Arrays.fill(window, (byte) 0);
        WindowObserver observer = zeroFilledWindowObserver;
        if (observer != null) {
            observer.windowZeroFilled(window);
        }
    }

    /**
     * Finalize the cryptainer: end the encryption of the payload and add its integrity data, which makes the
     * cryptainer {@code FINISHED}. The remaining payload ciphertext is written to the payload stream, which is
     * flushed, and the finished cryptainer is returned. For a flightbox file, the last chunk and the tail are written
     * to the output, which is then committed, and the finished cryptainer holds the tail. The native encryptor is
     * then released; later calls throw the wrong-state exception.
     *
     * @return the finished cryptainer, holding the cryptainer document (the tail of a flightbox file)
     * @throws FlightboxException when the encryptor is closed, finished or failed (wrong-state status), or fails
     * @throws IOException thrown by the payload stream or the flightbox file output, unchanged
     */
    public synchronized FinishedCryptainer finalizeCryptainer() throws FlightboxException, IOException {
        long handle = openHandle();
        byte[] remainingPayloadCiphertext = NativeBridge.finalizeCryptainer(handle);
        byte[] document = NativeBridge.finishedCryptainer(handle);
        nativeObject.release();
        if (document == null) {
            throw new FlightboxException(FlightboxStatus.INTERNAL_ERROR, "");
        }
        if (flightboxFileOutput != null) {
            if (remainingPayloadCiphertext == null) {
                throw new FlightboxException(FlightboxStatus.INTERNAL_ERROR, "");
            }
            // Section 5.1, step 3: the last chunk and the tail on the storage device
            flightboxFileOutput.write(remainingPayloadCiphertext);
            flightboxFileOutput.commit();
        } else if (payloadStream != null) {
            if (remainingPayloadCiphertext != null) {
                payloadStream.write(remainingPayloadCiphertext);
            }
            payloadStream.flush();
        } else if (remainingPayloadCiphertext != null) {
            throw new FlightboxException(FlightboxStatus.INTERNAL_ERROR, "");
        }
        return new FinishedCryptainer(document, documentFormat, flightboxFileOutput != null);
    }

    /**
     * Release the native encryptor, wiping its secrets if it is not finished. Any number of calls, in any state;
     * later calls on the encryptor throw the wrong-state exception.
     */
    @Override
    public synchronized void close() {
        nativeObject.release();
    }

    /**
     * Whether the encryptor was closed, finished, or failed by a stream.
     *
     * @return true when no call can be made anymore
     */
    public synchronized boolean isClosed() {
        return nativeObject.handle() == 0;
    }

    /** The handle of the native encryptor, for the test-support natives, under the lock of the calls. */
    synchronized <T> T withHandle(DeviceProfile.HandleCall<T> call) throws FlightboxException {
        return call.call(openHandle());
    }

    private long openHandle() throws FlightboxException {
        long handle = nativeObject.handle();
        if (handle == 0) {
            throw FlightboxException.wrongState();
        }
        return handle;
    }

    private void encryptArrayRange(long handle, byte[] chunk, int offset, int length)
            throws FlightboxException, IOException {
        writePayloadCiphertext(NativeBridge.encryptChunkFromArray(handle, chunk, offset, length));
    }

    /**
     * Write a chunk's output to the payload stream, or to the flightbox file output (one chunk of the file); a failing
     * stream or output fails the encryptor, releasing it.
     */
    private void writePayloadCiphertext(byte @Nullable [] payloadCiphertext) throws FlightboxException, IOException {
        if (payloadCiphertext == null) {
            return;
        }
        boolean written = false;
        try {
            if (flightboxFileOutput != null) {
                flightboxFileOutput.write(payloadCiphertext);
            } else if (payloadStream != null) {
                payloadStream.write(payloadCiphertext);
            } else {
                throw new FlightboxException(FlightboxStatus.INTERNAL_ERROR, "");
            }
            written = true;
        } finally {
            if (!written) {
                nativeObject.release();
            }
        }
    }
}
