// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The batch mode of the test driver ({@code wa_flightbox_test_driver batch}): one process runs the requests read
 * from its standard input one after the other, so that the interop suite pays the start-up of the JVM once per build
 * instead of once per call. Each request is the command line of one run of the driver, and its response holds what
 * that run would give: exit code, standard output and standard error, byte for byte.
 *
 * <p>Framing, integers being 32-bit big-endian:
 *
 * <pre>
 * request   argument count N, then N times: byte length, UTF-8 bytes of the argument
 * response  exit code, byte length of stdout, stdout, byte length of stderr, stderr
 * </pre>
 *
 * <p>The batch ends with exit code 0 at the end of the input before a request, and with exit code 1, a message on
 * the standard error of the process, on a malformed or truncated request (more than {@value #MAXIMUM_ARGUMENT_COUNT}
 * arguments, more than {@value #MAXIMUM_ARGUMENT_LENGTH} bytes in one, or bytes that are not UTF-8), when the
 * response cannot be written, or after the response to a request that hit a {@link VirtualMachineError}. Within a
 * request, {@code System.out} and {@code System.err} go to the response, and the standard input of the process is not
 * readable ({@code -} as a file name fails to read).
 */
final class TestDriverBatch {
    /** The subcommand running the batch mode, listed by {@code build-info} as the capability of this driver. */
    static final String SUBCOMMAND = "batch";

    static final int MAXIMUM_ARGUMENT_COUNT = 4096;
    static final int MAXIMUM_ARGUMENT_LENGTH = 16 * 1024 * 1024;

    private TestDriverBatch() {}

    /** One run of the driver, printing on the streams given and returning its exit code. */
    interface RequestHandler {
        int handle(List<String> commandLine, PrintStream stdout, PrintStream stderr);
    }

    /** A request that cannot be read. */
    static final class ProtocolException extends IOException {
        private static final long serialVersionUID = 1L;

        ProtocolException(String message) {
            super(message);
        }
    }

    private static int readLength(DataInputStream input, int maximum, String what) throws IOException {
        int value;
        try {
            value = input.readInt();
        } catch (EOFException error) {
            throw new ProtocolException("truncated request");
        }
        if (value < 0 || value > maximum) {
            throw new ProtocolException(what + " " + Integer.toUnsignedString(value) + " beyond " + maximum);
        }
        return value;
    }

    /** The next request, or null at the end of the input before one. */
    static @Nullable List<String> readRequest(DataInputStream input) throws IOException {
        input.mark(1);
        if (input.read() < 0) {
            return null;
        }
        input.reset();
        int count = readLength(input, MAXIMUM_ARGUMENT_COUNT, "argument count");
        List<String> arguments = new ArrayList<>(count);
        for (int index = 0; index < count; index++) {
            byte[] bytes = new byte[readLength(input, MAXIMUM_ARGUMENT_LENGTH, "argument length")];
            try {
                input.readFully(bytes);
            } catch (EOFException error) {
                throw new ProtocolException("truncated request");
            }
            try {
                arguments.add(StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes))
                        .toString());
            } catch (CharacterCodingException error) {
                throw new ProtocolException("argument " + index + " is not in UTF-8");
            }
        }
        return arguments;
    }

    /** Write one response, and flush it. */
    static void writeResponse(DataOutputStream output, int exitCode, byte[] stdout, byte[] stderr)
            throws IOException {
        output.writeInt(exitCode);
        output.writeInt(stdout.length);
        output.write(stdout);
        output.writeInt(stderr.length);
        output.write(stderr);
        output.flush();
    }

    /**
     * Run the requests of input until its end, writing their responses to output.
     *
     * @param diagnostics where the errors of the batch itself go (the standard error of the process)
     * @return the exit code of the process
     */
    static int serve(InputStream input, OutputStream output, PrintStream diagnostics, RequestHandler handler) {
        DataInputStream requests = new DataInputStream(new BufferedInputStream(input));
        DataOutputStream responses = new DataOutputStream(new BufferedOutputStream(output));
        while (true) {
            List<String> commandLine;
            try {
                commandLine = readRequest(requests);
            } catch (IOException error) {
                diagnostics.println("Error: batch request: " + error.getMessage());
                diagnostics.flush();
                return HostTools.EXIT_FAILURE;
            }
            if (commandLine == null) {
                return HostTools.EXIT_SUCCESS;
            }
            ByteArrayOutputStream stdoutBytes = new ByteArrayOutputStream();
            ByteArrayOutputStream stderrBytes = new ByteArrayOutputStream();
            PrintStream stdout = new PrintStream(stdoutBytes, true, StandardCharsets.UTF_8);
            PrintStream stderr = new PrintStream(stderrBytes, true, StandardCharsets.UTF_8);
            PrintStream processStdout = System.out;
            PrintStream processStderr = System.err;
            System.setOut(stdout);
            System.setErr(stderr);
            int exitCode;
            boolean stopping = false;
            try {
                exitCode = handler.handle(commandLine, stdout, stderr);
            } catch (RuntimeException | Error error) {
                // As the uncaught exception handler of a single run reports it, before the exit code 1
                stderr.print("Exception in thread \"main\" ");
                error.printStackTrace(stderr);
                exitCode = HostTools.EXIT_FAILURE;
                stopping = error instanceof VirtualMachineError;
            } finally {
                System.setOut(processStdout);
                System.setErr(processStderr);
            }
            stdout.flush();
            stderr.flush();
            try {
                writeResponse(responses, exitCode, stdoutBytes.toByteArray(), stderrBytes.toByteArray());
            } catch (IOException error) {
                diagnostics.println("Error: cannot write a batch response: " + error.getMessage());
                diagnostics.flush();
                return HostTools.EXIT_FAILURE;
            }
            if (stopping) {
                diagnostics.println("Error: batch stopped after a virtual machine error");
                diagnostics.flush();
                return HostTools.EXIT_FAILURE;
            }
        }
    }
}
