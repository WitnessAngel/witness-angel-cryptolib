// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Test;

/**
 * The framing of the batch mode, with fake requests, and the driver's runs that do not reach the native library, in
 * the batch mode and outside it. The installed tests compare real requests with single runs.
 */
public class TestDriverBatchTest {
    /** The exit code, stdout and stderr of a run, or of a response. */
    private static final class Response {
        final int exitCode;
        final byte[] stdout;
        final byte[] stderr;

        Response(int exitCode, byte[] stdout, byte[] stderr) {
            this.exitCode = exitCode;
            this.stdout = stdout;
            this.stderr = stderr;
        }

        String stdoutText() {
            return new String(stdout, StandardCharsets.UTF_8);
        }

        String stderrText() {
            return new String(stderr, StandardCharsets.UTF_8);
        }
    }

    /** The result of a batch: its exit code, its responses and its own diagnostics. */
    private static final class Batch {
        final int exitCode;
        final List<Response> responses = new ArrayList<>();
        final String diagnostics;

        Batch(int exitCode, byte[] responseBytes, String diagnostics) throws IOException {
            this.exitCode = exitCode;
            this.diagnostics = diagnostics;
            DataInputStream input = new DataInputStream(new ByteArrayInputStream(responseBytes));
            while (input.available() > 0) {
                int code = input.readInt();
                byte[] stdout = new byte[input.readInt()];
                input.readFully(stdout);
                byte[] stderr = new byte[input.readInt()];
                input.readFully(stderr);
                responses.add(new Response(code, stdout, stderr));
            }
        }
    }

    private static void writeRequest(DataOutputStream output, String... arguments) throws IOException {
        output.writeInt(arguments.length);
        for (String argument : arguments) {
            byte[] bytes = argument.getBytes(StandardCharsets.UTF_8);
            output.writeInt(bytes.length);
            output.write(bytes);
        }
    }

    private static byte[] requests(String[]... commandLines) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        for (String[] commandLine : commandLines) {
            writeRequest(output, commandLine);
        }
        return bytes.toByteArray();
    }

    private static Batch serve(byte[] input, TestDriverBatch.RequestHandler handler) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
        int exitCode = TestDriverBatch.serve(
                new ByteArrayInputStream(input),
                output,
                new PrintStream(diagnostics, true, StandardCharsets.UTF_8),
                handler);
        return new Batch(exitCode, output.toByteArray(), new String(diagnostics.toByteArray(), StandardCharsets.UTF_8));
    }

    /** Echoes its arguments, one per line, on stdout (some through System.out) and their count on stderr. */
    private static final TestDriverBatch.RequestHandler ECHO = (commandLine, stdout, stderr) -> {
        for (int index = 0; index < commandLine.size(); index++) {
            (index % 2 == 0 ? stdout : System.out).print(commandLine.get(index) + "\n");
        }
        System.err.print(commandLine.size());
        return commandLine.size();
    };

    @Test
    public void requestsAreRunInOrderWithTheirOwnOutputs() throws IOException {
        Batch batch = serve(
                requests(new String[] {"a", "b c", "é日本 Ж"}, new String[0], new String[] {"", "-"}),
                ECHO);
        assertEquals(batch.diagnostics, 0, batch.exitCode);
        assertEquals("", batch.diagnostics);
        assertEquals(3, batch.responses.size());
        assertEquals(3, batch.responses.get(0).exitCode);
        assertEquals("a\nb c\né日本 Ж\n", batch.responses.get(0).stdoutText());
        assertEquals("3", batch.responses.get(0).stderrText());
        assertEquals(0, batch.responses.get(1).exitCode);
        assertEquals("", batch.responses.get(1).stdoutText());
        assertEquals("\n-\n", batch.responses.get(2).stdoutText());
        // The streams of the process are back
        assertTrue(System.out != null && System.err != null);
    }

    @Test
    public void anEmptyInputIsAnEmptyBatch() throws IOException {
        Batch batch = serve(new byte[0], ECHO);
        assertEquals(0, batch.exitCode);
        assertEquals(Collections.emptyList(), batch.responses);
    }

    @Test
    public void malformedRequestsEndTheBatchAfterTheResponsesOfTheOthers() throws IOException {
        byte[] valid = requests(new String[] {"x"});
        byte[][] malformedRequests = {
            {0, 0}, // truncated count
            {0, 0, 0, 1, 0, 0}, // truncated length
            {0, 0, 0, 1, 0, 0, 0, 2, 'a'}, // truncated argument
            {0, 0, 0x10, 1}, // too many arguments
            {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}, // a negative count
            {0, 0, 0, 1, 0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xff}, // too long an argument
            {0, 0, 0, 1, 0, 0, 0, 2, (byte) 0xc3, 0x28}, // not UTF-8
        };
        for (byte[] malformed : malformedRequests) {
            byte[] input = Arrays.copyOf(valid, valid.length + malformed.length);
            System.arraycopy(malformed, 0, input, valid.length, malformed.length);
            Batch batch = serve(input, ECHO);
            assertEquals(Arrays.toString(malformed), 1, batch.exitCode);
            assertEquals(1, batch.responses.size());
            assertEquals("x\n", batch.responses.get(0).stdoutText());
            assertTrue(batch.diagnostics, batch.diagnostics.startsWith("Error: batch request: "));
        }
    }

    @Test
    public void uncaughtExceptionsAreReportedAsBySingleRuns() throws IOException {
        Batch batch = serve(requests(new String[] {"throw"}, new String[] {"after"}), (commandLine, stdout, stderr) -> {
            if (commandLine.get(0).equals("throw")) {
                stdout.print("partial");
                throw new IllegalStateException("broken");
            }
            return ECHO.handle(commandLine, stdout, stderr);
        });
        assertEquals(0, batch.exitCode);
        assertEquals(2, batch.responses.size());
        Response thrown = batch.responses.get(0);
        assertEquals(1, thrown.exitCode);
        assertEquals("partial", thrown.stdoutText());
        assertTrue(thrown.stderrText(), thrown.stderrText().startsWith(
                "Exception in thread \"main\" java.lang.IllegalStateException: broken"));
        assertEquals("after\n", batch.responses.get(1).stdoutText());
    }

    @Test
    public void virtualMachineErrorsEndTheBatchAfterTheirResponse() throws IOException {
        Batch batch = serve(requests(new String[] {"a"}, new String[] {"b"}), (commandLine, stdout, stderr) -> {
            throw new OutOfMemoryError("fake");
        });
        assertEquals(1, batch.exitCode);
        assertEquals(1, batch.responses.size());
        assertEquals(1, batch.responses.get(0).exitCode);
        assertTrue(batch.responses.get(0).stderrText().startsWith(
                "Exception in thread \"main\" java.lang.OutOfMemoryError: fake"));
        assertEquals("Error: batch stopped after a virtual machine error\n", batch.diagnostics.replace("\r\n", "\n"));
    }

    // THE DRIVER, WITHOUT NATIVE LIBRARY //

    private static Response runDriver(boolean inBatch, String... commandLine) {
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        int exitCode = new FlightboxTestDriver(
                        new PrintStream(stdout, true, StandardCharsets.UTF_8),
                        new PrintStream(stderr, true, StandardCharsets.UTF_8),
                        inBatch)
                .run(Arrays.asList(commandLine));
        return new Response(exitCode, stdout.toByteArray(), stderr.toByteArray());
    }

    private static Batch serveDriver(String[]... commandLines) throws IOException {
        return serve(
                requests(commandLines),
                (commandLine, stdout, stderr) -> new FlightboxTestDriver(stdout, stderr, true).run(commandLine));
    }

    @Test
    public void usageErrorsAndUnreadableFilesGiveTheOutputsOfSingleRuns() throws IOException {
        String[][] commandLines = {
            {},
            {"cbor-decode", "a0"},
            {"batch", "extra"},
            {"build-info", "extra"},
            {"load-profile"},
            {"load-profile", "missing directory/missing profile.cbor"},
            {"encrypt-cryptainer", "--profile", "p", "--input"},
            {"encrypt-cryptainer", "--profile", "p", "--input", "i", "--output-cryptainer", "o", "--seed", "-1"},
            {"encrypt-cryptainer", "--profile", "missing", "--input", "i", "--output-cryptainer", "o"},
        };
        Batch batch = serveDriver(commandLines);
        assertEquals(batch.diagnostics, 0, batch.exitCode);
        assertEquals(commandLines.length, batch.responses.size());
        for (int index = 0; index < commandLines.length; index++) {
            Response single = runDriver(false, commandLines[index]);
            Response batched = batch.responses.get(index);
            String name = Arrays.toString(commandLines[index]);
            assertTrue(name, single.exitCode == 1 || single.exitCode == 2);
            assertEquals(name, single.exitCode, batched.exitCode);
            assertArrayEquals(name, single.stdout, batched.stdout);
            assertArrayEquals(name, single.stderr, batched.stderr);
        }
        assertTrue(batch.responses.get(2).stderrText().startsWith("Usage: wa_flightbox_test_driver"));
        assertTrue(batch.responses.get(2).stderrText().contains("\n  batch  "));
    }

    @Test
    public void aRequestCannotReadTheStandardInput() throws IOException {
        Batch batch = serveDriver(new String[] {"load-profile", "-"});
        assertEquals(1, batch.responses.get(0).exitCode);
        assertEquals("", batch.responses.get(0).stdoutText());
        assertEquals("Error: cannot read -\n", batch.responses.get(0).stderrText().replace("\r\n", "\n"));
    }
}
