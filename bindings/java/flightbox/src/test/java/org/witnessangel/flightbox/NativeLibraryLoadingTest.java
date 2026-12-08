// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * The library loader on JVMs (task 4.3, Java spec "Native library loading on JVMs"), each source tried in a new JVM
 * running {@link LoaderProbe}; and a wrapper whose native declarations do not match the library (task 3.3).
 */
public class NativeLibraryLoadingTest {
    private Path workDirectory = Path.of(".");
    private Path emptyLibraryPath = Path.of(".");
    private Path temporaryDirectory = Path.of(".");

    @Before
    public void createDirectories() throws IOException {
        workDirectory = Files.createTempDirectory("wa-flightbox-loader-test-");
        emptyLibraryPath = Files.createDirectory(workDirectory.resolve("empty-library-path"));
        temporaryDirectory = Files.createDirectory(workDirectory.resolve("tmp"));
    }

    @After
    public void deleteDirectories() throws Exception {
        // On Windows, a library just unloaded by an exited process can stay undeletable for a moment
        for (int attempt = 0; ; attempt++) {
            try (Stream<Path> paths = Files.walk(workDirectory)) {
                for (Path path : (Iterable<Path>) paths.sorted(Comparator.reverseOrder())::iterator) {
                    Files.delete(path);
                }
                return;
            } catch (IOException error) {
                if (attempt == 50) {
                    throw error;
                }
                Thread.sleep(100);
            }
        }
    }

    private static String requiredProperty(String name) {
        String value = System.getProperty(name);
        assertNotNull("system property " + name + " (set by the Gradle build)", value);
        return value;
    }

    /** The outcome lines of the probe run with these class path entries before the test class path, and options. */
    private List<String> runProbe(List<String> classPathPrefix, List<String> classPathSuffix, String... options)
            throws Exception {
        List<String> classPath = new ArrayList<>(classPathPrefix);
        classPath.add(requiredProperty("wa.flightbox.test.classpath"));
        classPath.addAll(classPathSuffix);
        List<String> command = new ArrayList<>();
        command.add(requiredProperty("wa.flightbox.java.executable"));
        command.add("-XX:+IgnoreUnrecognizedVMOptions");
        command.add("--enable-native-access=ALL-UNNAMED");
        command.add("-Djava.io.tmpdir=" + temporaryDirectory);
        command.addAll(Arrays.asList(options));
        command.add("-cp");
        command.add(String.join(File.pathSeparator, classPath));
        command.add(LoaderProbe.class.getName());
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (InputStream input = process.getInputStream()) {
            input.transferTo(output);
        }
        assertTrue(process.waitFor(120, TimeUnit.SECONDS));
        String text = output.toString(StandardCharsets.UTF_8);
        assertEquals(text, 0, process.exitValue());
        List<String> outcomes = new ArrayList<>();
        for (String line : text.split("\\R")) {
            if (line.startsWith("CREATED ") || line.startsWith("FAILED ")) {
                outcomes.add(line);
            }
        }
        assertTrue(text, !outcomes.isEmpty());
        return outcomes;
    }

    private static void assertCreated(List<String> outcomes) {
        assertEquals(outcomes.toString(), 1, outcomes.size());
        assertTrue(outcomes.get(0), outcomes.get(0).startsWith("CREATED "));
    }

    @Test
    public void theFileNamedByThePropertyIsLoaded() throws Exception {
        assertCreated(runProbe(
                List.of(),
                List.of(),
                "-D" + NativeLibraryLoader.LIBRARY_PATH_PROPERTY + "=" + requiredProperty("wa.flightbox.native.library"),
                "-Djava.library.path=" + emptyLibraryPath));
    }

    @Test
    public void aMissingFileNamedByThePropertyIsReportedAsIs() throws Exception {
        String missing = workDirectory.resolve("missing").resolve(NativeLibraryLoader.libraryFileName(System.getProperty("os.name")))
                .toString();
        List<String> outcomes = runProbe(
                List.of(),
                List.of(requiredProperty("wa.flightbox.desktop.natives.jar")),
                "-D" + NativeLibraryLoader.LIBRARY_PATH_PROPERTY + "=" + missing,
                "-Djava.library.path=" + emptyLibraryPath);
        assertEquals(outcomes.toString(), 2, outcomes.size());
        for (String outcome : outcomes) {
            assertTrue(outcome, outcome.startsWith("FAILED java.lang.UnsatisfiedLinkError: "));
            assertTrue(outcome, outcome.contains(missing));
        }
    }

    @Test
    public void theLibraryOnTheLibraryPathIsLoaded() throws Exception {
        Path library = Path.of(requiredProperty("wa.flightbox.native.library"));
        assertCreated(runProbe(List.of(), List.of(), "-Djava.library.path=" + library.getParent()));
    }

    /** Scenario "Library from the natives JAR" of the Java spec, on the host platform. */
    @Test
    public void theLibraryOfTheNativesJarIsExtractedAndLoaded() throws Exception {
        assertCreated(runProbe(
                List.of(),
                List.of(requiredProperty("wa.flightbox.desktop.natives.jar")),
                "-Djava.library.path=" + emptyLibraryPath));
        // On POSIX, the extracted file and directory are deleted once loaded
        if (NativeLibraryLoader.isPosix()) {
            try (Stream<Path> left = Files.list(temporaryDirectory)) {
                assertEquals(0, left.filter(path -> path.getFileName().toString().startsWith("wa-flightbox-ffi-")).count());
            }
        }
    }

    @Test
    public void theExtractionDirectoryIsPrivateToTheCurrentUser() throws Exception {
        byte[] content = {1, 2, 3, 4};
        Path library = NativeLibraryLoader.extractIntoPrivateDirectory(new ByteArrayInputStream(content), "library.bin");
        Path directory = library.getParent();
        try {
            assertArrayEquals(content, Files.readAllBytes(library));
            assertTrue(directory.getFileName().toString().startsWith("wa-flightbox-ffi-"));
            if (NativeLibraryLoader.isPosix()) {
                assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(directory)));
            } else {
                for (Path path : List.of(directory, library)) {
                    AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class);
                    List<AclEntry> entries = view.getAcl();
                    assertEquals(entries.toString(), 1, entries.size());
                    assertEquals(view.getOwner(), entries.get(0).principal());
                }
            }
        } finally {
            Files.delete(library);
            Files.delete(directory);
        }
    }

    /** Scenario "Missing library" of the Java spec. */
    @Test
    public void aMissingLibraryNamesTheSystemTheArchitectureAndThePlacesSearched() throws Exception {
        List<String> outcomes = runProbe(List.of(), List.of(), "-Djava.library.path=" + emptyLibraryPath);
        assertEquals(outcomes.toString(), 2, outcomes.size());
        // The second call throws a new error with the message of the first
        assertEquals(outcomes.get(0), outcomes.get(1));
        String outcome = outcomes.get(0);
        assertTrue(outcome, outcome.startsWith("FAILED java.lang.UnsatisfiedLinkError: "));
        for (String expected : new String[] {
            "operating system " + System.getProperty("os.name"),
            "architecture " + System.getProperty("os.arch"),
            NativeLibraryLoader.LIBRARY_PATH_PROPERTY + " (not set)",
            "java.library.path (" + emptyLibraryPath,
            "org/witnessangel/flightbox/native/",
            "(absent)",
        }) {
            assertTrue(outcome + " should name " + expected, outcome.contains(expected));
        }
    }

    @Test
    public void platformsAndFileNames() {
        assertEquals("windows-x86_64", NativeLibraryLoader.desktopPlatform("Windows 11", "amd64"));
        assertNull(NativeLibraryLoader.desktopPlatform("Windows 11", "aarch64"));
        assertEquals("linux-x86_64", NativeLibraryLoader.desktopPlatform("Linux", "amd64"));
        assertEquals("linux-aarch64", NativeLibraryLoader.desktopPlatform("Linux", "aarch64"));
        assertEquals("macos", NativeLibraryLoader.desktopPlatform("Mac OS X", "aarch64"));
        assertEquals("macos", NativeLibraryLoader.desktopPlatform("Mac OS X", "x86_64"));
        assertNull(NativeLibraryLoader.desktopPlatform("FreeBSD", "amd64"));
        assertNull(NativeLibraryLoader.desktopPlatform("Linux", "riscv64"));
        assertEquals("wa_flightbox_ffi.dll", NativeLibraryLoader.libraryFileName("Windows 11"));
        assertEquals("libwa_flightbox_ffi.dylib", NativeLibraryLoader.libraryFileName("Mac OS X"));
        assertEquals("libwa_flightbox_ffi.so", NativeLibraryLoader.libraryFileName("Linux"));
    }

    /**
     * A wrapper whose {@code NativeBridge} lacks a native of the library, or declares one with another signature,
     * fails when the library is loaded, naming the method (task 3.3).
     */
    @Test
    public void aMismatchedNativeDeclarationFailsAtLoad() throws Exception {
        List<String> outcomes = runProbe(
                List.of(requiredProperty("wa.flightbox.mismatched.classes")),
                List.of(),
                "-D" + NativeLibraryLoader.LIBRARY_PATH_PROPERTY + "=" + requiredProperty("wa.flightbox.native.library"));
        assertEquals(outcomes.toString(), 2, outcomes.size());
        String outcome = outcomes.get(0);
        assertTrue(outcome, outcome.startsWith("FAILED java.lang.NoSuchMethodError: "));
        assertTrue(outcome, outcome.contains("encryptChunkFromArray"));
        // Later calls do not load the library again: they fail too
        assertTrue(outcomes.get(1), outcomes.get(1).startsWith("FAILED java.lang.UnsatisfiedLinkError: "));
    }
}
