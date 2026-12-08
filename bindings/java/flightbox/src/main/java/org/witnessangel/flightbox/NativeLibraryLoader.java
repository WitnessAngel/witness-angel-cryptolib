// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Locale;
import org.jspecify.annotations.Nullable;

/**
 * Loads the native library {@code wa_flightbox_ffi} once (design D10, Java spec "Native library loading on JVMs").
 *
 * <p>On Android, detected by {@code java.vm.name} being {@code Dalvik}, only {@link System#loadLibrary} is tried:
 * the library is the one packaged in the app. On other JVMs, in this order:
 *
 * <ol>
 *   <li>the file named by the system property {@value #LIBRARY_PATH_PROPERTY}, when set;
 *   <li>the library found on {@code java.library.path};
 *   <li>the resource {@code org/witnessangel/flightbox/native/PLATFORM/FILE} of the desktop natives JAR, PLATFORM
 *       being {@code linux-x86_64}, {@code linux-aarch64}, {@code macos} or {@code windows-x86_64}, extracted into a
 *       new temporary directory that only the current user can read.
 * </ol>
 *
 * <p>When none is found, every call needing the library throws an {@link UnsatisfiedLinkError} naming the operating
 * system, the architecture and the places searched.
 */
final class NativeLibraryLoader {
    /** The system property naming the native library file to load, on JVMs other than Android. */
    static final String LIBRARY_PATH_PROPERTY = "org.witnessangel.flightbox.library.path";

    static final String LIBRARY_NAME = "wa_flightbox_ffi";
    static final String RESOURCE_DIRECTORY = "org/witnessangel/flightbox/native/";

    private static boolean loaded;
    private static @Nullable String failureMessage;

    private NativeLibraryLoader() {}

    /**
     * Load the library at the first call. If it failed, later calls throw an {@link UnsatisfiedLinkError} with the
     * message of the first error, without trying again.
     */
    static synchronized void ensureLoaded() {
        if (loaded) {
            return;
        }
        if (failureMessage != null) {
            throw new UnsatisfiedLinkError(failureMessage);
        }
        try {
            if ("Dalvik".equals(System.getProperty("java.vm.name"))) {
                System.loadLibrary(LIBRARY_NAME);
            } else {
                loadOnDesktopJvm();
            }
            loaded = true;
        } catch (LinkageError error) {
            // Also a NoSuchMethodError thrown by JNI_OnLoad for a native declaration that does not match the library
            failureMessage = error instanceof UnsatisfiedLinkError ? error.getMessage() : error.toString();
            throw error;
        }
    }

    /** The resource directory name of a platform, null when the desktop natives JAR has none for it. */
    static @Nullable String desktopPlatform(String operatingSystemName, String architectureName) {
        String operatingSystem = operatingSystemName.toLowerCase(Locale.ROOT);
        String architecture = architectureName.toLowerCase(Locale.ROOT);
        boolean x86_64 = architecture.equals("amd64") || architecture.equals("x86_64");
        boolean aarch64 = architecture.equals("aarch64") || architecture.equals("arm64");
        if (operatingSystem.startsWith("windows")) {
            return x86_64 ? "windows-x86_64" : null;
        }
        if (operatingSystem.startsWith("mac")) {
            // A universal library, arm64 and x86_64
            return x86_64 || aarch64 ? "macos" : null;
        }
        if (operatingSystem.startsWith("linux")) {
            return x86_64 ? "linux-x86_64" : aarch64 ? "linux-aarch64" : null;
        }
        return null;
    }

    /** The file name of the library on an operating system. */
    static String libraryFileName(String operatingSystemName) {
        String operatingSystem = operatingSystemName.toLowerCase(Locale.ROOT);
        if (operatingSystem.startsWith("windows")) {
            return LIBRARY_NAME + ".dll";
        }
        if (operatingSystem.startsWith("mac")) {
            return "lib" + LIBRARY_NAME + ".dylib";
        }
        return "lib" + LIBRARY_NAME + ".so";
    }

    private static void loadOnDesktopJvm() {
        String operatingSystemName = System.getProperty("os.name", "unknown");
        String architectureName = System.getProperty("os.arch", "unknown");
        String libraryPath = System.getProperty(LIBRARY_PATH_PROPERTY);
        if (libraryPath != null && !libraryPath.isEmpty()) {
            // A file named by the caller: an error loading it is reported as is, without trying elsewhere
            System.load(libraryPath);
            return;
        }
        UnsatisfiedLinkError libraryPathError;
        try {
            System.loadLibrary(LIBRARY_NAME);
            return;
        } catch (UnsatisfiedLinkError error) {
            libraryPathError = error;
        }
        String platform = desktopPlatform(operatingSystemName, architectureName);
        String fileName = libraryFileName(operatingSystemName);
        String resourceName = platform == null ? null : RESOURCE_DIRECTORY + platform + "/" + fileName;
        String resourceOutcome;
        if (resourceName == null) {
            resourceOutcome = "no desktop natives for this platform";
        } else {
            try {
                if (loadFromResource(resourceName, fileName)) {
                    return;
                }
                resourceOutcome = "absent";
            } catch (IOException error) {
                resourceOutcome = "found, but its extraction failed: " + error;
            }
        }
        UnsatisfiedLinkError error = new UnsatisfiedLinkError(
                "The native library " + LIBRARY_NAME + " of the flightbox Java bindings was not found for the operating"
                        + " system " + operatingSystemName + " and the architecture " + architectureName
                        + ". Places searched: the system property " + LIBRARY_PATH_PROPERTY + " (not set);"
                        + " java.library.path (" + System.getProperty("java.library.path", "") + ": "
                        + libraryPathError.getMessage() + ");"
                        + " the class path resource " + (resourceName == null ? "of the desktop natives JAR" : resourceName)
                        + " (" + resourceOutcome + ")");
        error.initCause(libraryPathError);
        throw error;
    }

    /**
     * Extract a library resource into a new private directory and load it; false when the resource is absent.
     *
     * <p>Desktop JVMs only: {@code java.nio.file} is API level 26 on Android, where this method is never called
     * ({@link #ensureLoaded()} tries {@link System#loadLibrary} alone there), hence the local lint suppression.
     */
    @SuppressWarnings("NewApi")
    private static boolean loadFromResource(String resourceName, String fileName) throws IOException {
        ClassLoader classLoader = NativeLibraryLoader.class.getClassLoader();
        InputStream resource = classLoader == null
                ? ClassLoader.getSystemResourceAsStream(resourceName)
                : classLoader.getResourceAsStream(resourceName);
        if (resource == null) {
            return false;
        }
        Path library;
        try (InputStream input = resource) {
            library = extractIntoPrivateDirectory(input, fileName);
        }
        Path directory = library.getParent();
        System.load(library.toAbsolutePath().toString());
        if (isPosix()) {
            // The loaded library stays mapped: its file and directory are not needed anymore
            Files.deleteIfExists(library);
            Files.deleteIfExists(directory);
        } else {
            // Windows does not delete a loaded library: the files are deleted at exit when possible, the directory
            // after the file (deleteOnExit works in the reverse order of the calls)
            directory.toFile().deleteOnExit();
            library.toFile().deleteOnExit();
        }
        return true;
    }

    @SuppressWarnings("NewApi") // desktop JVMs only, as loadFromResource
    static boolean isPosix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    /**
     * Copy a library into a new temporary directory that only the current user can read: on POSIX through its mode
     * 0700, elsewhere through an access control list granting the owner alone full access, inherited by the file.
     * Desktop JVMs only.
     */
    @SuppressWarnings("NewApi") // desktop JVMs only, as loadFromResource
    static Path extractIntoPrivateDirectory(InputStream input, String fileName) throws IOException {
        Path directory;
        if (isPosix()) {
            directory = Files.createTempDirectory(
                    "wa-flightbox-ffi-",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } else {
            directory = Files.createTempDirectory("wa-flightbox-ffi-");
            AclFileAttributeView acl = Files.getFileAttributeView(directory, AclFileAttributeView.class);
            if (acl == null) {
                throw new IOException("no access control list for " + directory);
            }
            AclEntry ownerOnly = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(acl.getOwner())
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT)
                    .build();
            acl.setAcl(Collections.singletonList(ownerOnly));
        }
        Path library = directory.resolve(fileName);
        Files.copy(input, library, StandardCopyOption.REPLACE_EXISTING);
        return library;
    }
}
