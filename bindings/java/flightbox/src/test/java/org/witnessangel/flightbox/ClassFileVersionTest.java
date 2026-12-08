// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.io.DataInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import org.junit.Test;

/** Scenario "Class file version" of the Java spec: every class of the wrapper JAR is a Java 11 class file. */
public class ClassFileVersionTest {
    @Test
    public void everyClassOfTheWrapperJarHasMajorVersion55() throws Exception {
        String jarPath = System.getProperty("wa.flightbox.wrapper.jar");
        assertNotNull("system property wa.flightbox.wrapper.jar (set by the Gradle build)", jarPath);
        List<String> classes = new ArrayList<>();
        try (JarFile jar = new JarFile(jarPath)) {
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!entry.getName().endsWith(".class")) {
                    continue;
                }
                try (InputStream input = jar.getInputStream(entry);
                        DataInputStream data = new DataInputStream(input)) {
                    assertEquals(entry.getName(), 0xCAFEBABE, data.readInt());
                    int minor = data.readUnsignedShort();
                    int major = data.readUnsignedShort();
                    assertEquals(entry.getName(), 55, major);
                    assertEquals(entry.getName(), 0, minor);
                }
                classes.add(entry.getName());
            }
        }
        assertTrue(classes.toString(), classes.contains("org/witnessangel/flightbox/CryptainerEncryptor.class"));
        assertTrue(classes.toString(), classes.contains("org/witnessangel/flightbox/package-info.class"));
        assertTrue(classes.toString(), classes.size() >= 15);
    }

    /** The resources of the wrapper JAR and of the desktop natives JAR (task 4.14, design D10). */
    @Test
    public void theJarsHoldTheirResources() throws Exception {
        try (JarFile jar = new JarFile(System.getProperty("wa.flightbox.wrapper.jar"))) {
            assertNotNull(jar.getEntry("META-INF/proguard/flightbox.pro"));
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                assertTrue(name, !name.startsWith("org/witnessangel/flightbox/native/"));
                assertTrue(name, !name.contains("TestSupport"));
            }
        }
        String platform = NativeLibraryLoader.desktopPlatform(System.getProperty("os.name"), System.getProperty("os.arch"));
        String library = NativeLibraryLoader.libraryFileName(System.getProperty("os.name"));
        List<String> files = new ArrayList<>();
        try (JarFile jar = new JarFile(System.getProperty("wa.flightbox.desktop.natives.jar"))) {
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!entry.isDirectory() && !entry.getName().startsWith("META-INF/")) {
                    files.add(entry.getName());
                }
            }
        }
        assertEquals(List.of(NativeLibraryLoader.RESOURCE_DIRECTORY + platform + "/" + library), files);
    }
}
