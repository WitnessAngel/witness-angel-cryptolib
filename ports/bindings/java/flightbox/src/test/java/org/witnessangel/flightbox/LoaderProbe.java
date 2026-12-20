// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

/**
 * The program of the loader tests, run in a new JVM: it creates a cryptainer, then prints {@code CREATED} and the
 * document length, or, for each of two attempts, {@code FAILED} with the class and the message of the error.
 */
public final class LoaderProbe {
    private LoaderProbe() {}

    public static void main(String[] arguments) {
        for (int attempt = 0; attempt < 2; attempt++) {
            try (DeviceProfile profile = DeviceProfile.load(TestData.goldenProfile("current_05_shamir_authenticators"))) {
                byte[] document = CryptainerEncryptor.encryptPayloadInOneCall(
                        profile, null, EncryptorOptions.defaults(), new byte[] {1, 2, 3});
                System.out.println("CREATED " + document.length);
                return;
            } catch (Throwable error) {
                System.out.println("FAILED " + error.getClass().getName() + ": " + error.getMessage());
            }
        }
    }
}
