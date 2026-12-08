# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Shrinker rules of the flightbox Java wrapper (design D10), in the JAR for ProGuard users and as the consumer rules
# of the Android archive. The JNI_OnLoad of the native library registers the natives of NativeBridge by class name,
# method name and signature, and builds FlightboxException through its (int, String) constructor.

-keep class org.witnessangel.flightbox.NativeBridge {
    native <methods>;
}
-keep class org.witnessangel.flightbox.FlightboxException {
    <init>(int, java.lang.String);
}
