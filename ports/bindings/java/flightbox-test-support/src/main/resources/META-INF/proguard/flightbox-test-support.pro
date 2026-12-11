# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Test builds only: the JNI_OnLoad of a test-support native library registers these natives by name.

-keep class org.witnessangel.flightbox.NativeTestSupportBridge {
    native <methods>;
}
