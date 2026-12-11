// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Package common holds the types shared by the internal packages and re-exported by package flightbox: the error
// model, the limits, the platform hooks, the document formats and the UUID type. Go forbids import cycles, so these
// types cannot live in package flightbox, which imports the internal packages.
package common
