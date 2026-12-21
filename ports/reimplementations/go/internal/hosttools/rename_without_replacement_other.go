// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !linux && !darwin && !windows

package hosttools

// renameWithoutReplacement uses link() then unlink(), the systems of this build having no renaming that refuses an
// existing target.
func renameWithoutReplacement(sourcePath, destinationPath string) error {
	return linkThenUnlink(sourcePath, destinationPath)
}
