// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build darwin

package hosttools

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// renameWithoutReplacement uses renamex_np() with RENAME_EXCL, or link() then unlink() on file systems without it
// (ENOTSUP).
func renameWithoutReplacement(sourcePath, destinationPath string) error {
	err := unix.RenamexNp(sourcePath, destinationPath, unix.RENAME_EXCL)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) {
		return linkThenUnlink(sourcePath, destinationPath)
	}
	if err != nil {
		return &os.LinkError{Op: "renamex_np", Old: sourcePath, New: destinationPath, Err: err}
	}
	return nil
}
