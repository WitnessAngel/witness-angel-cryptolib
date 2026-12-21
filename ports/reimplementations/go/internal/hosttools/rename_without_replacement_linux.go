// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build linux

package hosttools

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// renameWithoutReplacement uses renameat2() with RENAME_NOREPLACE, or link() then unlink() on kernels and file
// systems without it (ENOSYS, EINVAL).
func renameWithoutReplacement(sourcePath, destinationPath string) error {
	err := unix.Renameat2(unix.AT_FDCWD, sourcePath, unix.AT_FDCWD, destinationPath, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		return linkThenUnlink(sourcePath, destinationPath)
	}
	if err != nil {
		return &os.LinkError{Op: "renameat2", Old: sourcePath, New: destinationPath, Err: err}
	}
	return nil
}
