// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build windows

package hosttools

import (
	"os"

	"golang.org/x/sys/windows"
)

// renameWithoutReplacement uses MoveFileExW() with MOVEFILE_WRITE_THROUGH and without MOVEFILE_REPLACE_EXISTING: an
// existing target gives ERROR_ALREADY_EXISTS (or ERROR_FILE_EXISTS), which matches fs.ErrExist, and the renaming is on
// the storage device when it returns.
func renameWithoutReplacement(sourcePath, destinationPath string) error {
	source, err := windows.UTF16PtrFromString(sourcePath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: sourcePath, New: destinationPath, Err: err}
	}
	destination, err := windows.UTF16PtrFromString(destinationPath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: sourcePath, New: destinationPath, Err: err}
	}
	if err := windows.MoveFileEx(source, destination, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return &os.LinkError{Op: "rename", Old: sourcePath, New: destinationPath, Err: err}
	}
	return nil
}
