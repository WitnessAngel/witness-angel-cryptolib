// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build windows

package hosttools

// What output files need on Windows, as in the C tools (wa_tool_common.c).

import (
	"os"

	"golang.org/x/sys/windows"
)

// replaceFile renames with MOVEFILE_WRITE_THROUGH, which os.Rename does not give: the renaming is on the storage
// device when it returns.
func replaceFile(sourcePath, destinationPath string) error {
	source, err := windows.UTF16PtrFromString(sourcePath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: sourcePath, New: destinationPath, Err: err}
	}
	destination, err := windows.UTF16PtrFromString(destinationPath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: sourcePath, New: destinationPath, Err: err}
	}
	err = windows.MoveFileEx(source, destination, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: sourcePath, New: destinationPath, Err: err}
	}
	return nil
}

// fileIsReadOnly reports a file (not a directory) with the read-only attribute, which os.Stat gives as permission
// bits without any write bit.
func fileIsReadOnly(path string) bool {
	information, err := os.Stat(path)
	return err == nil && !information.IsDir() && information.Mode().Perm()&0o200 == 0
}

// syncDirectoryOfFile does nothing: directories cannot be flushed on Windows, files are, and renamings are written
// through.
func syncDirectoryOfFile(string) error {
	return nil
}

// permissionsOfReplacedFile gives the default permissions: Windows has no permission bits to keep.
func permissionsOfReplacedFile(string) (os.FileMode, bool) {
	return defaultOutputPermissions, false
}
