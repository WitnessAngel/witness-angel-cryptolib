// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build windows

package hosttools

// What output files need on Windows, as in the C tools (wa_tool_common.c).

import (
	"errors"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// siblingNameIsTaken reports whether the exclusive creation of path failed with err because the name exists (CLI
// specification section 3.6, step 1, the rule of the C tool): "file exists", or "is a directory" or access denied
// when the attributes of the name can be read, a symbolic link not being followed. The creation over a directory
// fails with ERROR_ACCESS_DENIED, which syscall.Open gives as EISDIR, and so does a file pending deletion, as
// ERROR_ACCESS_DENIED; in a directory where files cannot be created, the name does not exist and the search stops.
func siblingNameIsTaken(path string, err error) bool {
	if errors.Is(err, fs.ErrExist) {
		return true
	}
	if !errors.Is(err, syscall.EISDIR) && !errors.Is(err, fs.ErrPermission) {
		return false
	}
	_, lstatErr := os.Lstat(path)
	return lstatErr == nil
}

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
