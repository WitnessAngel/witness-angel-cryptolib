// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !windows

package hosttools

// What output files need on POSIX systems, as in the C tools (wa_tool_common.c).

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func replaceFile(sourcePath, destinationPath string) error {
	return os.Rename(sourcePath, destinationPath)
}

// siblingNameIsTaken reports whether the exclusive creation of path failed with err because the name exists: O_EXCL
// gives EEXIST for any existing name, a directory or a symbolic link to nothing included.
func siblingNameIsTaken(_ string, err error) bool {
	return errors.Is(err, fs.ErrExist)
}

// fileIsReadOnly is always false: replacing or deleting a file only needs a writable directory.
func fileIsReadOnly(string) bool {
	return false
}

func syncDirectoryOfFile(path string) error {
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		// EACCES, EPERM: a directory which cannot be read, so cannot be synchronized by this process either, having
		// nothing to synchronize like EINVAL below
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		return err
	}
	defer directory.Close()
	// EINVAL: a file system whose directories cannot be synchronized, having nothing to synchronize
	if err := directory.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	return nil
}

// permissionsOfReplacedFile gives the permission bits of the regular file at finalPath, and true, or the default
// permissions and false when there is no such file. A symbolic link is not followed: the renaming replaces the link
// itself by a regular file, which gets the default permissions rather than those of the link's target.
func permissionsOfReplacedFile(finalPath string) (os.FileMode, bool) {
	information, err := os.Lstat(finalPath)
	if err != nil || !information.Mode().IsRegular() {
		return defaultOutputPermissions, false
	}
	return information.Mode().Perm(), true
}
