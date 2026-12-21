// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package hosttools

// The renaming of a complete flightbox file to its final name without replacing a file there (section 11.3 of the
// flightbox file format specification): renameat2() with RENAME_NOREPLACE on Linux, renamex_np() with RENAME_EXCL
// on Apple systems, MoveFileExW() without MOVEFILE_REPLACE_EXISTING on Windows, and elsewhere link() then unlink().
// Where none of them works (a file system without hard links), the target is checked, then the file renamed: a
// file created at the target between both steps would be replaced, the race that remains.

import (
	"errors"
	"io/fs"
	"os"
)

// RenameWithoutReplacement renames sourcePath to destinationPath, failing with an error matching fs.ErrExist when
// something exists at destinationPath, which is left as it is.
func RenameWithoutReplacement(sourcePath, destinationPath string) error {
	return renameWithoutReplacement(sourcePath, destinationPath)
}

// linkThenUnlink gives the file at sourcePath a second name, destinationPath, which fails when it exists, then
// removes the first name. Where hard links cannot be made, it checks the target, then renames.
func linkThenUnlink(sourcePath, destinationPath string) error {
	err := os.Link(sourcePath, destinationPath)
	if err == nil {
		if err := os.Remove(sourcePath); err != nil {
			_ = os.Remove(destinationPath) // Undone: the file is left at sourcePath only
			return err
		}
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return err
	}
	return checkThenRename(sourcePath, destinationPath)
}

// checkThenRename renames sourcePath to destinationPath if nothing is there; a file created at destinationPath
// between both steps is replaced.
func checkThenRename(sourcePath, destinationPath string) error {
	if _, err := os.Lstat(destinationPath); err == nil {
		return &os.LinkError{Op: "rename", Old: sourcePath, New: destinationPath, Err: fs.ErrExist}
	}
	return os.Rename(sourcePath, destinationPath)
}
