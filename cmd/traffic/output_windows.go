//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func verifySafeOutputTarget(path string, mustExist bool) error {
	clean := filepath.Clean(path)
	info, err := os.Lstat(clean)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("output path must not be a symlink: %s", clean)
		}
		if !info.IsDir() {
			return fmt.Errorf("output path is not a directory: %s", clean)
		}
		return nil
	}
	if mustExist || !os.IsNotExist(err) {
		return err
	}
	return nil
}
