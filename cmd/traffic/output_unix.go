//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// verifySafeOutputTarget rejects symlink output paths and directories owned by
// another user before root/collector runs MkdirAll or chmod on them.
func verifySafeOutputTarget(path string, mustExist bool) error {
	euid := uint32(os.Geteuid())
	clean := filepath.Clean(path)
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("output path must not be a symlink: %s", clean)
		}
		if !info.IsDir() {
			return fmt.Errorf("output path is not a directory: %s", clean)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != euid {
			return fmt.Errorf("output directory %s must be owned by current UID %d (found %d)", clean, euid, st.Uid)
		}
	} else if mustExist || !os.IsNotExist(err) {
		return err
	}
	// Reject untrusted symlinks in existing ancestor components (allow root-owned
	// system symlinks such as /var -> private/var or /var/run -> /run).
	for cur := filepath.Dir(clean); ; cur = filepath.Dir(cur) {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				st, ok := info.Sys().(*syscall.Stat_t)
				if !ok || (st.Uid != 0 && st.Uid != euid) {
					return fmt.Errorf("output ancestor symlink is untrusted: %s", cur)
				}
			} else if !info.IsDir() {
				return fmt.Errorf("output ancestor is not a directory: %s", cur)
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
	}
	return nil
}
