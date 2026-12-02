package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func grantProbeRuntimeAccess(path string) error {
	// Only the runtime subtree, not the application or sessions, is readable by IIS.
	if iisProbe == "" {
		return nil
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return fmt.Errorf("locate Windows system directory: %w", err)
	}
	if _, err := os.Stat(filepath.Join(systemDir, "inetsrv", "config", "applicationHost.config")); err != nil {
		return nil
	}
	icacls := filepath.Join(systemDir, "icacls.exe")
	output, err := exec.Command(icacls, path, "/grant", "*S-1-5-32-568:(OI)(CI)RX").CombinedOutput()
	if err != nil {
		return fmt.Errorf("prepare IIS runtime access: %w: %s", err, output)
	}
	return nil
}
