package session

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// PacketFiles supports both the original flat layout and organized sessions.
// Symlinks and non-regular files are rejected/skipped so untrusted sessions
// cannot redirect PCAP reads outside the session directory.
func PacketFiles(dir string) ([]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var result []string
	collect := func(sub, prefix string) error {
		var folder *os.File
		if sub == "" {
			folder, err = root.Open(".")
		} else {
			info, statErr := root.Lstat(sub)
			if os.IsNotExist(statErr) {
				return nil
			}
			if statErr != nil {
				return statErr
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("packet directory %s must not be a symlink", sub)
			}
			folder, err = root.Open(sub)
		}
		if err != nil {
			return err
		}
		defer folder.Close()
		entries, err := folder.ReadDir(-1)
		if err != nil {
			return err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".pcap") || (prefix != "" && !strings.HasPrefix(name, prefix)) {
				continue
			}
			rel := name
			if sub != "" {
				rel = filepath.Join(sub, name)
			}
			info, statErr := root.Lstat(rel)
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			result = append(result, filepath.Join(dir, rel))
		}
		return nil
	}
	if err := collect("", "packets-"); err != nil {
		return nil, err
	}
	if err := collect("packets", ""); err != nil {
		return nil, err
	}
	return result, nil
}

// PacketSegmentGroup identifies the capture interface that owns a segment.
func PacketSegmentGroup(path string) string {
	base := strings.TrimSuffix(filepath.Base(path), ".pcap")
	if index := strings.LastIndexByte(base, '-'); index >= 0 {
		base = base[:index]
	}
	return filepath.Join(filepath.Dir(path), base)
}
