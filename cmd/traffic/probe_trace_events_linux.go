package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
)

var tracefsRoots = []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}

// removeProbeTraceEvents removes the uprobe definitions of an exited eCapture
// started with --traffic-pid-attach. It removes them itself on a normal stop,
// but not when it was killed. Left behind they hold no breakpoints; they only
// keep the library's file and mount referenced until the next capture's probe
// clears them. The kernel refuses to remove events still in use.
func removeProbeTraceEvents(roots []string, pid int) error {
	group := "traffic_" + strconv.Itoa(pid)
	for _, root := range roots {
		events, err := os.ReadDir(filepath.Join(root, "events", group))
		if err != nil {
			continue // no tracefs here, or nothing left
		}
		var failed error
		for _, event := range events {
			if !event.IsDir() {
				continue // the group's own enable and filter files
			}
			file, err := os.OpenFile(filepath.Join(root, "uprobe_events"), os.O_WRONLY|os.O_APPEND, 0)
			if err == nil {
				_, err = file.WriteString("-:" + group + "/" + event.Name())
				err = errors.Join(err, file.Close())
			}
			failed = errors.Join(failed, err)
		}
		return failed // both roots show the same tracefs
	}
	return nil
}
