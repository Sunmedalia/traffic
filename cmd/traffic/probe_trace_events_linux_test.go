package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveProbeTraceEvents(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"traffic_42/p_SSL_read_0", "traffic_42/r_SSL_read_1", "traffic_421/p_SSL_read_0", "sched/sched_switch"} {
		if err := os.MkdirAll(filepath.Join(root, "events", dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	definitions := filepath.Join(root, "uprobe_events")
	for _, name := range []string{definitions, filepath.Join(root, "events", "traffic_42", "enable")} {
		if err := os.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	written := func() string {
		t.Helper()
		data, err := os.ReadFile(definitions)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// Another probe's events, and a probe that left none, are not touched.
	roots := []string{filepath.Join(root, "missing"), root}
	if err := removeProbeTraceEvents(roots, 4); err != nil || written() != "" {
		t.Fatalf("%v, wrote %q", err, written())
	}
	if err := removeProbeTraceEvents(roots, 42); err != nil {
		t.Fatal(err)
	}
	if got := written(); got != "-:traffic_42/p_SSL_read_0-:traffic_42/r_SSL_read_1" {
		t.Fatalf("wrote %q", got)
	}
	if err := os.Remove(definitions); err != nil {
		t.Fatal(err)
	}
	if err := removeProbeTraceEvents(roots, 42); err == nil {
		t.Fatal("failed removal not reported")
	}
}
