//go:build !linux

package main

var tracefsRoots []string

// Only Linux eCapture defines trace events.
func removeProbeTraceEvents([]string, int) error { return nil }
