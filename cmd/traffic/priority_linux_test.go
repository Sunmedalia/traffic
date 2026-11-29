package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func threadNice(t *testing.T, tid int) int {
	t.Helper()
	raw, err := unix.Getpriority(unix.PRIO_PROCESS, tid)
	if err != nil {
		t.Fatal(err)
	}
	return 20 - raw
}

// Every thread ends at least as nice as requested, and a thread the operator
// already made nicer keeps its value. It runs in its own process: an
// unprivileged process cannot undo the change, and the rest of the package's
// tests should not run at low priority.
func TestLowerCollectorPriorityCoversAllThreadsAndNeverRaises(t *testing.T) {
	if os.Getenv("TRAFFIC_PRIORITY_TEST_PROCESS") != "1" {
		if threadNice(t, unix.Gettid()) > 10 {
			t.Skip("the test process already runs at a lower priority")
		}
		command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		command.Env = append(os.Environ(), "TRAFFIC_PRIORITY_TEST_PROCESS=1")
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: "+t.Name()) {
			t.Fatalf("%v\n%s", err, output)
		}
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Keep this thread out of the pool: it exits with the goroutine.
		runtime.LockOSThread()
		self := unix.Gettid()
		if err := unix.Setpriority(unix.PRIO_PROCESS, self, 15); err != nil {
			t.Errorf("set test thread nice: %v", err)
			return
		}
		if err := lowerCollectorPriority(10); err != nil {
			t.Errorf("lowerCollectorPriority: %v", err)
			return
		}
		if got := threadNice(t, self); got != 15 {
			t.Errorf("nicer thread changed to %d", got)
		}
		entries, err := os.ReadDir("/proc/self/task")
		if err != nil {
			t.Error(err)
			return
		}
		for _, entry := range entries {
			tid, _ := strconv.Atoi(entry.Name())
			raw, err := unix.Getpriority(unix.PRIO_PROCESS, tid)
			if err != nil {
				continue // exited
			}
			if 20-raw < 10 {
				t.Errorf("thread %d nice %d", tid, 20-raw)
			}
		}
	}()
	<-done
}

// Nice does not order the collector against other cgroups, so its own group
// carries the matching weight.
func TestLowerGroupWeight(t *testing.T) {
	oldNice, oldWeight := collectorNice, resourceGroupWeight
	defer func() { collectorNice, resourceGroupWeight = oldNice, oldWeight }()
	for nice, want := range map[int]int{0: 100, 1: 80, 10: 11, 19: 1} {
		if got := cgroupV2Weight(nice); got != want {
			t.Errorf("cpu.weight for nice %d = %d, want %d", nice, got, want)
		}
	}
	if len(niceWeights) != maxCollectorNice+1 {
		t.Fatalf("%d weights for nice 0-%d", len(niceWeights), maxCollectorNice)
	}
	group := t.TempDir()
	collectorNice = 10
	lowerGroupWeight(group, "cpu.weight", cgroupV2Weight(collectorNice))
	if data, err := os.ReadFile(filepath.Join(group, "cpu.weight")); err != nil || string(data) != "11" {
		t.Fatalf("cpu.weight %q %v", data, err)
	}
	if !strings.HasSuffix(resourceLimitDescription(), ", cpu.weight 11") {
		t.Fatal(resourceLimitDescription())
	}
	// A failure is not reported as a weight in effect.
	lowerGroupWeight(filepath.Join(group, "missing"), "cpu.weight", 11)
	if strings.Contains(resourceLimitDescription(), "weight") {
		t.Fatal(resourceLimitDescription())
	}
	collectorNice = 0
	untouched := t.TempDir()
	lowerGroupWeight(untouched, "cpu.weight", cgroupV2Weight(collectorNice))
	if _, err := os.Stat(filepath.Join(untouched, "cpu.weight")); !os.IsNotExist(err) {
		t.Fatalf("weight written for nice 0: %v", err)
	}
}
