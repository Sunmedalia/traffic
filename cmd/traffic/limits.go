//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// limitResources contains this process and its future children in a cgroup.
// Moving only this PID leaves the parent SSH session and website outside it.
func limitResources() (func(), error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil, err
	}
	var parent string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			parent = filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(line, "0::"))
		}
	}
	if parent == "" {
		cleanup, err := limitResourcesV1(data)
		if err == nil {
			resourceControlVersion = "cgroup-v1"
		}
		return cleanup, err
	}
	root := "/sys/fs/cgroup"
	origin := filepath.Clean(parent)
	var lastErr error
	for base := origin; base == root || strings.HasPrefix(base, root+string(os.PathSeparator)); base = filepath.Dir(base) {
		group := filepath.Join(base, fmt.Sprintf("traffic-%d", os.Getpid()))
		if err := os.Mkdir(group, 0700); err != nil {
			lastErr = err
			if base == root {
				break
			}
			continue
		}
		configured := true
		for name, value := range map[string]string{"memory.max": strconv.FormatInt(int64(collectorMemoryMiB)<<20, 10), "memory.swap.max": "0", "cpu.max": fmt.Sprintf("%d 100000", collectorCPUPercent*1000), "pids.max": "256"} {
			if err := os.WriteFile(filepath.Join(group, name), []byte(value), 0600); err != nil {
				lastErr = err
				configured = false
				break
			}
		}
		if configured {
			if err := os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
				lastErr = err
				configured = false
			}
		}
		if configured {
			lowerGroupWeight(group, "cpu.weight", cgroupV2Weight(collectorNice))
			cleanup := func() {
				if err := os.WriteFile(filepath.Join(origin, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
					_ = os.WriteFile(filepath.Join(root, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0600)
				}
				_ = os.Remove(group)
			}
			return cleanup, nil
		}
		_ = os.Remove(group)
		if base == root {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("current cgroup is outside the available cgroup v2 mount")
	}
	return nil, fmt.Errorf("no existing ancestor delegates the required controllers: %w", lastErr)
}

var resourceControlVersion = "cgroup-v2"

// resourceGroupWeight describes the CPU weight set on the collector's group;
// empty when none was set.
var resourceGroupWeight string

func resourceLimitDescription() string {
	description := fmt.Sprintf("%s: %dMiB, %d%% of one CPU", resourceControlVersion, collectorMemoryMiB, collectorCPUPercent)
	if resourceGroupWeight != "" {
		description += ", " + resourceGroupWeight
	}
	return description
}

// niceWeights is the kernel's scheduler weight for nice 0 to 19
// (sched_prio_to_weight). Nice only orders threads inside one CPU group, and
// the collector has a group of its own, so the group carries the weight that
// --collector-nice stands for.
var niceWeights = [...]int{1024, 820, 655, 526, 423, 335, 272, 215, 172, 137, 110, 87, 70, 56, 45, 36, 29, 23, 18, 15}

// cgroupV2Weight scales nice to cpu.weight, where 100 is nice 0.
func cgroupV2Weight(nice int) int { return max(1, (niceWeights[nice]*100+512)/1024) }

// lowerGroupWeight sets the group's share of contended CPU. It is best
// effort: the quota still caps the collector without it. A weight competes
// only with the group's siblings, so it does not order the collector against
// services in another branch of the hierarchy.
func lowerGroupWeight(group, file string, weight int) {
	resourceGroupWeight = ""
	if collectorNice == 0 {
		return
	}
	if err := os.WriteFile(filepath.Join(group, file), []byte(strconv.Itoa(weight)), 0600); err == nil {
		resourceGroupWeight = fmt.Sprintf("%s %d", file, weight)
	}
}
