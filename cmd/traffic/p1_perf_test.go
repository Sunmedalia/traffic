package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sunmedalia/traffic/internal/session"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type memoryEvidenceSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *memoryEvidenceSink) Write(data []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(data)
}
func (s *memoryEvidenceSink) Sync() error  { return nil }
func (s *memoryEvidenceSink) Close() error { return nil }

func TestEvidenceWriterWakeFlushReleasesBudgetWithoutStall(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	sink := &memoryEvidenceSink{}
	cfg := evidenceWriterConfig{
		policy:               evidenceBackpressureStrict,
		dataBudget:           4096,
		controlBudget:        4096,
		dataSlots:            16,
		controlSlots:         16,
		globalDataBudget:     16384,
		globalControlReserve: 4096,
		timeout:              time.Second,
	}
	w := newEvidenceWriterWithConfig(s, sink, "test", cfg)
	line := append(bytes.Repeat([]byte("a"), 255), '\n')
	start := time.Now()
	// Write 40 * 256 = 10 KiB (> 4 KiB budget and > 16 dataSlots) with a fast sink.
	// Proactive half-budget / wakeFlush must release credits promptly without waiting
	// for the 100ms periodic flush ticker or triggering false strict backpressure.
	for i := 0; i < 40; i++ {
		if _, err := w.writeData(line); err != nil {
			t.Fatalf("writeData(%d) failed unexpectedly: %v", i, err)
		}
		time.Sleep(time.Millisecond)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected prompt flush, took %s", elapsed)
	}
	if got := sink.buf.Len(); got != 40*len(line) {
		t.Fatalf("written bytes = %d, want %d", got, 40*len(line))
	}
}

func TestEventRecorderDropFastPathAndUnlockedNotice(t *testing.T) {
	dir := t.TempDir()
	s := &Store{dir: dir}
	r := newRecorderWithPolicy(s, evidenceBackpressureDrop)
	defer r.close()

	target := session.Target{ID: "100:1", PID: 100, Service: "nginx"}
	for i := 0; i < 64; i++ {
		if err := r.record("ecapture/test", "ecapture", target, session.RawEvent{
			Type:       "data",
			Connection: "c1",
			Direction:  "read",
			Data:       []byte("GET / HTTP/1.1\r\nHost: example\r\n\r\n"),
		}); err != nil {
			t.Fatalf("record %d failed: %v", i, err)
		}
	}
	if err := r.close(); err != nil {
		t.Fatalf("recorder close failed: %v", err)
	}
	if s.evidenceWrittenBytes.Load() == 0 {
		t.Fatal("expected evidenceWrittenBytes to track written raw evidence")
	}
}

func TestPacketWriterZeroCopySlabCopiesBeforeCallerMutation(t *testing.T) {
	dir := t.TempDir()
	s := &Store{dir: dir}
	ring := &packetRing{dir: dir, iface: "eth0", link: uint32(layers.LinkTypeEthernet), snaplen: 65535}
	w := newPacketWriter(s, "eth0", ring)

	scratch := make([]byte, 128)
	now := time.Now().UTC()
	for i := 0; i < 20; i++ {
		for j := range scratch {
			scratch[j] = byte(i + 1)
		}
		ci := gopacket.CaptureInfo{Timestamp: now.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(scratch), Length: len(scratch)}
		ok, err := w.writeCopy(ci, scratch)
		if err != nil || !ok {
			t.Fatalf("writeCopy(%d) = (%v, %v)", i, ok, err)
		}
		// Immediately overwrite scratch buffer as libpcap ZeroCopyReadPacketData does.
		for j := range scratch {
			scratch[j] = 0xff
		}
	}
	if err := w.close(); err != nil {
		t.Fatalf("packetWriter close: %v", err)
	}
	if s.evidenceWrittenBytes.Load() == 0 {
		t.Fatal("expected evidenceWrittenBytes > 0 after packet writes")
	}
	if got := s.packetQueuePendingBytes.Load(); got != 0 {
		t.Fatalf("packetQueuePendingBytes after close = %d, want 0", got)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*.pcap"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 pcap segment, got %v (err=%v)", matches, err)
	}
	f, err := os.Open(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		pkt, _, err := reader.ReadPacketData()
		if err != nil {
			t.Fatalf("read packet %d: %v", i, err)
		}
		want := bytes.Repeat([]byte{byte(i + 1)}, 128)
		if !bytes.Equal(pkt, want) {
			t.Fatalf("packet %d corrupted by subsequent caller mutation", i)
		}
	}
}

func TestMemoryAndMapSizeScaling(t *testing.T) {
	oldMem := collectorMemoryMiB
	defer func() { collectorMemoryMiB = oldMem }()

	if pages := ecaptureMapSizePages(256, 4); pages != 1024 {
		t.Fatalf("256 MiB / 4 CPUs mapsize = %d, want 1024", pages)
	}
	if pages := ecaptureMapSizePages(256, 32); pages != 512 {
		t.Fatalf("256 MiB / 32 CPUs mapsize = %d, want 512", pages)
	}
	if pages := ecaptureMapSizePages(64, 32); pages != 128 {
		t.Fatalf("64 MiB / 32 CPUs mapsize = %d, want 128", pages)
	}
	if pages := ecaptureMapSizePages(16, 64); pages != 16 {
		t.Fatalf("16 MiB / 64 CPUs mapsize = %d, want floor 16", pages)
	}

	collectorMemoryMiB = 64
	if got := packetWriteBudgetBytes(); got != 4<<20 {
		t.Fatalf("64 MiB packetWriteBudgetBytes = %d, want %d", got, 4<<20)
	}
	if got := winDivertBatchBudget(); got != 8<<20 {
		t.Fatalf("64 MiB winDivertBatchBudget = %d, want %d", got, 8<<20)
	}
	if got := scaledGlobalEvidenceDataBudget(); got != 8<<20 {
		t.Fatalf("64 MiB scaledGlobalEvidenceDataBudget = %d, want %d", got, 8<<20)
	}

	collectorMemoryMiB = 256
	if got := packetWriteBudgetBytes(); got != packetWriteQueueBytes {
		t.Fatalf("256 MiB packetWriteBudgetBytes = %d, want %d", got, packetWriteQueueBytes)
	}
}

func TestCheckDiskFastUsesAtomicCountersAndInFlightBytes(t *testing.T) {
	oldLimit := diskLimitMiB
	oldMinFree := minFreeMiB
	defer func() {
		diskLimitMiB = oldLimit
		minFreeMiB = oldMinFree
	}()
	diskLimitMiB = 1
	minFreeMiB = 1

	s := &Store{dir: t.TempDir()}
	// Mark recent walk so checkDiskFast relies on atomic counters without walking.
	s.lastDiskWalkNano.Store(time.Now().UnixNano())
	s.evidenceWrittenBytes.Store(700 << 10)
	s.packetQueuePendingBytes.Store(400 << 10)
	err := checkDiskFast(s)
	if err == nil || !strings.Contains(err.Error(), "disk budget") {
		t.Fatalf("expected disk budget error from atomic counters, got %v", err)
	}
}
