package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sunmedalia/traffic/internal/packetio"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

type packetRing struct {
	dir, iface    string
	file          evidenceSink
	buffer        *bufio.Writer
	writer        *pcapgo.Writer
	segmentCloses chan<- evidenceSink
	counter       *atomic.Int64
	size          int64
	index         int
	link          uint32
	snaplen       uint32
}

func (r *packetRing) write(ci gopacket.CaptureInfo, b []byte) error {
	if r.file == nil || r.size+int64(len(b))+16 > 64<<20 {
		if r.file != nil {
			if err := r.closeSegment(); err != nil {
				return err
			}
		}
		r.index++
		name := filepath.Join(r.dir, fmt.Sprintf("%s-%012d.pcap", packetInterfaceName(r.iface), r.index))
		f, e := os.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		r.file = newTrackedEvidenceFile(f, r.counter)
		if r.buffer == nil {
			r.buffer = bufio.NewWriterSize(r.file, 256<<10)
			r.writer = pcapgo.NewWriterNanos(r.buffer)
		} else {
			r.buffer.Reset(r.file)
		}
		if e = packetio.WriteHeader(r.buffer, r.snaplen, r.link); e != nil {
			return e
		}
		r.size = 24
	}
	e := r.writer.WritePacket(ci, b)
	r.size += int64(len(b)) + 16
	return e
}

func (r *packetRing) close() error {
	err := r.closeSegment()
	r.buffer, r.writer = nil, nil
	return err
}

func (r *packetRing) closeSegment() error {
	if r.file == nil {
		return nil
	}
	err := r.buffer.Flush()
	file := r.file
	r.file = nil
	if r.segmentCloses != nil {
		r.segmentCloses <- file
		return err
	}
	return errors.Join(err, syncAndCloseSegment(file))
}

func syncAndCloseSegment(file evidenceSink) error {
	return errors.Join(file.Sync(), file.Close())
}

const packetWriteQueueBytes = 16 << 20
const packetWriteQueueItems = 32768
const packetWriteSlabSize = 256 << 10

func packetWriteBudgetBytes() int64 {
	if collectorMemoryMiB <= 0 {
		return packetWriteQueueBytes
	}
	scaled := (int64(collectorMemoryMiB) << 20) / 16
	return max(int64(2<<20), min(int64(packetWriteQueueBytes), scaled))
}

type zeroCopyPacketHandle interface {
	ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

type packetWriteItem struct {
	ci   gopacket.CaptureInfo
	data []byte
}

// packetWriter moves PCAP encoding, buffered writes and periodic flushes off
// the capture loop. A separate worker makes retired segments durable. Live
// capture reports pcap/write_queue_overflow when the packet queue fills.
type packetWriter struct {
	store       *Store
	iface       string
	ring        *packetRing
	queue       chan packetWriteItem
	done        chan struct{}
	budgetBytes int64
	slab        []byte
	pending     atomic.Int64
	dropped     atomic.Uint64
	failed      atomic.Bool
	reported    uint64
	mu          sync.Mutex
	err         error
	closed      bool
}

type packetSink interface {
	write(gopacket.CaptureInfo, []byte) (bool, error)
	failure() error
	close() error
}

// syncPacketSink keeps each PCAPNG interface separate. Import can wait for
// disk without discarding input. The reader bounds the number of interfaces.
type syncPacketSink struct {
	dir     string
	input   *offlinePacketHandle
	rings   map[int]*packetRing
	counter *atomic.Int64
}

func (w *syncPacketSink) write(ci gopacket.CaptureInfo, data []byte) (bool, error) {
	ring := w.rings[ci.InterfaceIndex]
	if ring == nil {
		name := "offline"
		if w.input.IsPCAPNG() {
			name = fmt.Sprintf("offline-%d", ci.InterfaceIndex)
		}
		ring = &packetRing{dir: w.dir, iface: name, link: w.input.Link, snaplen: w.input.Snap, counter: w.counter}
		w.rings[ci.InterfaceIndex] = ring
	}
	err := ring.write(ci, data)
	return err == nil, err
}
func (w *syncPacketSink) failure() error { return nil }
func (w *syncPacketSink) close() error {
	var err error
	for _, ring := range w.rings {
		err = errors.Join(err, ring.close())
	}
	return err
}

func newPacketWriter(s *Store, iface string, ring *packetRing) *packetWriter {
	if s != nil && ring != nil && ring.counter == nil {
		ring.counter = &s.evidenceWrittenBytes
	}
	w := &packetWriter{
		store:       s,
		iface:       iface,
		ring:        ring,
		queue:       make(chan packetWriteItem, packetWriteQueueItems),
		done:        make(chan struct{}),
		budgetBytes: packetWriteBudgetBytes(),
	}
	go w.run()
	return w
}

func (w *packetWriter) failure() error {
	if !w.failed.Load() {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

// copyIntoSlab packs accepted packets into a contiguous 256 KiB FIFO slab on
// the single capture goroutine, reducing heap allocations from 1/packet to
// ~1/1000 packets and preventing partial-batch sheds from pinning large slabs.
func (w *packetWriter) copyIntoSlab(src []byte) []byte {
	n := len(src)
	if n == 0 {
		return nil
	}
	if n > packetWriteSlabSize/2 {
		dst := make([]byte, n)
		copy(dst, src)
		return dst
	}
	if len(w.slab) < n {
		w.slab = make([]byte, packetWriteSlabSize)
	}
	dst := w.slab[:n:n]
	copy(dst, src)
	w.slab = w.slab[n:]
	return dst
}

func (w *packetWriter) write(ci gopacket.CaptureInfo, data []byte) (bool, error) {
	return w.enqueue(ci, data, len(data) > 0 && len(data) <= 4096)
}

func (w *packetWriter) writeCopy(ci gopacket.CaptureInfo, src []byte) (bool, error) {
	return w.enqueue(ci, src, true)
}

func (w *packetWriter) enqueue(ci gopacket.CaptureInfo, src []byte, copyData bool) (bool, error) {
	if err := w.failure(); err != nil {
		return false, err
	}
	n := int64(len(src))
	budget := w.budgetBytes
	if budget <= 0 {
		budget = packetWriteQueueBytes
	}
	if w.pending.Load()+n > budget || len(w.queue) >= cap(w.queue) {
		w.dropped.Add(1)
		return false, nil
	}
	data := src
	if copyData {
		data = w.copyIntoSlab(src)
	}
	item := packetWriteItem{ci: ci, data: data}
	w.pending.Add(n)
	if w.store != nil {
		w.store.packetQueuePendingBytes.Add(n)
	}
	select {
	case w.queue <- item:
		return true, nil
	default:
		w.pending.Add(-n)
		if w.store != nil {
			w.store.packetQueuePendingBytes.Add(-n)
		}
		w.dropped.Add(1)
		return false, nil
	}
}

// reportDrops publishes shed packets as one aggregated gap per interval so an
// overloaded disk does not also flood the gap journal with one line per packet.
func (w *packetWriter) reportDrops() {
	total := w.dropped.Load()
	if delta := total - w.reported; delta > 0 {
		w.reported = total
		w.store.gap("pcap", w.iface, "write_queue_overflow", "packets", delta)
	}
}

func (w *packetWriter) recordFailure(err error) {
	if err == nil {
		return
	}
	w.mu.Lock()
	w.err = errors.Join(w.err, err)
	w.failed.Store(true)
	w.mu.Unlock()
}

func (w *packetWriter) run() {
	defer close(w.done)
	// Keep one retired file queued while another is being synced. A sustained
	// disk stall applies backpressure instead of accumulating open segments.
	segments := make(chan evidenceSink, 1)
	segmentsDone := make(chan struct{})
	w.ring.segmentCloses = segments
	go func() {
		defer close(segmentsDone)
		for file := range segments {
			w.recordFailure(syncAndCloseSegment(file))
		}
	}()
	defer func() {
		w.reportDrops()
		w.recordFailure(w.ring.close())
		w.ring.segmentCloses = nil
		close(segments)
		<-segmentsDone
	}()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		var err error
		select {
		case item, ok := <-w.queue:
			if !ok {
				return
			}
			n := int64(len(item.data))
			w.pending.Add(-n)
			if w.store != nil {
				w.store.packetQueuePendingBytes.Add(-n)
			}
			err = w.ring.write(item.ci, item.data)
		case <-ticker.C:
			w.reportDrops()
			if w.ring.file != nil {
				err = w.ring.buffer.Flush()
			}
		}
		if err != nil {
			w.recordFailure(err)
			// Keep draining so the capture loop never blocks on a dead writer.
			for item := range w.queue {
				n := int64(len(item.data))
				w.pending.Add(-n)
				if w.store != nil {
					w.store.packetQueuePendingBytes.Add(-n)
				}
			}
			return
		}
	}
}

// close drains queued packets, flushes, syncs and closes the current segment.
func (w *packetWriter) close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()
	<-w.done
	return w.failure()
}

const packetStatsBatchSize = 128

type packetCaptureProgress struct {
	count, truncated, driverOverflow uint64
	first, last                      int64
}

func (p *packetCaptureProgress) addCaptured(stamp time.Time) {
	if stamp.IsZero() {
		stamp = time.Now()
	}
	ns := stamp.UnixNano()
	if p.count == 0 {
		p.first, p.last = ns, ns
	} else {
		p.first, p.last = min(p.first, ns), max(p.last, ns)
	}
	p.count++
}

func (p *packetCaptureProgress) publish(s *Store) {
	s.notePacketBatch(p.count, p.first, p.last)
	p.count = 0
}

func (p *packetCaptureProgress) reportGaps(s *Store, iface string) {
	if p.truncated != 0 {
		s.gap("pcap", iface, "snapshot_truncated", "packets", p.truncated)
		p.truncated = 0
	}
	if p.driverOverflow != 0 {
		s.gap("pcap", iface, "driver_buffer_overflow", "packets", p.driverOverflow)
		p.driverOverflow = 0
	}
}

func capturePackets(ctx context.Context, s *Store, p *eventRecorder, iface, filter, input string) error {
	var h packetHandle
	var e error
	var offline *offlinePacketHandle
	if input != "" {
		offline, e = openOfflinePacket(input)
		h = offline
	} else {
		h, e = openLivePacket(ctx, iface)
	}
	if e != nil {
		return e
	}
	defer h.Close()
	if source, ok := h.(interface{ bufferFallback() error }); ok {
		if err := source.bufferFallback(); err != nil {
			s.gap("pcap", iface, "capture_buffer_fallback", "sources", 1)
			s.problem(err)
		}
	}
	reportTimestampFallbacks := func() {
		if source, ok := h.(interface{ takeTimestampFallbacks() uint64 }); ok {
			if count := source.takeTimestampFallbacks(); count > 0 {
				s.gap("pcap", iface, "timestamp_fallback", "packets", count)
			}
		}
	}
	defer reportTimestampFallbacks()
	if input == "" {
		defer func() {
			if stats, err := h.Stats(); err == nil {
				s.recordPacketDrops(iface, uint64(stats.PacketsDropped+stats.PacketsIfDropped))
			}
		}()
	}
	if e = h.SetBPFFilter(filter); e != nil {
		return e
	}
	packetDir := filepath.Join(s.dir, "packets")
	if err := os.MkdirAll(packetDir, 0700); err != nil {
		return err
	}
	if input == "" {
		if _, err := h.Stats(); err != nil {
			s.gap("pcap", iface, "drop_counter_unavailable", "sources", 1)
		}
		s.packetSourceState(iface, "ready")
		defer s.packetSourceState(iface, "stopped")
	}
	var writer packetSink
	var liveWriter *packetWriter
	if offline != nil {
		writer = &syncPacketSink{dir: packetDir, input: offline, rings: make(map[int]*packetRing), counter: &s.evidenceWrittenBytes}
	} else {
		ring := &packetRing{dir: packetDir, iface: iface, link: uint32(h.LinkType()), snaplen: uint32(h.SnapLen()), counter: &s.evidenceWrittenBytes}
		liveWriter = newPacketWriter(s, iface, ring)
		writer = liveWriter
	}
	defer func() {
		if err := writer.close(); err != nil {
			s.fail(fmt.Errorf("close packet evidence: %w", err))
		}
	}()
	live := input == ""
	zeroCopy, _ := h.(zeroCopyPacketHandle)
	poll, _ := h.(pollTimestamper)
	if live {
		s.notePacketPoll(time.Now())
	} else if err := checkDisk(s); err != nil {
		return err
	}
	var progress packetCaptureProgress
	batch := 0
	publish := func() {
		progress.publish(s)
		if live {
			if poll != nil {
				s.notePacketPoll(poll.LastPollTime())
			} else if batch > 0 {
				s.notePacketPoll(time.Now())
			}
		}
		batch = 0
	}
	defer func() {
		publish()
		progress.reportGaps(s, iface)
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var importedBytes int64
	_, drainsOnCancel := h.(interface{ drainsOnCancel() })
	var drainDeadline time.Time
	for {
		select {
		case <-ticker.C:
			publish()
			progress.reportGaps(s, iface)
			if live {
				reportTimestampFallbacks()
				if st, err := h.Stats(); err == nil {
					s.recordPacketDrops(iface, uint64(st.PacketsDropped+st.PacketsIfDropped))
				}
			} else if importedBytes > 0 {
				if err := checkDisk(s); err != nil {
					return err
				}
				importedBytes = 0
			}
		default:
		}
		if ctx.Err() != nil {
			if !drainsOnCancel {
				return nil
			}
			if drainDeadline.IsZero() {
				drainDeadline = time.Now().Add(2500 * time.Millisecond)
			}
			if time.Now().After(drainDeadline) {
				return errors.New("WinDivert packet drain timed out")
			}
		}
		var (
			data    []byte
			ci      gopacket.CaptureInfo
			e       error
			useCopy bool
		)
		if live && zeroCopy != nil && liveWriter != nil {
			data, ci, e = zeroCopy.ZeroCopyReadPacketData()
			useCopy = true
		} else {
			data, ci, e = h.ReadPacketData()
		}
		batch++
		if e == pcap.NextErrorTimeoutExpired {
			publish()
			if err := writer.failure(); err != nil {
				return err
			}
			continue
		}
		if e != nil {
			if (input != "" || drainsOnCancel && ctx.Err() != nil) && errors.Is(e, io.EOF) {
				return nil
			}
			return e
		}
		if len(data) == 0 && ci.CaptureLength == 0 && ci.Length > 0 {
			progress.driverOverflow++
		} else {
			var (
				accepted bool
				writeErr error
			)
			if useCopy {
				accepted, writeErr = liveWriter.writeCopy(ci, data)
			} else {
				accepted, writeErr = writer.write(ci, data)
			}
			if writeErr != nil {
				return writeErr
			}
			if accepted {
				progress.addCaptured(ci.Timestamp)
			}
			if ci.CaptureLength < ci.Length {
				progress.truncated++
			}
			if !live {
				// checkDisk walks the session directory; large imports
				// check at most once per 16 MiB or periodic tick.
				importedBytes += int64(len(data)) + 16
				if importedBytes >= 16<<20 {
					if err := checkDisk(s); err != nil {
						return err
					}
					importedBytes = 0
				}
			}
		}
		if batch >= packetStatsBatchSize {
			publish()
		}
	}
}

func (s *Store) packetSourceState(iface, state string) {
	s.mu.Lock()
	if s.stats.PacketInterfaces == nil {
		s.stats.PacketInterfaces = map[string]string{}
	}
	s.stats.PacketInterfaces[iface] = state
	ready := true
	for _, value := range s.stats.PacketInterfaces {
		ready = ready && value == "ready"
	}
	if ready && s.stats.State == "starting" {
		s.stats.State = "running"
	}
	s.mu.Unlock()
	s.report()
}
