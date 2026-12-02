package replay

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/Sunmedalia/traffic/internal/session"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestTLSFramesOversizedDrainCompactionAndNoiseLeak(t *testing.T) {
	f := &Frames{messageLimit: 4096}

	// Noise starting with '[' on an unseen key must not leak into f.touched.
	if chunks, gap := f.feed("noise", []byte("[ignored]")); len(chunks) != 0 || gap {
		t.Fatalf("unexpected noise feed result: %d, %v", len(chunks), gap)
	}
	if len(f.touched) != 0 {
		t.Fatalf("f.touched leaked unseen '[' key: %d", len(f.touched))
	}

	// Oversized Content-Length response arriving in 1 KiB chunks must cache its
	// length on the first chunk, enter f.drains once >= messageLimit, emit the
	// 4096-byte prefix, and cleanly frame the following pipelined response.
	bodyLen := 16384
	header := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", bodyLen)
	second := "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"
	wire := append(append([]byte(header), bytes.Repeat([]byte("A"), bodyLen)...), second...)
	var emitted [][]byte
	for off := 0; off < len(wire); off += 1024 {
		end := min(off+1024, len(wire))
		chunks, gap := f.feed("k1", wire[off:end])
		if gap {
			t.Fatalf("unexpected gap at offset %d", off)
		}
		emitted = append(emitted, chunks...)
	}
	if len(emitted) != 2 {
		t.Fatalf("emitted %d frames, want 2", len(emitted))
	}
	if len(emitted[0]) != 4096 || string(emitted[1]) != second {
		t.Fatalf("unexpected frames: len0=%d second=%q", len(emitted[0]), emitted[1])
	}

	// Tail compaction: large message followed by tiny residual must not retain
	// the large backing array in f.buffers.
	f2 := &Frames{messageLimit: 128 << 10}
	big := fmt.Sprintf("POST /big HTTP/1.1\r\nHost: t\r\nContent-Length: %d\r\n\r\n", 64<<10)
	combined := append(append([]byte(big), bytes.Repeat([]byte("x"), 64<<10)...), []byte("GET /next")...)
	chunks, gap := f2.feed("k2", combined)
	if gap || len(chunks) != 1 {
		t.Fatalf("chunks=%d gap=%v", len(chunks), gap)
	}
	rem := f2.buffers["k2"]
	if string(rem) != "GET /next" || cap(rem) > 4096 {
		t.Fatalf("residual tail pinned large backing array: len=%d cap=%d", len(rem), cap(rem))
	}
}

func TestHTTP2AndIISPersistOncePerCompleteTransaction(t *testing.T) {
	t.Run("http2", func(t *testing.T) {
		s, err := openStore(t.TempDir(), true)
		if err != nil {
			t.Fatal(err)
		}
		defer s.db.Close()
		s.indexBatching = true
		p := newHTTP(s)

		var reqWire, respWire, block bytes.Buffer
		reqWire.WriteString(h2Preface)
		rf := http2.NewFramer(&reqWire, nil)
		rf.WriteSettings()
		h2Headers(t, hpack.NewEncoder(&block), &block, rf, 1, false,
			hpack.HeaderField{Name: ":method", Value: "POST"},
			hpack.HeaderField{Name: ":path", Value: "/h2once"},
			hpack.HeaderField{Name: ":authority", Value: "test"},
		)
		rf.WriteData(1, true, []byte("req-body"))

		sf := http2.NewFramer(&respWire, nil)
		sf.WriteSettings()
		h2Headers(t, hpack.NewEncoder(&block), &block, sf, 1, false,
			hpack.HeaderField{Name: ":status", Value: "200"},
		)
		sf.WriteData(1, true, []byte("resp-body"))

		p.process(bytes.NewReader(reqWire.Bytes()), "h2once", "127.0.0.1:1000", "test", 0, false)
		if s.indexOps != 0 {
			t.Fatalf("request-only HTTP/2 stream wrote prematurely: indexOps=%d", s.indexOps)
		}
		p.process(bytes.NewReader(respWire.Bytes()), "h2once", "127.0.0.1:443", "test", 0, false)
		if s.indexOps != 1 {
			t.Fatalf("complete HTTP/2 stream wrote %d times, want 1", s.indexOps)
		}
		if s.indexUpdate != nil || s.indexRead != nil {
			t.Fatal("lazy statements prepared unnecessarily on clean single-write batch")
		}
		if err := s.flushIndex(); err != nil {
			t.Fatal(err)
		}
		rows := readRecords(t, s)
		if got := rows["/h2once"]; got.Status != 200 || !bytes.Contains(got.Request, []byte("req-body")) || !bytes.Contains(got.Response, []byte("resp-body")) {
			t.Fatalf("unexpected HTTP/2 record: %+v", got)
		}
	})

	t.Run("iis", func(t *testing.T) {
		s, err := openStore(t.TempDir(), true)
		if err != nil {
			t.Fatal(err)
		}
		defer s.db.Close()
		s.indexBatching = true
		a := &iisAssembler{store: s, target: session.Target{ID: "w1", Service: "iis"}}
		for _, ev := range []iisEvent{
			{Type: "request", ID: "r1", Time: time.Now(), Method: "POST", URL: "/iis-once", Headers: [][2]string{{"Host", "test"}, {"Content-Length", "2"}}},
			{Type: "request-body", ID: "r1", Data: []byte("hi"), Length: 2},
			{Type: "request-end", ID: "r1"},
			{Type: "response", ID: "r1", Status: 200},
			{Type: "response-body", ID: "r1", Data: []byte("ok"), Length: 2},
			{Type: "response-end", ID: "r1"},
		} {
			if err := a.ingest(ev); err != nil {
				t.Fatal(err)
			}
		}
		if s.indexOps != 1 {
			t.Fatalf("complete IIS transaction wrote %d times, want 1", s.indexOps)
		}
		if err := s.flushIndex(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestResponseRequestCancelsImmediatelyAndCleansWaiter(t *testing.T) {
	s, err := openStore(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	p := newHTTP(s)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	req := p.responseRequest("orphan-conn", &queuedStream{ctx: ctx})
	elapsed := time.Since(start)
	if req != nil {
		t.Fatalf("expected nil request, got %+v", req)
	}
	if elapsed >= 80*time.Millisecond {
		t.Fatalf("responseRequest did not honor context cancel promptly: %s", elapsed)
	}
	p.mu.Lock()
	remaining := len(p.requestWaiters)
	p.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("requestWaiters leaked entry after cancel: %d", remaining)
	}
}

func TestPacketDecoderNonTCPFastPathZeroAllocs(t *testing.T) {
	v4src, v4dst := net.ParseIP("192.0.2.4").To4(), net.ParseIP("192.0.2.5").To4()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
	udpPkt := serializePacket(t, eth,
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: v4src, DstIP: v4dst},
		&layers.UDP{SrcPort: 53000, DstPort: 53},
		gopacket.Payload("dns-query"),
	)
	icmpPkt := serializePacket(t, eth,
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: v4src, DstIP: v4dst},
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0)},
	)
	d := newPacketDecoder()
	for name, pkt := range map[string][]byte{"udp": udpPkt, "icmp": icmpPkt} {
		d.decodeTCP(pkt, uint32(layers.LinkTypeEthernet))
		before := d.fallbacks
		allocs := testing.AllocsPerRun(100, func() {
			if _, _, ok := d.decodeTCP(pkt, uint32(layers.LinkTypeEthernet)); ok {
				t.Fatalf("%s decoded as TCP", name)
			}
		})
		if allocs != 0 || d.fallbacks != before {
			t.Fatalf("%s fast-reject allocated=%v fallbacks=%d", name, allocs, d.fallbacks-before)
		}
	}
}
