package replay

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sunmedalia/traffic/internal/index"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestCloseDelimitedOversizedResponseDoesNotFabricateRequest(t *testing.T) {
	s, err := openStore(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	s.config.responseLimit = 64
	p := newHTTP(s)

	p.process(strings.NewReader("GET /real HTTP/1.1\r\nHost: victim\r\n\r\n"), "conn-close", "192.0.2.1:5000", "pcap", 0, false)
	// Response is Connection: close with body exceeding responseLimit (64 bytes),
	// and bytes right after responseLimit+1 look like a valid HTTP request!
	body := strings.Repeat("a", 65) + "GET /fabricated HTTP/1.1\r\nHost: evil\r\n\r\n"
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	p.process(strings.NewReader(resp), "conn-close", "192.0.2.1:5000", "pcap", 0, false)
	p.finish()
	if err := s.flushIndex(); err != nil {
		t.Fatal(err)
	}
	records := readRecords(t, s)
	if len(records) != 1 {
		t.Fatalf("expected exactly 1 transaction, got %d: %+v", len(records), records)
	}
	got, ok := records["/real"]
	if !ok || got.Status != 200 || !got.Truncated {
		t.Fatalf("unexpected /real record: %+v", got)
	}
	if _, bad := records["/fabricated"]; bad {
		t.Fatal("oversized Connection: close response fabricated a bogus request")
	}
	if s.stats.GapCounts["protocol/unsupported_or_midstream/directions"] != 0 {
		t.Fatalf("unexpected false protocol gap: %+v", s.stats.GapCounts)
	}
}

func TestRetiredTCPGenerationsDoNotExhaustPairingLimit(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "packets-lo-000001.pcap")
	f, err := os.Create(input)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	writePkt := func(ts time.Time, port layers.TCPPort, server bool, seq uint32, syn, fin bool, payload []byte) {
		a, b := net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.20")
		src, dst := port, layers.TCPPort(80)
		if server {
			a, b = b, a
			src, dst = dst, src
		}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: a, DstIP: b}
		tcp := &layers.TCP{SrcPort: src, DstPort: dst, Seq: seq, SYN: syn, FIN: fin, ACK: server || !syn, Window: 65535}
		tcp.SetNetworkLayerForChecksum(ip)
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		bts := buf.Bytes()
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(bts), Length: len(bts)}, bts); err != nil {
			t.Fatal(err)
		}
	}
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	req := []byte("GET /unanswered HTTP/1.1\r\nHost: test\r\n\r\n")
	// 2,200 closed unanswered TCP connections (> http1ConnectionLimit of 2,000).
	for i := 0; i < 2200; i++ {
		port := layers.TCPPort(10000 + i)
		ts := base.Add(time.Duration(i) * time.Millisecond)
		writePkt(ts, port, false, 1, true, false, nil)
		writePkt(ts.Add(time.Microsecond), port, false, 2, false, false, req)
		writePkt(ts.Add(2*time.Microsecond), port, false, uint32(2+len(req)), false, true, nil)
	}
	// Follow with a normal paired HTTP/1.1 request/response.
	goodPort := layers.TCPPort(40000)
	ts := base.Add(5 * time.Second)
	goodReq := []byte("GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n")
	goodResp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	writePkt(ts, goodPort, false, 1, true, false, nil)
	writePkt(ts.Add(time.Millisecond), goodPort, true, 1, true, false, nil)
	writePkt(ts.Add(2*time.Millisecond), goodPort, false, 2, false, false, goodReq)
	writePkt(ts.Add(3*time.Millisecond), goodPort, true, 2, false, false, goodResp)
	writePkt(ts.Add(4*time.Millisecond), goodPort, false, uint32(2+len(goodReq)), false, true, nil)
	writePkt(ts.Add(5*time.Millisecond), goodPort, true, uint32(2+len(goodResp)), false, true, nil)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	records, gaps := replayTestPCAP(t, input)
	if gaps["http1/pending_connection_limit/connections"] != 0 || gaps["http1/method_queue_limit/connections"] != 0 || gaps["http1/pairing_state_limit/sessions"] != 0 {
		t.Fatalf("closed unanswered connections exhausted pairing limits: %+v", gaps)
	}
	foundHealthy := false
	for _, r := range records {
		if r.URL == "/healthy" {
			foundHealthy = true
			if r.Status != 200 || r.Incomplete {
				t.Fatalf("healthy transaction failed to pair after 2200 closed unanswered connections: %+v", r)
			}
		}
	}
	if !foundHealthy {
		t.Fatal("healthy transaction missing")
	}
}

func TestTLSHTTP2AllPortsModeReconstructsRequestAndResponse(t *testing.T) {
	dir := t.TempDir()
	// Empty capture_ports represents all-ports mode (capturesAllPorts() == true).
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"capture_mode":"raw","capture_ports":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tls"), 0700); err != nil {
		t.Fatal(err)
	}
	var clientWire, serverWire bytes.Buffer
	clientWire.WriteString(h2Preface)
	cf := http2.NewFramer(&clientWire, nil)
	if err := cf.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var reqHPACK bytes.Buffer
	enc := hpack.NewEncoder(&reqHPACK)
	for _, hf := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.test"},
		{Name: ":path", Value: "/h2-all-ports"},
	} {
		if err := enc.WriteField(hf); err != nil {
			t.Fatal(err)
		}
	}
	if err := cf.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: reqHPACK.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		t.Fatal(err)
	}

	sf := http2.NewFramer(&serverWire, nil)
	if err := sf.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var respHPACK bytes.Buffer
	respEnc := hpack.NewEncoder(&respHPACK)
	for _, hf := range []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "text/plain"},
	} {
		if err := respEnc.WriteField(hf); err != nil {
			t.Fatal(err)
		}
	}
	if err := sf.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: respHPACK.Bytes(), EndHeaders: true, EndStream: false}); err != nil {
		t.Fatal(err)
	}
	if err := sf.WriteData(1, true, []byte("pong")); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	events := []map[string]any{
		{"version": 1, "type": "source", "source": "src1", "backend": "ecapture", "time": now, "target": map[string]any{"id": "100:1", "pid": 100, "service": "nginx"}},
		{"version": 1, "type": "data", "source": "src1", "backend": "ecapture", "time": now, "connection": "c1", "direction": "read", "local": "127.0.0.1:8443", "client": "192.0.2.1:50000", "data": clientWire.Bytes()},
		{"version": 1, "type": "data", "source": "src1", "backend": "ecapture", "time": now.Add(time.Millisecond), "connection": "c1", "direction": "write", "local": "127.0.0.1:8443", "client": "192.0.2.1:50000", "data": serverWire.Bytes()},
	}
	var lines bytes.Buffer
	for _, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		lines.Write(raw)
		lines.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "tls", "stream.jsonl"), lines.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open(index.Driver, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	stats, err := Build(context.Background(), dir, db, Options{RequestLimit: 1 << 20, ResponseLimit: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if stats.GapCounts["http2/http2_missing_preface/connections"] != 0 || stats.GapCounts["http2/http2_missing_settings/connections"] != 0 {
		t.Fatalf("unexpected HTTP/2 direction-inversion gaps in all-ports mode: %+v", stats.GapCounts)
	}
	rows, err := db.Query("SELECT " + storedRecord + " FROM requests")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []Transaction
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var tr Transaction
		if err := json.Unmarshal(raw, &tr); err != nil {
			t.Fatal(err)
		}
		got = append(got, tr)
	}
	if len(got) != 1 || got[0].URL != "/h2-all-ports" || got[0].Status != 200 || !bytes.Contains(got[0].Response, []byte("pong")) {
		t.Fatalf("HTTP/2 all-ports TLS reconstruction failed: %+v", got)
	}
}
