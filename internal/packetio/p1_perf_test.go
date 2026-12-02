package packetio

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestGzipDecompressionLimit(t *testing.T) {
	oldLimit := maxCompressedCaptureBytes
	maxCompressedCaptureBytes = 512
	defer func() { maxCompressedCaptureBytes = oldLimit }()

	var raw bytes.Buffer
	if err := WriteHeader(&raw, 65535, uint32(layers.LinkTypeEthernet)); err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriterNanos(&raw)
	payload := bytes.Repeat([]byte{0x41}, 1024)
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now().UTC(), CaptureLength: len(payload), Length: len(payload)}, payload); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(raw.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := NewReader(bytes.NewReader(gz.Bytes()))
	if err == nil {
		_, _, err = r.ReadPacketData()
	}
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected decompression limit error, got %v", err)
	}
}

func TestPCAPNGConsecutiveNonPacketBlockLimit(t *testing.T) {
	var buf bytes.Buffer
	// Minimal Section Header Block (28 bytes, little endian)
	var shb [28]byte
	binary.LittleEndian.PutUint32(shb[0:4], sectionHeader)
	binary.LittleEndian.PutUint32(shb[4:8], 28)
	copy(shb[8:12], []byte{0x4d, 0x3c, 0x2b, 0x1a})
	binary.LittleEndian.PutUint16(shb[12:14], 1) // major
	binary.LittleEndian.PutUint16(shb[14:16], 0) // minor
	binary.LittleEndian.PutUint64(shb[16:24], ^uint64(0))
	binary.LittleEndian.PutUint32(shb[24:28], 28)
	buf.Write(shb[:])

	// Append > maxConsecutiveNonPacketBlocks empty unknown blocks (12 bytes each).
	var unknown [12]byte
	binary.LittleEndian.PutUint32(unknown[0:4], 0x00000005) // Interface Statistics / non-packet
	binary.LittleEndian.PutUint32(unknown[4:8], 12)
	binary.LittleEndian.PutUint32(unknown[8:12], 12)
	for i := 0; i <= maxConsecutiveNonPacketBlocks+2; i++ {
		buf.Write(unknown[:])
	}

	r, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}
	_, _, err = r.ReadPacketData()
	if err == nil || !strings.Contains(err.Error(), "consecutive non-packet blocks") {
		t.Fatalf("expected consecutive non-packet block error, got %v", err)
	}
}

func TestZeroCopyReadPacketDataMatchesOwned(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHeader(&buf, 65535, uint32(layers.LinkTypeEthernet)); err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriterNanos(&buf)
	now := time.Now().UTC().Truncate(time.Microsecond)
	want := [][]byte{[]byte("packet-one-0001"), []byte("packet-two-0002")}
	for i, p := range want {
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: now.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(p), Length: len(p)}, p); err != nil {
			t.Fatal(err)
		}
	}
	r, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	for i, expected := range want {
		got, _, err := r.ZeroCopyReadPacketData()
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if !bytes.Equal(got, expected) {
			t.Fatalf("packet %d = %q, want %q", i, got, expected)
		}
	}
	if _, _, err := r.ZeroCopyReadPacketData(); err != io.EOF {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}
