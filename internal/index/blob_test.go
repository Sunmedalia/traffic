package index

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestCompressAndDecompressBlobRoundTrip(t *testing.T) {
	incompressible := make([]byte, 2048)
	if _, err := rand.Read(incompressible); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"nil":            nil,
		"empty":          {},
		"starts-0x00":    {0x00, 0x01, 0x02, 0xff},
		"starts-0x01":    {0x01, 0x00, 'a', 'b'},
		"small-http":     []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
		"compressible":   bytes.Repeat([]byte("GET /api/v1/items?page=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"), 64),
		"binary-zero":    append([]byte{0x00, 'T', 'Z', '1'}, bytes.Repeat([]byte("payload"), 256)...),
		"incompressible": incompressible,
	}
	for name, raw := range cases {
		stored := CompressBlob(raw)
		if len(raw) == 0 {
			if stored != nil {
				t.Fatalf("%s: expected nil stored blob, got %d bytes", name, len(stored))
			}
			continue
		}
		if name == "compressible" && len(stored) >= len(raw)/2 {
			t.Fatalf("compressible payload did not shrink: stored=%d raw=%d", len(stored), len(raw))
		}
		got, err := DecompressBlob(stored)
		if err != nil {
			t.Fatalf("%s: DecompressBlob failed: %v", name, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("%s: round-trip mismatch", name)
		}
	}
}

func TestRecordJSONCompressedMatchesRecordJSON(t *testing.T) {
	meta := []byte(`{"id":"1","method":"POST"}`)
	req := bytes.Repeat([]byte("POST /x HTTP/1.1\r\nHost: t\r\n\r\nhello"), 30)
	resp := []byte("HTTP/1.1 200 OK\r\n\r\n\x00\xff")
	alerts := `[{"rule":"R1","severity":"high"}]`

	want, err := RecordJSON(meta, req, resp, alerts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RecordJSONCompressed(meta, CompressBlob(req), CompressBlob(resp), alerts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("RecordJSONCompressed mismatch:\n got %s\nwant %s", got, want)
	}
	var decoded map[string]any
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
}

func TestDecodePercentOnceZeroAllocAndMalformed(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		rounds   int
	}{
		{"plain/path", "plain/path", 2},
		{"100%_complete%ZZ", "100%_complete%ZZ", 2},
		{"a+b%20c%2Fd", "a b c/d", 1},
		{"%2527%2520or%25201%253D1", "' or 1=1", 2},
		{"bad%2+ok%20%GG", "bad%2 ok %GG", 1},
	} {
		if got := URLDecode(tc.in, tc.rounds); got != tc.want {
			t.Fatalf("URLDecode(%q, %d) = %q, want %q", tc.in, tc.rounds, got, tc.want)
		}
	}
	for _, unchanged := range []string{"/api/v1/items?foo=bar", "discount=100%&note=%ZZ"} {
		if allocs := testing.AllocsPerRun(50, func() { _ = DecodePercentOnce(unchanged) }); allocs != 0 {
			t.Fatalf("DecodePercentOnce(%q) allocated %v times", unchanged, allocs)
		}
	}
}

func TestOpenReaderAppliesReadOnlyPragmas(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenDB(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO requests VALUES('1','2026-01-01T00:00:00Z','127.0.0.1:1',0,'{}')"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	dsn, err := IndexDSN(dir, "ro")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReader(dsn, 0, Statement{SQL: "CREATE TEMP VIEW v AS SELECT id FROM requests"})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if got := reader.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("OpenReader(conns=0) MaxOpenConnections = %d, want 1", got)
	}
	var id string
	if err := reader.QueryRow("SELECT id FROM v").Scan(&id); err != nil || id != "1" {
		t.Fatalf("TEMP VIEW query failed under query_only: id=%q err=%v", id, err)
	}
	if _, err := reader.Exec("CREATE TABLE fail(x INT)"); err == nil {
		t.Fatalf("expected query_only to block write in %s", filepath.Join(dir, "index.sqlite"))
	}
}
