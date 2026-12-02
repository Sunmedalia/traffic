package session

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
)

func compressGzip(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressZlib(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressRawFlate(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodedBodyLargeMalformedHeadersAndEncodings(t *testing.T) {
	payload := []byte("<?php\neval($_POST['x']);")
	padding := strings.Repeat("X-Pad: "+strings.Repeat("a", 100)+"\r\n", 50) // >5 KiB headers

	// Malformed escape (%zz) + >4 KiB headers must still use lenient ParseRequest and decompress gzip.
	gz := compressGzip(t, payload)
	malformedLarge := fmt.Sprintf(
		"POST /upload?a=%%zz HTTP/1.1\r\nHost: target\r\n%sContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n",
		padding, len(gz),
	)
	decoded, view := DecodedBody(append([]byte(malformedLarge), gz...), 1<<20)
	if decoded != string(payload) || view != "gzip-body" {
		t.Fatalf("large malformed gzip request failed: view=%q decoded=%q", view, decoded)
	}

	// x-gzip and multi-value "identity, gzip" headers must decompress.
	for _, enc := range []string{"x-gzip", "identity, gzip", "gzip, identity"} {
		raw := fmt.Sprintf("POST /x HTTP/1.1\r\nHost: t\r\nContent-Encoding: %s\r\nContent-Length: %d\r\n\r\n", enc, len(gz))
		got, gotView := DecodedBody(append([]byte(raw), gz...), 1<<20)
		if got != string(payload) || gotView != "gzip-body" {
			t.Fatalf("Content-Encoding %q failed: view=%q got=%q", enc, gotView, got)
		}
	}

	// Both zlib-wrapped deflate and raw RFC 1951 deflate must decompress.
	for name, body := range map[string][]byte{
		"zlib":      compressZlib(t, payload),
		"raw-flate": compressRawFlate(t, payload),
	} {
		raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: %d\r\n\r\n", len(body))
		got, gotView := DecodedBody(append([]byte(raw), body...), 1<<20)
		if got != string(payload) || gotView != "deflate-body" {
			t.Fatalf("deflate (%s) failed: view=%q got=%q", name, gotView, got)
		}
	}
}
