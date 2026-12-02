package session

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
)

func SafeText(b []byte) string { return strings.ToValidUTF8(string(b), "\uFFFD") }

// parseContentEncodings extracts non-identity Content-Encoding tokens in wire order.
func parseContentEncodings(headers http.Header) []string {
	var out []string
	for _, line := range headers.Values("Content-Encoding") {
		for _, part := range strings.Split(line, ",") {
			token := strings.ToLower(strings.TrimSpace(part))
			if token == "" || token == "identity" {
				continue
			}
			out = append(out, token)
		}
	}
	return out
}

// DecodeContentEncoding decompresses gzip, x-gzip, or deflate (zlib or raw RFC 1951)
// HTTP bodies up to limit bytes, ignoring identity tokens in multi-value headers.
func DecodeContentEncoding(body io.Reader, headers http.Header, limit int) ([]byte, string, bool) {
	if limit <= 0 {
		return nil, "", false
	}
	encodings := parseContentEncodings(headers)
	if len(encodings) == 0 || len(encodings) > 3 {
		return nil, "", false
	}
	// Decode outermost-to-innermost (right-to-left per RFC 9110 §8.4).
	current := body
	var closers []io.Closer
	defer func() {
		for i := len(closers) - 1; i >= 0; i-- {
			_ = closers[i].Close()
		}
	}()
	baseView := "gzip-body"
	for i := len(encodings) - 1; i >= 0; i-- {
		enc := encodings[i]
		switch enc {
		case "gzip", "x-gzip":
			gr, err := gzip.NewReader(current)
			if err != nil {
				return nil, "", false
			}
			closers = append(closers, gr)
			current = gr
			if i == len(encodings)-1 {
				baseView = "gzip-body"
			}
		case "deflate":
			var hdr [2]byte
			n, _ := io.ReadFull(current, hdr[:])
			if n == 0 {
				return nil, "", false
			}
			// Try RFC 1950 zlib stream first; fall back to raw RFC 1951 deflate.
			zr, err := zlib.NewReader(io.MultiReader(bytes.NewReader(hdr[:n]), current))
			if err == nil {
				closers = append(closers, zr)
				current = zr
			} else {
				fr := flate.NewReader(io.MultiReader(bytes.NewReader(hdr[:n]), current))
				closers = append(closers, fr)
				current = fr
			}
			if i == len(encodings)-1 {
				baseView = "deflate-body"
			}
		default:
			return nil, "", false
		}
	}
	decoded, err := io.ReadAll(io.LimitReader(current, int64(limit)+1))
	view := baseView
	if len(decoded) > limit {
		decoded = decoded[:limit]
		view = baseView + "-truncated"
	} else if err != nil {
		view = baseView + "-incomplete"
	}
	return decoded, view, true
}

func DecodedBody(raw []byte, limit int) (string, string) {
	var body io.ReadCloser
	var headers http.Header
	if bytes.HasPrefix(raw, []byte("HTTP/")) {
		response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
		if err != nil {
			return "", ""
		}
		body, headers = response.Body, response.Header
	} else {
		// Use ParseRequest so malformed/lenient requests with >4 KiB headers
		// still retain headers and decoded compressed bodies.
		request, _, err := ParseRequest(raw)
		if err != nil {
			return "", ""
		}
		body, headers = request.Body, request.Header
	}
	defer body.Close()
	decoded, view, ok := DecodeContentEncoding(body, headers, limit)
	if !ok {
		return "", ""
	}
	return string(decoded), view
}
