package replay

import (
	"bufio"
	"bytes"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"

	"github.com/Sunmedalia/traffic/internal/session"
)

// Frames waits for complete HTTP bodies before passing hook fragments to the parser.
type Frames struct {
	mu              sync.Mutex
	buffers         map[string][]byte
	contexts        map[string]frameContext
	buffered        int
	touched         map[string]uint64
	clock           uint64
	evicted         []evictedFrame
	http2           map[string]bool
	http2Dir        map[string]int8
	drains          map[string]int64
	lengths         map[string]frameLength
	byteLimit       int
	connectionLimit int
	// messageLimit bounds one buffered message; zero uses the default body limits.
	messageLimit int
}

func (f *Frames) messageCap() int {
	if f.messageLimit > 0 {
		return f.messageLimit
	}
	return (*Store)(nil).frameLimit()
}

func (f *Frames) feed(key string, payload []byte, head ...bool) ([][]byte, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	if f.buffers == nil {
		f.buffers = map[string][]byte{}
	}
	if f.touched == nil {
		f.touched = map[string]uint64{}
	}
	_, known := f.touched[key]
	if !known && payload[0] == '[' {
		return nil, false
	}
	f.clock++
	f.touched[key] = f.clock
	budget := f.byteLimit
	if budget == 0 {
		budget = 32 << 20
	}
	countLimit := f.connectionLimit
	if countLimit == 0 {
		countLimit = 4000
	}
	if len(payload) > budget {
		f.evicted = append(f.evicted, evictedFrame{key: key, data: f.buffers[key], meta: f.contexts[key]})
		f.remove(key)
		delete(f.http2, key)
		delete(f.http2Dir, key)
		return nil, true
	}
	for !known && len(f.touched) > countLimit {
		oldest := ""
		var stamp uint64 = ^uint64(0)
		for candidate, value := range f.touched {
			if value < stamp {
				oldest, stamp = candidate, value
			}
		}
		f.evicted = append(f.evicted, evictedFrame{key: oldest, data: f.buffers[oldest], meta: f.contexts[oldest]})
		f.remove(oldest)
		delete(f.http2, oldest)
		delete(f.http2Dir, oldest)
	}
	if f.http2[key] {
		return [][]byte{payload}, false
	}
	if remaining, ok := f.drains[key]; ok {
		consumed := min(int64(len(payload)), remaining)
		remaining -= consumed
		if remaining > 0 {
			f.drains[key] = remaining
			return nil, false
		}
		prefix := f.buffers[key]
		if bytes.HasPrefix(prefix, []byte("HTTP/")) && len(head) > 0 {
			head = head[1:]
		}
		f.remove(key)
		rest, gap := f.feed(key, payload[int(consumed):], head...)
		return append([][]byte{prefix}, rest...), gap
	}
	for f.buffered+len(payload) > budget && len(f.buffers) > 0 {
		oldest := ""
		var stamp uint64 = ^uint64(0)
		for candidate := range f.buffers {
			if f.touched[candidate] < stamp {
				oldest, stamp = candidate, f.touched[candidate]
			}
		}
		f.evicted = append(f.evicted, evictedFrame{key: oldest, data: f.buffers[oldest], meta: f.contexts[oldest]})
		f.remove(oldest)
	}
	old := f.buffers[key]
	if len(old) == 0 && len(payload) > 0 && payload[0] == '[' {
		delete(f.touched, key)
		return nil, false
	}
	b := append(old, payload...)
	if f.http2 == nil {
		f.http2 = map[string]bool{}
	}
	if f.http2[key] {
		return [][]byte{b}, false
	}
	if len(b) < len(h2Preface) && bytes.HasPrefix([]byte(h2Preface), b) {
		f.set(key, b)
		return nil, false
	}
	if bytes.HasPrefix(b, []byte(h2Preface)) || (len(b) >= 9 && b[0] == 0 && b[3] <= 9) {
		isPreface := bytes.HasPrefix(b, []byte(h2Preface))
		f.remove(key)
		// Only the sniffing buffer is finished. Keep the direction in
		// the capacity index for as long as its protocol marker survives.
		f.touched[key] = f.clock
		f.http2[key] = true
		if isPreface {
			if f.http2Dir == nil {
				f.http2Dir = map[string]int8{}
			}
			f.http2Dir[key] = 1
			if peer := oppositeTLSFrameKey(key); peer != "" {
				f.http2Dir[peer] = -1
			}
		}
		return [][]byte{b}, false
	}
	headerEnd := bytes.Index(b, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		headerEnd = bytes.Index(b, []byte("\n\n"))
	}
	if headerEnd > 32768 || (headerEnd < 0 && len(b) > 32768) {
		f.remove(key)
		return nil, true
	}
	if len(b) > f.messageCap() {
		cap := f.messageCap()
		if expected, ok := f.lengths[key]; ok && expected.bytes > int64(cap) {
			prefix := bytes.Clone(b[:cap])
			if int64(len(b)) < expected.bytes {
				if f.drains == nil {
					f.drains = map[string]int64{}
				}
				f.drains[key] = expected.bytes - int64(len(b))
				delete(f.lengths, key)
				f.set(key, prefix)
				return nil, false
			}
			end := int(expected.bytes)
			if expected.advanceResponse && len(head) > 0 {
				head = head[1:]
			}
			f.remove(key)
			rest, gap := f.feed(key, b[end:], head...)
			return append([][]byte{prefix}, rest...), gap
		}
		headerEnd := bytes.Index(b, []byte("\r\n\r\n"))
		contentLength := int64(-1)
		if headerEnd >= 0 {
			if bytes.HasPrefix(b, []byte("HTTP/")) {
				br, release := borrowHTTPReader(bytes.NewReader(b[:headerEnd+4]), min(32768, headerEnd+4))
				if response, err := http.ReadResponse(br, nil); err == nil {
					contentLength = response.ContentLength
					if len(head) > 0 && head[0] {
						contentLength = 0
					}
				}
				release()
			} else {
				if request, _, err := session.ParseRequest(b[:headerEnd+4]); err == nil {
					contentLength = request.ContentLength
				}
			}
		}
		if headerEnd >= 0 && contentLength > int64(cap-headerEnd-4) {
			received := int64(len(b) - headerEnd - 4)
			prefix := append([]byte(nil), b[:cap]...)
			if received < contentLength {
				if f.drains == nil {
					f.drains = map[string]int64{}
				}
				f.drains[key] = contentLength - received
				f.set(key, prefix)
				return nil, false
			}
			end := headerEnd + 4 + int(contentLength)
			f.remove(key)
			rest, gap := f.feed(key, b[end:], head...)
			return append([][]byte{prefix}, rest...), gap
		}
		if contentLength < 0 || headerEnd < 0 {
			f.remove(key)
			return [][]byte{b[:cap]}, true
		}
	}
	var frames [][]byte
	responseIndex := 0
	for len(b) > 0 {
		if !bytes.Contains(b, []byte("\r\n\r\n")) && !bytes.Contains(b, []byte("\n\n")) {
			break
		}
		expected, known := f.lengths[key]
		if !known {
			end, separator := bytes.Index(b, []byte("\r\n\r\n")), 4
			if end < 0 {
				end, separator = bytes.Index(b, []byte("\n\n")), 2
			}
			isHead := len(head) > responseIndex && head[responseIndex]
			expected, known = knownHTTPFrameLength(b[:end+separator], isHead)
			if known {
				if f.lengths == nil {
					f.lengths = map[string]frameLength{}
				}
				f.lengths[key] = expected
			}
		}
		if known {
			cap := f.messageCap()
			if expected.bytes > int64(cap) {
				if len(b) < cap {
					break
				}
				prefix := bytes.Clone(b[:cap])
				delete(f.lengths, key)
				if int64(len(b)) < expected.bytes {
					if f.drains == nil {
						f.drains = map[string]int64{}
					}
					f.drains[key] = expected.bytes - int64(len(b))
					f.set(key, prefix)
					return frames, false
				}
				frames = append(frames, prefix)
				b = b[int(expected.bytes):]
				if expected.advanceResponse {
					responseIndex++
				}
				continue
			}
			if int64(len(b)) < expected.bytes {
				break
			}
			used := int(expected.bytes)
			if used <= 0 {
				f.remove(key)
				return frames, true
			}
			if used == len(b) {
				frames = append(frames, b)
				b = nil
			} else {
				frames = append(frames, bytes.Clone(b[:used]))
				b = b[used:]
			}
			delete(f.lengths, key)
			if expected.advanceResponse {
				responseIndex++
			}
			continue
		}
		reader := bytes.NewReader(b)
		// Size the reader to hold a whole header block so a request that
		// net/http rejects can still be framed leniently.
		var br *bufio.Reader
		var releaseReader func()
		if len(b) <= 32768 {
			br, releaseReader = borrowHTTPReader(reader, max(len(b), 4096))
		} else {
			br = bufio.NewReaderSize(reader, 32768+4)
			releaseReader = func() {}
		}
		var body io.ReadCloser
		var err error
		advanceResponse := false
		if bytes.HasPrefix(b, []byte("HTTP/")) {
			var r *http.Response
			var request *http.Request
			if len(head) > responseIndex && head[responseIndex] {
				request = &http.Request{Method: "HEAD"}
			}
			r, err = http.ReadResponse(br, request)
			if err == nil {
				body = r.Body
				advanceResponse = r.StatusCode >= 200 || r.StatusCode == 101
			}
		} else {
			var r *http.Request
			r, _, err = session.ReadRequest(br)
			if err == nil {
				body = r.Body
			}
		}
		if err != nil {
			releaseReader()
			if strings.Contains(err.Error(), "EOF") {
				break
			}
			f.remove(key)
			return frames, true
		}
		_, err = io.Copy(io.Discard, body)
		body.Close()
		buffered := br.Buffered()
		releaseReader()
		if err != nil {
			break
		}
		used := len(b) - reader.Len() - buffered
		if used <= 0 {
			break
		}
		if advanceResponse {
			responseIndex++
		}
		frames = append(frames, append([]byte(nil), b[:used]...))
		b = b[used:]
	}
	if len(b) == 0 {
		f.remove(key)
	} else {
		// Compact sliced residual tails so buffered bytes stay proportional to backing capacity.
		if cap(b) > max(4096, 4*len(b)) {
			b = bytes.Clone(b)
		}
		f.set(key, b)
	}
	return frames, false
}

// remove/set keep byte accounting constant-time. Call with f.mu held outside tests.
type evictedFrame struct {
	key  string
	data []byte
	meta frameContext
}

func oppositeTLSFrameKey(key string) string {
	switch {
	case strings.HasSuffix(key, "read"):
		return strings.TrimSuffix(key, "read") + "write"
	case strings.HasSuffix(key, "write"):
		return strings.TrimSuffix(key, "write") + "read"
	default:
		return ""
	}
}

func (f *Frames) remove(key string) {
	f.buffered -= len(f.buffers[key])
	delete(f.buffers, key)
	delete(f.touched, key)
	delete(f.contexts, key)
	delete(f.drains, key)
	delete(f.lengths, key)
}
func (f *Frames) set(key string, b []byte) {
	f.buffered += len(b) - len(f.buffers[key])
	f.buffers[key] = b
}

// For fixed-length messages only headers need parsing while a fragmented body
// accumulates. Chunked and close-delimited messages retain the standard parser
// fallback, including all existing recovery/truncation limits.
type frameLength struct {
	bytes           int64
	advanceResponse bool
}

func knownHTTPFrameLength(header []byte, head bool) (frameLength, bool) {
	reader, release := borrowHTTPReader(bytes.NewReader(header), min(32768, len(header)))
	defer release()
	length := int64(-1)
	advance := false
	if bytes.HasPrefix(header, []byte("HTTP/")) {
		var request *http.Request
		if head {
			request = &http.Request{Method: "HEAD"}
		}
		response, err := http.ReadResponse(reader, request)
		if err != nil || len(response.TransferEncoding) > 0 {
			return frameLength{}, false
		}
		length = response.ContentLength
		if head || response.StatusCode < 200 || response.StatusCode == 204 || response.StatusCode == 304 {
			length = 0
		}
		advance = response.StatusCode >= 200 || response.StatusCode == 101
	} else {
		request, _, err := session.ReadRequest(reader)
		if err != nil || len(request.TransferEncoding) > 0 {
			return frameLength{}, false
		}
		length = request.ContentLength
	}
	if length < 0 || length > math.MaxInt64-int64(len(header)) {
		return frameLength{}, false
	}
	return frameLength{int64(len(header)) + length, advance}, true
}
