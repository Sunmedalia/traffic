package index

import (
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
	"sync"
)

// BlobCodecFlate1 identifies the 1-byte-tagged raw/DEFLATE blob encoding used
// by engine 9 reconstruction databases.
const BlobCodecFlate1 = "flate1"

const (
	blobTagRaw               byte = 0x00
	blobTagFlate             byte = 0x01
	blobCompressMinBytes          = 256
	blobCompressMinSavings        = 16
	maxDecompressedBlobBytes      = 64 << 20
)

var flateWriterPool = sync.Pool{
	New: func() any {
		w, _ := flate.NewWriter(io.Discard, flate.BestSpeed)
		return w
	},
}

var flateReaderPool sync.Pool

// CompressBlob encodes raw using a 1-byte codec tag: 0x00 for raw bytes or
// 0x01 followed by raw DEFLATE when compression saves at least 16 bytes.
// Empty inputs return nil so NULL/empty SQLite columns stay unchanged.
func CompressBlob(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) >= blobCompressMinBytes {
		var buf bytes.Buffer
		buf.Grow(len(raw)/2 + 16)
		buf.WriteByte(blobTagFlate)
		w := flateWriterPool.Get().(*flate.Writer)
		w.Reset(&buf)
		_, writeErr := w.Write(raw)
		closeErr := w.Close()
		w.Reset(io.Discard)
		flateWriterPool.Put(w)
		if writeErr == nil && closeErr == nil && buf.Len()+blobCompressMinSavings < len(raw)+1 {
			return buf.Bytes()
		}
	}
	out := make([]byte, 1+len(raw))
	out[0] = blobTagRaw
	copy(out[1:], raw)
	return out
}

// DecompressBlob decodes a blob produced by CompressBlob.
func DecompressBlob(stored []byte) ([]byte, error) {
	if len(stored) == 0 {
		return nil, nil
	}
	switch stored[0] {
	case blobTagRaw:
		return stored[1:], nil
	case blobTagFlate:
		src := bytes.NewReader(stored[1:])
		var reader io.ReadCloser
		if pooled := flateReaderPool.Get(); pooled != nil {
			reader = pooled.(io.ReadCloser)
			if err := reader.(flate.Resetter).Reset(src, nil); err != nil {
				return nil, err
			}
		} else {
			reader = flate.NewReader(src)
		}
		defer func() {
			_ = reader.Close()
			_ = reader.(flate.Resetter).Reset(bytes.NewReader(nil), nil)
			flateReaderPool.Put(reader)
		}()
		out, err := io.ReadAll(io.LimitReader(reader, maxDecompressedBlobBytes+1))
		if err != nil {
			return nil, fmt.Errorf("decompress blob: %w", err)
		}
		if len(out) > maxDecompressedBlobBytes {
			return nil, errors.New("decompress blob: payload exceeds limit")
		}
		return out, nil
	default:
		return nil, fmt.Errorf("decompress blob: unknown tag 0x%02x", stored[0])
	}
}

// RecordJSONCompressed is the SQLite scalar function counterpart of RecordJSON
// for reconstruction databases storing CompressBlob-encoded bodies.
func RecordJSONCompressed(data, request, response, alerts any) ([]byte, error) {
	req, err := DecompressBlob(sqlBytes(request))
	if err != nil {
		return nil, err
	}
	resp, err := DecompressBlob(sqlBytes(response))
	if err != nil {
		return nil, err
	}
	return RecordJSON(data, req, resp, alerts)
}
