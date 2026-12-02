// Package packetio reads packet evidence without narrowing the on-disk link type.
package packetio

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

const LinuxSLL2 = 276
const maxSnapshot = 16 << 20
const readerBufferSize = 256 << 10

// maxCompressedCaptureBytes bounds decompressed bytes from a gzipped capture
// file to prevent decompression-bomb exhaustion during import or replay.
var maxCompressedCaptureBytes int64 = 8 << 30

type limitedDecompressor struct {
	r         io.Reader
	remaining int64
	limit     int64
}

func (l *limitedDecompressor) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("compressed capture exceeds %d byte limit", l.limit)
		}
		return 0, err
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

type Reader struct {
	Link uint32
	Snap uint32
	ng   *ngReader
	pcap *pcapgo.Reader
}

func NewReader(input io.Reader) (*Reader, error) {
	buffer := bufio.NewReaderSize(input, readerBufferSize)
	prefix, err := buffer.Peek(2)
	if err != nil {
		return nil, fmt.Errorf("capture header: %w", err)
	}
	if prefix[0] == 0x1f && prefix[1] == 0x8b {
		compressed, err := gzip.NewReader(buffer)
		if err != nil {
			return nil, fmt.Errorf("compressed capture header: %w", err)
		}
		limit := maxCompressedCaptureBytes
		var decompressed io.Reader = compressed
		if limit > 0 {
			decompressed = &limitedDecompressor{r: compressed, remaining: limit, limit: limit}
		}
		buffer = bufio.NewReaderSize(decompressed, readerBufferSize)
	}
	magic, err := buffer.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("capture header: %w", err)
	}
	var reader Reader
	switch {
	case bytes.Equal(magic, []byte{10, 13, 13, 10}):
		ng, err := newNGReader(buffer)
		if err != nil {
			return nil, err
		}
		return &Reader{ng: ng}, nil
	default:
		header, err := buffer.Peek(24)
		if err != nil {
			return nil, fmt.Errorf("PCAP header: %w", err)
		}
		var order binary.ByteOrder = binary.LittleEndian
		if header[0] == 0xa1 {
			order = binary.BigEndian
		}
		link := order.Uint32(header[20:24]) & 0xffff
		pcap, err := pcapgo.NewReader(buffer)
		if err != nil {
			return nil, fmt.Errorf("PCAP header: %w", err)
		}
		reader = Reader{Link: link, Snap: pcap.Snaplen(), pcap: pcap}
	}
	if err = validateFormat(reader.Link, reader.Snap); err != nil {
		return nil, err
	}
	return &reader, nil
}

func validateFormat(link, snap uint32) error {
	if snap == 0 || snap > maxSnapshot {
		return fmt.Errorf("unsupported capture snapshot length %d", snap)
	}
	if link != LinuxSLL2 && (link > 255 || layers.LinkTypeMetadata[link].Name == "UnknownLinkType") {
		return fmt.Errorf("unsupported capture link type %d", link)
	}
	return nil
}

func (r *Reader) IsPCAPNG() bool { return r.ng != nil }

func (r *Reader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if r.ng != nil {
		data, info, iface, err := r.ng.readPacket(true)
		if err == nil {
			r.Link, r.Snap = iface.link, iface.snap
		}
		return data, info, err
	}
	data, info, err := r.pcap.ReadPacketData()
	if err == io.EOF && info.CaptureLength > 0 {
		err = io.ErrUnexpectedEOF
	}
	return data, info, err
}

// ZeroCopyReadPacketData returns the next packet backed by the reader's
// internal scratch buffer. The returned slice is valid only until the next read.
func (r *Reader) ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if r.ng != nil {
		data, info, iface, err := r.ng.readPacket(false)
		if err == nil {
			r.Link, r.Snap = iface.link, iface.snap
		}
		return data, info, err
	}
	data, info, err := r.pcap.ZeroCopyReadPacketData()
	if err == io.EOF && info.CaptureLength > 0 {
		err = io.ErrUnexpectedEOF
	}
	return data, info, err
}

func Decode(data []byte, link uint32) gopacket.Packet {
	var decoder gopacket.Decoder = layers.LinkType(link)
	if link == LinuxSLL2 {
		decoder = gopacket.DecodeFunc(func(data []byte, builder gopacket.PacketBuilder) error {
			if len(data) < 20 {
				return fmt.Errorf("short Linux SLL2 header")
			}
			return layers.EthernetType(binary.BigEndian.Uint16(data[:2])).Decode(data[20:], builder)
		})
	}
	return gopacket.NewPacket(data, decoder, gopacket.NoCopy)
}

// WriteHeader preserves the full on-disk link type. pcapgo's packet writer
// accepts a uint8 LinkType only when it writes the file header.
func WriteHeader(w io.Writer, snap, link uint32) error {
	var header bytes.Buffer
	if err := pcapgo.NewWriterNanos(&header).WriteFileHeader(snap, layers.LinkType(link)); err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(header.Bytes()[20:24], link)
	_, err := w.Write(header.Bytes())
	return err
}
