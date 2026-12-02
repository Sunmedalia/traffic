package index

import (
	"database/sql"
	"strings"

	"github.com/mattn/go-sqlite3"
)

// Driver is the SQLite driver every session database is opened with. It is the
// stock driver plus traffic_url_decode, which lets filters match the decoded
// form of a stored URL without rewriting the evidence.
const Driver = "sqlite3_traffic"

// MaxURLDecodeRounds bounds traffic_url_decode so a crafted URL cannot make a
// filter scan arbitrarily expensive.
const MaxURLDecodeRounds = 4

var sqliteDriver = &sqlite3.SQLiteDriver{ConnectHook: func(conn *sqlite3.SQLiteConn) error {
	if err := conn.RegisterFunc("traffic_url_decode", URLDecode, true); err != nil {
		return err
	}
	if err := conn.RegisterFunc("traffic_record_json", RecordJSON, true); err != nil {
		return err
	}
	return conn.RegisterFunc("traffic_record_json_compressed", RecordJSONCompressed, true)
}}

func init() {
	sql.Register(Driver, sqliteDriver)
}

func decodeHexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// DecodePercentOnce applies one pass of query percent-decoding ('+' -> ' ',
// valid %XX -> byte) while keeping malformed escapes verbatim. Returns text
// without allocating when nothing changes.
func DecodePercentOnce(text string) string {
	if strings.IndexAny(text, "%+") < 0 {
		return text
	}
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '+':
			if out.Len() == 0 {
				out.Grow(len(text))
				out.WriteString(text[:i])
			}
			out.WriteByte(' ')
		case '%':
			if i+2 < len(text) {
				hi, ok1 := decodeHexByte(text[i+1])
				lo, ok2 := decodeHexByte(text[i+2])
				if ok1 && ok2 {
					if out.Len() == 0 {
						out.Grow(len(text))
						out.WriteString(text[:i])
					}
					out.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
			if out.Len() > 0 {
				out.WriteByte('%')
			}
		default:
			if out.Len() > 0 {
				out.WriteByte(text[i])
			}
		}
	}
	if out.Len() == 0 {
		return text
	}
	return out.String()
}

// URLDecode applies up to rounds of percent-decoding ('+' becomes a space) and
// stops early once a round changes nothing. Malformed escapes are kept as typed.
func URLDecode(text string, rounds int) string {
	if rounds > MaxURLDecodeRounds {
		rounds = MaxURLDecodeRounds
	}
	for i := 0; i < rounds; i++ {
		next := DecodePercentOnce(text)
		if next == text {
			break
		}
		text = next
	}
	return text
}
