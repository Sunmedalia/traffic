package replay

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"github.com/Sunmedalia/traffic/internal/index"
	"github.com/Sunmedalia/traffic/internal/session"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Transaction = session.Transaction
type Alert = session.Alert
type Stats = session.Stats

const indexTimeFormat = session.IndexTimeFormat

var serial atomic.Uint64

// Default body limits of a store that was not configured by Build.
const (
	defaultRequestLimit  = 256 << 10
	defaultResponseLimit = 64 << 10
)

// buildConfig is the decoder configuration of one reconstruction. It belongs
// to the Store, so concurrent builds with different inputs never share it.
type buildConfig struct {
	requestLimit, responseLimit int
	// capturePorts nil means the default HTTP ports 80 and 443; an empty map
	// (a manifest naming no ports) means every port.
	capturePorts   map[int]bool
	trustedProxies []netip.Prefix
	compressBodies bool
}

type Store struct {
	requests                            requestCache
	indexMu                             sync.Mutex
	indexTx                             *sql.Tx
	indexRead, indexInsert, indexUpdate *sql.Stmt
	indexBatching                       bool
	indexBatchOps, indexBatchBytes      int
	indexOps, indexBytes                int
	db                                  *sql.DB
	dir                                 string
	mu                                  sync.Mutex
	stats                               Stats
	fatal                               error
	cancel                              context.CancelFunc
	localAddresses                      map[string]bool
	gaps                                []session.GapEvent
	config                              buildConfig
}

func (s *Store) requestLimit() int {
	if s == nil || s.config.requestLimit < 1 {
		return defaultRequestLimit
	}
	return s.config.requestLimit
}

func (s *Store) responseLimit() int {
	if s == nil || s.config.responseLimit < 1 {
		return defaultResponseLimit
	}
	return s.config.responseLimit
}

// frameLimit bounds one buffered TLS plaintext message.
func (s *Store) frameLimit() int {
	return max(s.requestLimit(), s.responseLimit()) + (64 << 10)
}

// capturePort reports whether port is a configured service port.
func (s *Store) capturePort(port int) bool {
	if s == nil || s.config.capturePorts == nil {
		return port == 80 || port == 443
	}
	return s.config.capturePorts[port]
}

// capturesAllPorts reports whether packet replay keeps every TCP port.
func (s *Store) capturesAllPorts() bool {
	return s != nil && s.config.capturePorts != nil && len(s.config.capturePorts) == 0
}

func (s *Store) trustedProxies() []netip.Prefix {
	if s == nil {
		return nil
	}
	return s.config.trustedProxies
}

// openStore opens a test store on a v1 index extended to the build layout.
func openStore(dir string, write bool) (*Store, error) {
	db, err := index.OpenDB(dir, write)
	if err != nil {
		return nil, err
	}
	if write {
		if _, err = db.Exec("ALTER TABLE requests ADD COLUMN request_raw BLOB; ALTER TABLE requests ADD COLUMN response_raw BLOB"); err != nil {
			db.Close()
			return nil, err
		}
	}
	return &Store{db: db, dir: dir, localAddresses: map[string]bool{}}, nil
}
func (s *Store) save(t Transaction) error {
	s.prepare(&t)
	if _, err := s.persist(t); err != nil {
		return err
	}
	return nil
}

// prepare normalizes a record before it is stored or parked. It is idempotent:
// a parked request is prepared when it is read and again when it is paired.
func (s *Store) prepare(t *Transaction) {
	if t.PID > 0 {
		// Once a request has a start identity, keep it when its response is
		// restored. Looking up the PID again could reassign old evidence to a
		// different process after PID reuse.
		identity := t.TargetID
		s.mu.Lock()
		for _, selected := range s.stats.Targets {
			if identity == "" || selected.ID != identity || selected.PID != t.PID {
				continue
			}
			t.TargetID = identity
			t.Service = selected.Service
			_, portText, _ := net.SplitHostPort(t.LocalEndpoint)
			port, _ := strconv.Atoi(portText)
			serverLocal := slices.Contains(selected.Ports, port)
			if !serverLocal {
				t.LocalEndpoint = t.Client
				if t.PeerClient != "" {
					t.LocalEndpoint = t.PeerClient
				}
			}
			break
		}
		s.mu.Unlock()

	}
	if t.Backend == "" {
		if t.PID > 0 {
			t.Backend = "openssl"
			if strings.Contains(t.Connection, "tls:java:") {
				t.Backend = "java-agent"
			}
		} else {
			t.Backend = "pcap"
			host, portText, _ := net.SplitHostPort(t.LocalEndpoint)
			port, _ := strconv.Atoi(portText)
			ip := net.ParseIP(host)
			local := ip != nil && (ip.IsLoopback() || s.localAddresses[ip.String()])
			s.mu.Lock()
			for _, target := range s.stats.Targets {
				for _, localPort := range target.Ports {
					if local && localPort == port {
						if t.Service != "" && t.Service != target.Service {
							t.Service = "unknown"
						} else if t.Service == "" {
							t.Service = target.Service
						}
					}
				}
			}
			s.mu.Unlock()
		}
	}
	if strings.HasPrefix(t.Connection, "tls:iis:") {
		t.Backend = "iis-httpapi"
	}
	if strings.HasPrefix(t.Connection, "tls:preload/") {
		t.Backend = "openssl-preload"
	}
	resolveClient(t, s.trustedProxies())
	t.SchemaVersion = 1
	if t.Protocol == "" && t.Method != "" {
		t.Protocol = "HTTP/1.1"
	}
	if t.Truncated && !slices.Contains(t.IntegrityReasons, "body_truncated") {
		t.IntegrityReasons = append(t.IntegrityReasons, "body_truncated")
	}
	if t.Incomplete && !slices.ContainsFunc(t.IntegrityReasons, func(reason string) bool { return !session.IsParseNote(reason) }) {
		t.IntegrityReasons = append(t.IntegrityReasons, "stream_incomplete")
	}
	if t.ID == "" {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d/%s", t.Connection, t.Source, time.Now().UnixNano(), t.URL)))
		t.ID = hex.EncodeToString(h[:12])
	}
	t.Alerts = nil
}
func (s *Store) problem(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.stats.Errors) < 100 {
		s.stats.Errors = append(s.stats.Errors, err.Error())
	}
}

func (s *Store) fail(err error) {
	s.problem(err)
	s.mu.Lock()
	if s.fatal == nil {
		s.fatal = err
	}
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Restore a persisted request when its response arrives, keeping pending queues small.
func (s *Store) restore(record *Transaction) error {
	s.indexMu.Lock()
	defer s.indexMu.Unlock()
	var reader indexExecutor = s.db
	if s.indexTx != nil {
		reader = s.indexTx
	}
	var data, request, response []byte
	if err := s.indexReadRowLocked(reader, record.ID).Scan(&data, &request, &response); err != nil {
		return err
	}
	if s.config.compressBodies {
		var err error
		if request, err = index.DecompressBlob(request); err != nil {
			return err
		}
		if response, err = index.DecompressBlob(response); err != nil {
			return err
		}
	}
	restored, err := decodeStored(data, request, response)
	if err != nil {
		return err
	}
	*record = restored
	return nil
}
