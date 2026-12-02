package replay

import (
	"strings"
	"time"

	"github.com/Sunmedalia/traffic/internal/session"
)

func (s *Store) gap(backend, connection, reason, unit string, count uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stats.GapCounts == nil {
		s.stats.GapCounts = map[string]uint64{}
	}
	s.stats.GapCounts[backend+"/"+reason+"/"+unit] += count
	if len(s.gaps) < 10000 {
		s.gaps = append(s.gaps, session.GapEvent{Time: time.Now().UTC(), Backend: backend, Connection: connection, Reason: reason, Unit: unit, Count: count})
	}
}

type pendingInvalidation struct {
	record Transaction
	reason string
}

// invalidate prevents an observed discontinuity from pairing a later response
// with a request from before the discontinuity. Caller must not hold p.mu.
func (p *HTTPProcessor) invalidate(connection, reason string) {
	p.closeHTTP2(connection, reason)
	p.mu.Lock()
	items := p.invalidateLocked(connection, reason, nil)
	p.mu.Unlock()
	p.flushInvalidations(items)
}

func (p *HTTPProcessor) flushInvalidations(items []pendingInvalidation) {
	for _, item := range items {
		record := item.record
		if err := p.s.restorePending(&record); err != nil {
			p.s.fail(err)
			continue
		}
		record.Incomplete = true
		record.IntegrityReasons = append(record.IntegrityReasons, item.reason)
		if err := p.s.save(record); err != nil {
			p.s.fail(err)
		}
	}
}

func (p *HTTPProcessor) invalidateLocked(connection, reason string, dst []pendingInvalidation) []pendingInvalidation {
	for _, record := range p.pending[connection] {
		dst = append(dst, pendingInvalidation{record: record, reason: reason})
	}
	delete(p.pending, connection)
	delete(p.requestMethods, connection)
	p.signalRequestKeyLocked(connection)
	for _, response := range p.responses[connection] {
		p.responseBytes -= int64(len(response.raw))
		p.responseCount--
	}
	delete(p.responses, connection)
	return dst
}

// Once a FIFO entry is lost, a later response cannot safely match any
// subsequent request on the same connection generation. Callers must pass the
// returned slice to flushInvalidations after releasing p.mu.
func (p *HTTPProcessor) loseHTTP1PairingLocked(connection, reason string) []pendingInvalidation {
	if p.http1PairingLossLocked(connection) != "" {
		return nil
	}
	p.s.gap("http1", connection, reason, "connections", 1)
	items := p.invalidateLocked(connection, reason, nil)
	if len(p.pairingLost) >= 8192 {
		const limit = "pairing_state_limit"
		p.s.gap("http1", "", limit, "sessions", 1)
		p.pairingStopped = true
		for key := range p.pending {
			items = p.invalidateLocked(key, limit, items)
		}
		for key := range p.responses {
			items = p.invalidateLocked(key, limit, items)
		}
		clear(p.requestMethods)
		clear(p.pairingLost)
		p.signalAllRequestsLocked()
	} else {
		if p.pairingLost == nil {
			p.pairingLost = make(map[string]string)
		}
		p.pairingLost[connection] = reason
		p.signalRequestKeyLocked(connection)
	}
	return items
}

func (p *HTTPProcessor) http1PairingLossLocked(connection string) string {
	if p.pairingStopped {
		return "pairing_state_limit"
	}
	return p.pairingLost[connection]
}

func (p *HTTPProcessor) forgetHTTP1Pairing(connection string) {
	p.mu.Lock()
	delete(p.pairingLost, connection)
	p.mu.Unlock()
}

func (p *HTTPProcessor) signalRequestKeyLocked(key string) {
	if ch, ok := p.requestWaiters[key]; ok {
		close(ch)
		delete(p.requestWaiters, key)
	}
}

func (p *HTTPProcessor) signalAllRequestsLocked() {
	for key, ch := range p.requestWaiters {
		close(ch)
		delete(p.requestWaiters, key)
	}
}

func (p *HTTPProcessor) finish() {
	p.finishHTTP2()
	p.mu.Lock()
	var items []pendingInvalidation
	for key := range p.pending {
		items = p.invalidateLocked(key, "response_unfinished_at_stop", items)
	}
	for key := range p.responses {
		items = p.invalidateLocked(key, "orphan_response_at_stop", items)
	}
	clear(p.requestMethods)
	clear(p.pairingLost)
	p.pairingStopped = false
	p.signalAllRequestsLocked()
	p.mu.Unlock()
	p.flushInvalidations(items)
}

func (p *HTTPProcessor) invalidatePrefix(prefix, reason string) {
	p.mu.Lock()
	var items []pendingInvalidation
	for key := range p.pending {
		if strings.HasPrefix(key, prefix) {
			items = p.invalidateLocked(key, reason, items)
		}
	}
	for key := range p.responses {
		if strings.HasPrefix(key, prefix) {
			items = p.invalidateLocked(key, reason, items)
		}
	}
	for key := range p.requestMethods {
		if strings.HasPrefix(key, prefix) {
			delete(p.requestMethods, key)
			p.signalRequestKeyLocked(key)
		}
	}
	if reason == "probe_source_ended" {
		for key := range p.pairingLost {
			if strings.HasPrefix(key, prefix) {
				delete(p.pairingLost, key)
			}
		}
	}
	p.mu.Unlock()
	p.flushInvalidations(items)
}

// forPendingConnections enumerates the pairing state that was live when a
// source reported loss. Its callback must not call back into the processor.
func (p *HTTPProcessor) forPendingConnections(prefix string, visit func(string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key := range p.pending {
		if strings.HasPrefix(key, prefix) {
			visit(key)
		}
	}
	for key := range p.responses {
		if strings.HasPrefix(key, prefix) {
			visit(key)
		}
	}
}
