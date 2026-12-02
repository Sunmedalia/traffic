package replay

import (
	"container/list"
	"sync"
)

const (
	requestCacheBudget  = 16 << 20
	requestCacheEntries = 4096
)

type requestCacheEntry struct {
	record Transaction
	size   int
}

type spillItem struct {
	record Transaction
	done   chan struct{}
}

// requestCache parks HTTP/1.1 requests that wait for their response, so a
// paired transaction is written to SQLite once instead of once per direction.
// The cache owns each parked record: callers hand over buffers they no longer
// touch and take() transfers ownership back, so neither side copies.
//
// It is bounded by bytes and entries. Evicted or oversized requests are marked
// in spilling while c.mu is held and written to SQLite after both c.mu and
// p.mu are released. A concurrent take() for an in-flight spill waits outside
// c.mu until the spill finishes, then falls back to restoring from SQLite.
type requestCache struct {
	mu       sync.Mutex
	items    map[string]*list.Element
	spilling map[string]chan struct{}
	order    list.List
	bytes    int
	budget   int
	entries  int
}

// requestSize estimates the memory a parked record keeps alive.
func requestSize(t *Transaction) int {
	size := 1024 + len(t.Request) + len(t.Response)
	for _, field := range []string{t.ID, t.Protocol, t.Backend, t.LocalEndpoint, t.Service, t.TargetID, t.Host, t.Source, t.Client, t.PeerClient, t.ClientSource, t.Connection, t.Method, t.URL} {
		size += len(field)
	}
	for _, reason := range t.IntegrityReasons {
		size += 32 + len(reason)
	}
	for _, trailers := range []map[string][]string{t.RequestTrailers, t.ResponseTrailers} {
		for key, values := range trailers {
			size += 128 + len(key)
			for _, value := range values {
				size += 32 + len(value)
			}
		}
	}
	return size
}

func (c *requestCache) limits() (int, int) {
	budget, entries := c.budget, c.entries
	if budget <= 0 {
		budget = requestCacheBudget
	}
	if entries <= 0 {
		entries = requestCacheEntries
	}
	return budget, entries
}

func (c *requestCache) remove(e *list.Element) Transaction {
	entry := e.Value.(requestCacheEntry)
	delete(c.items, entry.record.ID)
	c.bytes -= entry.size
	c.order.Remove(e)
	return entry.record
}

// parkExtract parks t in memory and returns any records that must be spilled
// to SQLite by the caller after releasing locks via completeSpills.
func (c *requestCache) parkExtract(t Transaction) []spillItem {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.items[t.ID]; e != nil {
		c.remove(e)
	}
	budget, entries := c.limits()
	size := requestSize(&t)
	if size > budget {
		if c.spilling == nil {
			c.spilling = make(map[string]chan struct{})
		}
		done := make(chan struct{})
		c.spilling[t.ID] = done
		return []spillItem{{record: t, done: done}}
	}
	var evicted []spillItem
	for c.order.Len() > 0 && (c.bytes+size > budget || c.order.Len() >= entries) {
		rec := c.remove(c.order.Front())
		if c.spilling == nil {
			c.spilling = make(map[string]chan struct{})
		}
		done := make(chan struct{})
		c.spilling[rec.ID] = done
		evicted = append(evicted, spillItem{record: rec, done: done})
	}
	if c.items == nil {
		c.items = make(map[string]*list.Element)
	}
	c.items[t.ID] = c.order.PushBack(requestCacheEntry{t, size})
	c.bytes += size
	return evicted
}

// completeSpills persists extracted spills outside c.mu (and p.mu) and wakes
// any concurrent take() waiting for those IDs.
func (c *requestCache) completeSpills(items []spillItem, spill func(Transaction) error) error {
	var first error
	for _, item := range items {
		if err := spill(item.record); err != nil && first == nil {
			first = err
		}
		c.mu.Lock()
		if c.spilling[item.record.ID] == item.done {
			delete(c.spilling, item.record.ID)
		}
		c.mu.Unlock()
		close(item.done)
	}
	return first
}

// park takes ownership of an unpaired request. spill persists a request that
// leaves the cache unpaired; park returns the first spill error.
func (c *requestCache) park(t Transaction, spill func(Transaction) error) error {
	return c.completeSpills(c.parkExtract(t), spill)
}

// take removes a parked request and returns it with ownership. If the ID is
// currently being spilled to SQLite, take waits outside c.mu for the spill to
// complete before returning false so the caller can restore it from SQLite.
func (c *requestCache) take(id string) (Transaction, bool) {
	for {
		c.mu.Lock()
		if e := c.items[id]; e != nil {
			rec := c.remove(e)
			c.mu.Unlock()
			return rec, true
		}
		wait := c.spilling[id]
		c.mu.Unlock()
		if wait == nil {
			return Transaction{}, false
		}
		<-wait
	}
}

// parkPending keeps an unpaired request in memory until its response arrives
// or finish()/invalidate() persists it. Only eviction writes it earlier.
func (s *Store) parkPending(t Transaction) error {
	return s.requests.park(t, s.save)
}

func (s *Store) parkPendingExtract(t Transaction) []spillItem {
	return s.requests.parkExtract(t)
}

func (s *Store) finishPendingSpills(items []spillItem) error {
	if len(items) == 0 {
		return nil
	}
	return s.requests.completeSpills(items, s.save)
}

// restorePending returns a parked request, or the copy an eviction spilled.
func (s *Store) restorePending(record *Transaction) error {
	if parked, ok := s.requests.take(record.ID); ok {
		*record = parked
		return nil
	}
	return s.restore(record)
}
