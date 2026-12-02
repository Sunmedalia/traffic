package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
)

func TestTUIStoreSlotReusesSingleConnectionAndReopensOnRevisionChange(t *testing.T) {
	writer := tuiTestStore(t)
	now := time.Now().UTC()
	putTUITransaction(t, writer, Transaction{ID: "t1", Time: now, Client: "192.0.2.1:1000", Method: "GET", Host: "demo", URL: "/one"})

	state := probeTUIStoreState(writer.dir)
	initial, err := openStoreSingle(writer.dir)
	if err != nil {
		t.Fatal(err)
	}
	slot := newTUIStoreSlot(writer.dir, initial, state)
	defer slot.close()

	s1, rel1, err := slot.acquire()
	if err != nil {
		t.Fatal(err)
	}
	rel1()
	s2, rel2, err := slot.acquire()
	if err != nil {
		t.Fatal(err)
	}
	rel2()
	if s1 != initial || s2 != initial || slot.opens != 0 {
		t.Fatalf("expected initial store reuse with 0 reopens, got opens=%d same1=%v same2=%v", slot.opens, s1 == initial, s2 == initial)
	}

	// Live WAL write without local analysis must stay on the same reader and still see the new row.
	putTUITransaction(t, writer, Transaction{ID: "t2", Time: now.Add(time.Second), Client: "192.0.2.2:1001", Method: "GET", Host: "demo", URL: "/two"})
	s3, rel3, err := slot.acquire()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := loadTUISnapshot(context.Background(), s3, tuiFilter{}, false, 0, "", nil)
	rel3()
	if err != nil {
		t.Fatal(err)
	}
	if s3 != initial || slot.opens != 0 || snap.Count != 2 {
		t.Fatalf("live WAL write should reuse single reader and see 2 rows: opens=%d same=%v count=%d", slot.opens, s3 == initial, snap.Count)
	}

	// Publishing a local analysis database must trigger a reopen to attach it.
	if err := os.WriteFile(filepath.Join(writer.dir, "status.json"), []byte(`{"state":"stopped","transactions":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	rs, err := rulesFromYAML(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := analyzeSessionRules(context.Background(), writer.dir, "", rs, time.Minute, 20); err != nil {
		t.Fatal(err)
	}
	s4, rel4, err := slot.acquire()
	if err != nil {
		t.Fatal(err)
	}
	rel4()
	if s4 == initial || s4.analysis == nil || slot.opens != 1 {
		t.Fatalf("expected reopen with attached analysis after publish: opens=%d analysis=%v", slot.opens, s4.analysis != nil)
	}

	// Subsequent acquires on unchanged analyzed session reuse the new reader.
	s5, rel5, err := slot.acquire()
	if err != nil {
		t.Fatal(err)
	}
	rel5()
	if s5 != s4 || slot.opens != 1 {
		t.Fatalf("expected reuse of analyzed store: opens=%d same=%v", slot.opens, s5 == s4)
	}

	// Closing the slot rejects further acquires cleanly.
	slot.close()
	if _, _, err := slot.acquire(); err == nil {
		t.Fatal("expected error after slot.close()")
	}
}

func TestTUILoadSkipsListQueryOnNonListTabs(t *testing.T) {
	writer := tuiTestStore(t)
	now := time.Now().UTC()
	putTUITransaction(t, writer, Transaction{
		ID: "r1", Time: now, Client: "192.0.2.1:1000", Method: "GET", Host: "demo", URL: "/a",
		Alerts: []Alert{{Rule: "SQLI-001", Severity: "high"}},
	})
	if err := os.WriteFile(filepath.Join(writer.dir, "status.json"), []byte(`{"state":"running","transactions":1,"alerts":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	b := &sessionBrowser{ctx: context.Background(), refresh: time.Second, width: 120, height: 30}
	if err := b.openSession(writer.dir); err != nil {
		t.Fatal(err)
	}
	defer b.closeSession()
	m := b.child

	// Overview tab: non-list load must skip querying list rows.
	m.tab = tabOverview
	m.snapshot.Rows = []tuiRow{{ID: "sentinel"}}
	cmd := m.load()
	msg := cmd().(tuiLoaded)
	if msg.Err != nil || !msg.Snapshot.ListSkipped || len(msg.Snapshot.Rows) != 0 {
		t.Fatalf("overview load should skip list query: err=%v skipped=%v rows=%d", msg.Err, msg.Snapshot.ListSkipped, len(msg.Snapshot.Rows))
	}
	m.Update(msg)
	if len(m.snapshot.Rows) != 1 || m.snapshot.Rows[0].ID != "sentinel" {
		t.Fatalf("skipped list load clobbered cached rows: %+v", m.snapshot.Rows)
	}

	// Health tab: non-list load skips list query and refreshes stats.
	m.tab = tabHealth
	cmd = m.load()
	msg = cmd().(tuiLoaded)
	if msg.Err != nil || !msg.Snapshot.ListSkipped {
		t.Fatalf("health load should skip list query: err=%v skipped=%v", msg.Err, msg.Snapshot.ListSkipped)
	}
	m.Update(msg)

	// Alerts aggregate view: non-list load skips list query and still loads summary.
	m.tab, m.alertView = tabAlerts, viewRules
	cmd = m.load()
	msg = cmd().(tuiLoaded)
	if msg.Err != nil || !msg.Snapshot.ListSkipped || msg.Summary == nil {
		t.Fatalf("agg view load should skip list query while loading summary: err=%v skipped=%v summary=%v", msg.Err, msg.Snapshot.ListSkipped, msg.Summary != nil)
	}
	m.Update(msg)

	// Switching back to Requests tab runs the list query and loads real rows.
	cmd = m.switchTab(tabRequests)
	msg = cmd().(tuiLoaded)
	if msg.Err != nil || msg.Snapshot.ListSkipped || len(msg.Snapshot.Rows) != 1 || msg.Snapshot.Rows[0].ID != "r1" {
		t.Fatalf("requests tab should run list query: err=%v skipped=%v rows=%+v", msg.Err, msg.Snapshot.ListSkipped, msg.Snapshot.Rows)
	}
	m.Update(msg)

	if m.reader.opens != 0 {
		t.Fatalf("expected single reused reader across all tab loads, got %d reopens", m.reader.opens)
	}
}

func TestTUIOverviewAndTimelineFinishedSessionCache(t *testing.T) {
	writer := tuiTestStore(t)
	now := time.Now().UTC()
	putTUITransaction(t, writer, Transaction{ID: "r1", Time: now, Client: "192.0.2.1:1000", Method: "GET", Host: "demo", URL: "/a"})
	statusPath := filepath.Join(writer.dir, "status.json")
	if err := os.WriteFile(statusPath, []byte(`{"state":"stopped","transactions":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := openStoreSingle(writer.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.db.Close()

	o1, err := loadTUIOverview(context.Background(), reader)
	if err != nil {
		t.Fatal(err)
	}
	o2, err := loadTUIOverview(context.Background(), reader)
	if err != nil {
		t.Fatal(err)
	}
	if o1 != o2 {
		t.Fatal("expected finished-session overview cache hit")
	}

	tl1, err := loadTUITimeline(context.Background(), reader, tuiFilter{}, false)
	if err != nil {
		t.Fatal(err)
	}
	tl2, err := loadTUITimeline(context.Background(), reader, tuiFilter{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if tl1 != tl2 {
		t.Fatal("expected finished-session timeline cache hit")
	}

	// Updating status.json changes summaryRevision and invalidates both caches.
	if err := os.WriteFile(statusPath, []byte(`{"state":"complete","transactions":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	o3, err := loadTUIOverview(context.Background(), reader)
	if err != nil {
		t.Fatal(err)
	}
	tl3, err := loadTUITimeline(context.Background(), reader, tuiFilter{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if o3 == o1 || tl3 == tl1 {
		t.Fatal("expected overview and timeline caches to invalidate on revision change")
	}

	// Running sessions must bypass finished-session caches.
	if err := os.WriteFile(statusPath, []byte(`{"state":"running","transactions":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	o4, err := loadTUIOverview(context.Background(), reader)
	if err != nil {
		t.Fatal(err)
	}
	o5, err := loadTUIOverview(context.Background(), reader)
	if err != nil {
		t.Fatal(err)
	}
	if o4 == o5 {
		t.Fatal("running session should not reuse finished-session overview cache")
	}
}

func TestSessionBrowserUsesDiscoveryCache(t *testing.T) {
	writer := tuiTestStore(t)
	putTUITransaction(t, writer, Transaction{ID: "r1", Time: time.Now().UTC(), Method: "GET", URL: "/"})
	b := &sessionBrowser{ctx: context.Background(), roots: []string{writer.dir}, refresh: time.Second, width: 100, height: 30}
	defer b.closeSession()

	msg1 := b.scan()().(sessionsFound)
	b.Update(msg1)
	if b.discovery == nil || len(msg1.Entries) != 1 || msg1.Entries[0].Problem != "" {
		t.Fatalf("first browser scan failed: discovery=%v entries=%+v", b.discovery != nil, msg1.Entries)
	}

	// Inject a sentinel into the cached entry for the unchanged revision to prove
	// the second scan serves from discoveryCache without reopening SQLite.
	b.discovery.mu.Lock()
	entry, ok := b.discovery.entries[writer.dir]
	if !ok {
		b.discovery.mu.Unlock()
		t.Fatalf("expected discoveryCache entry for %s", writer.dir)
	}
	entry.analysisPresent = true
	entry.alerts = 4242
	b.discovery.entries[writer.dir] = entry
	b.discovery.mu.Unlock()

	msg2 := b.scan()().(sessionsFound)
	b.Update(msg2)
	if len(msg2.Entries) != 1 || msg2.Entries[0].Stats.Alerts != 4242 {
		t.Fatalf("second browser scan did not reuse discoveryCache: %+v", msg2.Entries)
	}
}

func TestTUIDecoderProbeAlignmentCacheAndPreviewCap(t *testing.T) {
	// 1. UTF-8 safe prefix trimming never splits a multi-byte rune.
	rawUTF8 := []byte("abc中文def")
	trimmed := trimUTF8Prefix(rawUTF8, 5) // byte 5 is inside '中' (bytes 3..5)
	if string(trimmed) != "abc" || !utf8.Valid(trimmed) {
		t.Fatalf("trimUTF8Prefix split rune: %q", string(trimmed))
	}

	// 2. 4 KiB aligned probe handles >4 KiB Base64 (with newlines), Hex (\x boundary), and URL.
	largeB64 := []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("hello world "), 600)))
	// Insert periodic newlines so whitespace stripping + 4-byte alignment are exercised.
	var wrappedB64 bytes.Buffer
	for i := 0; i < len(largeB64); i += 76 {
		end := min(len(largeB64), i+76)
		wrappedB64.Write(largeB64[i:end])
		wrappedB64.WriteByte('\n')
	}
	var b64Kind, hexKind, urlKind, jwtKind tuiDecodeKind
	for _, k := range tuiDecoders {
		switch k.key {
		case "base64":
			b64Kind = k
		case "hex":
			hexKind = k
		case "url":
			urlKind = k
		case "jwt":
			jwtKind = k
		}
	}
	if !b64Kind.applies(wrappedB64.Bytes()) {
		t.Fatal("base64 applies() failed on >4 KiB wrapped Base64")
	}
	// Construct >4 KiB \xHH input where index 4095 lands exactly on a backslash.
	largeHex := append([]byte("   "), bytes.Repeat([]byte(`\x42`), 1200)...)
	if largeHex[tuiDecodeProbe-1] != '\\' {
		t.Fatalf("expected backslash at probe boundary, got %q", largeHex[tuiDecodeProbe-1])
	}
	if !hexKind.applies(largeHex) {
		t.Fatal("hex applies() failed on >4 KiB escaped hex")
	}
	largeURL := append([]byte("a%20b"), bytes.Repeat([]byte("x"), 8192)...)
	if !urlKind.applies(largeURL) {
		t.Fatal("url applies() failed on >4 KiB percent-encoded string")
	}
	jwtHead := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice","roles":"` + strings.Repeat("admin,", 900) + `"}`))
	largeJWT := []byte(jwtHead + "." + jwtPayload + ".sig123456")
	if len(largeJWT) <= tuiDecodeProbe || !jwtKind.applies(largeJWT) {
		t.Fatalf("jwt applies() failed on >4 KiB JWT (len=%d)", len(largeJWT))
	}
	badLargeJWT := []byte(jwtHead + "." + jwtPayload + ".sig.extra")
	if jwtKind.applies(badLargeJWT) {
		t.Fatal("jwt applies() falsely matched 4-segment token")
	}
	largePlain := bytes.Repeat([]byte("plain text! "), 1000)
	if b64Kind.applies(largePlain) || hexKind.applies(largePlain) || urlKind.applies(largePlain) || jwtKind.applies(largePlain) {
		t.Fatal("applies() falsely matched plain text")
	}

	// 3. Picker navigation reuses cached applies results (appliesRuns == 1).
	m := &tuiModel{
		width: 100, height: 30, details: true, detailID: "d1", detailTab: detailDecoder,
		snapshot: tuiSnapshot{Detail: &Transaction{ID: "d1", URL: "/?q=a%20b"}},
	}
	m.resize()
	d := m.currentDecoder()
	m.updateDecoderKey("enter")
	runsAfterOpen := d.appliesRuns
	if runsAfterOpen != 1 {
		t.Fatalf("expected 1 probe pass on picker open, got %d", runsAfterOpen)
	}
	for _, k := range []string{"down", "down", "up", "tab"} {
		m.updateDecoderModal(tuiKey(k))
	}
	if d.appliesRuns != 1 {
		t.Fatalf("picker navigation re-ran applies probes: got %d runs", d.appliesRuns)
	}
	// Applying a step invalidates cache and runs once on next open.
	m.applyDecoder(urlKind)
	m.updateDecoderKey("enter")
	if d.appliesRuns != 2 {
		t.Fatalf("expected cache invalidation after step change, got %d runs", d.appliesRuns)
	}

	// 4. Plain-text preview is capped at 256 KiB while d.last() keeps full data.
	big := bytes.Repeat([]byte("中"), 120_000) // 360,000 bytes > 256 KiB
	d.picking = false
	d.pushStep("big", big)
	d.hex = false
	out := m.decoderContent()
	if !strings.Contains(out, "仅显示前 256 KiB") {
		t.Fatalf("expected 256 KiB preview truncation notice in decoderContent()")
	}
	if len(out) >= len(big) {
		t.Fatalf("decoderContent() was not capped: got %d bytes for %d byte payload", len(out), len(big))
	}
	if len(d.last()) != len(big) {
		t.Fatalf("d.last() must keep full payload for copy: got %d want %d", len(d.last()), len(big))
	}
}

func TestTUIViewCachesZonesParamGroupsAndTimelineColumns(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	tl := &sessionTimeline{
		Total:       3,
		Granularity: 60,
		Buckets: []webBucket{
			{Time: now.Add(-2 * time.Minute).Format(time.RFC3339), Requests: 1},
			{Time: now.Add(-1 * time.Minute).Format(time.RFC3339), Requests: 1, Alerts: 1},
			{Time: now.Format(time.RFC3339), Requests: 1},
		},
	}
	detail1 := &Transaction{
		ID:      "r1",
		URL:     "/search?a=1&b=2",
		Request: []byte("POST /search?a=1&b=2 HTTP/1.1\r\nHost: demo\r\nCookie: sid=abc\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nx=10"),
	}
	m := &tuiModel{
		store: &Store{dir: t.TempDir()},
		width: 120, height: 30, tab: tabRequests, alertView: viewList,
		snapshot: tuiSnapshot{
			Rows:   []tuiRow{{ID: "r1", Time: now.Format(indexTimeFormat), Method: "POST", Host: "demo", URL: detail1.URL}},
			Count:  1,
			Detail: detail1,
		},
		timeline:    tl,
		timelineKey: fmt.Sprintf("%d %#v", tabRequests, tuiFilter{}),
	}
	m.ensureCache()

	// paramGroups cache hit + invalidation on Detail change.
	g1 := m.paramGroups()
	g2 := m.paramGroups()
	if len(g1) != 3 || len(g2) != 3 || m.cache.paramsBuilds != 1 {
		t.Fatalf("expected 1 paramGroups build across 2 calls, got builds=%d groups=%d", m.cache.paramsBuilds, len(g1))
	}
	m.snapshot.Detail = &Transaction{ID: "r2", URL: "/other?k=v"}
	g3 := m.paramGroups()
	if len(g3) != 1 || m.cache.paramsBuilds != 2 {
		t.Fatalf("expected paramGroups cache invalidation on detail change, got builds=%d groups=%d", m.cache.paramsBuilds, len(g3))
	}

	// timelineColumns cache hit + invalidation on width change.
	c1 := m.timelineColumns(tl, 80)
	c2 := m.timelineColumns(tl, 80)
	if len(c1) == 0 || len(c1) != len(c2) || m.cache.timelineBuilds != 1 {
		t.Fatalf("expected 1 timelineColumns build across 2 calls, got builds=%d", m.cache.timelineBuilds)
	}
	_ = m.timelineColumns(tl, 40)
	if m.cache.timelineBuilds != 2 {
		t.Fatalf("expected timelineColumns rebuild on width change, got builds=%d", m.cache.timelineBuilds)
	}

	// View() populates zone cache so subsequent zones()/hitAt() do 0 extra renders.
	_ = m.View()
	_ = m.zones()
	_ = m.hitAt(2, 1)
	if m.cache.zoneBuilds != 0 {
		t.Fatalf("expected zones()/hitAt() after View() to hit cache, got zoneBuilds=%d", m.cache.zoneBuilds)
	}

	// Changing state invalidates zone cache and rebuilds once.
	m.flash = "changed"
	_ = m.zones()
	_ = m.zones()
	if m.cache.zoneBuilds != 1 {
		t.Fatalf("expected exactly 1 zone rebuild after state change, got zoneBuilds=%d", m.cache.zoneBuilds)
	}
	// Health level transitions (e.g. QueueDropped > 0) also invalidate zone cache.
	m.flash = ""
	_ = m.zones()
	buildsBeforeHealth := m.cache.zoneBuilds
	m.snapshot.Stats.QueueDropped = 1
	_ = m.zones()
	if m.cache.zoneBuilds != buildsBeforeHealth+1 {
		t.Fatalf("expected zone rebuild when healthLevel changed: before=%d after=%d", buildsBeforeHealth, m.cache.zoneBuilds)
	}

	// Timeline drag caches column geometry so motion events do not rebuild zones.
	var tlZone tuiHitZone
	for _, z := range m.zones() {
		if strings.HasPrefix(z.id, "tl:") {
			tlZone = z
			break
		}
	}
	if tlZone.id == "" {
		t.Fatal("expected timeline zone in requests list")
	}
	buildsBeforeDrag := m.cache.zoneBuilds
	m.Update(tea.MouseClickMsg{X: tlZone.x0, Y: tlZone.y, Button: tea.MouseLeft})
	for dx := 0; dx < 5; dx++ {
		m.Update(tea.MouseMotionMsg{X: tlZone.x0 + dx, Y: tlZone.y})
	}
	if m.cache.zoneBuilds != buildsBeforeDrag {
		t.Fatalf("timeline drag motion rebuilt zones %d times", m.cache.zoneBuilds-buildsBeforeDrag)
	}
}

func TestWebInvalidSIDDoesNotClearDiscoveryCache(t *testing.T) {
	writer := tuiTestStore(t)
	putTUITransaction(t, writer, Transaction{ID: "r1", Time: time.Now().UTC(), Method: "GET", URL: "/"})
	web := newWebServer([]string{writer.dir}, "secret-token-1234", time.Second)
	defer web.close()
	server := httptest.NewServer(web.handler())
	defer server.Close()

	// Warm discoveryCache via /api/sessions.
	if status, body, _ := webGet(t, server, web.token, "/api/sessions"); status != http.StatusOK {
		t.Fatalf("initial /api/sessions failed: %d %s", status, body)
	}
	// Inject a sentinel alert count into the cached entry to detect cache wipes.
	web.discovery.mu.Lock()
	entry, ok := web.discovery.entries[writer.dir]
	if !ok {
		web.discovery.mu.Unlock()
		t.Fatalf("expected discoveryCache entry for %s", writer.dir)
	}
	entry.analysisPresent = true
	entry.alerts = 7777
	web.discovery.entries[writer.dir] = entry
	web.discovery.mu.Unlock()

	// Request with an unknown sid must return 404 WITHOUT clearing discoveryCache.
	if status, _, _ := webGet(t, server, web.token, "/api/sessions/deadbeef00000000/requests"); status != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown sid, got %d", status)
	}
	status, body, _ := webGet(t, server, web.token, "/api/sessions")
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"alerts":7777`)) {
		t.Fatalf("invalid sid cleared discoveryCache: status=%d body=%s", status, body)
	}
}

func TestWebHandleDetailCapsOversizedPreview(t *testing.T) {
	writer := tuiTestStore(t)
	if err := os.WriteFile(filepath.Join(writer.dir, "status.json"), []byte(`{"state":"stopped","transactions":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(writer.dir, "capture.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(writer.dir, "manifest.json"), []byte(`{"name":"big-preview"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Build a >256 KiB UTF-8 request and >256 KiB gzipped response.
	reqBody := bytes.Repeat([]byte("测"), 100_000) // 300,000 bytes
	rawReq := append([]byte("POST /upload HTTP/1.1\r\nHost: demo\r\n\r\n"), reqBody...)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(bytes.Repeat([]byte("resp-line-"), 40_000)) // 400,000 bytes decompressed
	_ = gz.Close()
	rawResp := append([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"), bytes.Repeat([]byte("A"), 300_000)...)
	rawRespGzip := append([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"), gzBuf.Bytes()...)

	now := time.Now().UTC()
	putTUITransaction(t, writer, Transaction{ID: "big-raw", Time: now, Method: "POST", Host: "demo", URL: "/upload", Status: 200, Request: rawReq, Response: rawResp})
	putTUITransaction(t, writer, Transaction{ID: "big-gz", Time: now.Add(time.Second), Method: "GET", Host: "demo", URL: "/gz", Status: 200, Request: []byte("GET /gz HTTP/1.1\r\n\r\n"), Response: rawRespGzip})

	web := newWebServer([]string{writer.dir}, "secret-token-1234", time.Second)
	defer web.close()
	server := httptest.NewServer(web.handler())
	defer server.Close()
	sid := webSessionID(writer.dir)

	// 1. Oversized raw request & response are capped at 256 KiB with truncation flags and clean UTF-8 boundary.
	status, body, _ := webGet(t, server, web.token, "/api/sessions/"+sid+"/requests/big-raw")
	if status != http.StatusOK {
		t.Fatalf("detail big-raw failed: %d %s", status, body)
	}
	var detail struct {
		RequestText              string `json:"request_text"`
		ResponseText             string `json:"response_text"`
		RequestPreviewTruncated  bool   `json:"request_preview_truncated"`
		RequestBytes             int    `json:"request_bytes"`
		ResponsePreviewTruncated bool   `json:"response_preview_truncated"`
		ResponseBytes            int    `json:"response_bytes"`
	}
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if !detail.RequestPreviewTruncated || detail.RequestBytes != len(rawReq) || len(detail.RequestText) > webDetailPreviewBytes {
		t.Fatalf("request preview not capped properly: trunc=%v bytes=%d/%d len=%d", detail.RequestPreviewTruncated, detail.RequestBytes, len(rawReq), len(detail.RequestText))
	}
	if strings.ContainsRune(detail.RequestText, utf8.RuneError) {
		t.Fatal("request preview split a valid UTF-8 rune at truncation boundary")
	}
	if !detail.ResponsePreviewTruncated || detail.ResponseBytes != len(rawResp) || len(detail.ResponseText) > webDetailPreviewBytes {
		t.Fatalf("response preview not capped properly: trunc=%v bytes=%d/%d len=%d", detail.ResponsePreviewTruncated, detail.ResponseBytes, len(rawResp), len(detail.ResponseText))
	}

	// 2. Oversized decoded gzip body is capped at 256 KiB.
	status, body, _ = webGet(t, server, web.token, "/api/sessions/"+sid+"/requests/big-gz")
	if status != http.StatusOK {
		t.Fatalf("detail big-gz failed: %d %s", status, body)
	}
	var gzDetail struct {
		ResponseDecodedBody string `json:"response_decoded_body"`
		ResponseDecodedView string `json:"response_decoded_view"`
	}
	if err := json.Unmarshal(body, &gzDetail); err != nil {
		t.Fatal(err)
	}
	if len(gzDetail.ResponseDecodedBody) != webDetailPreviewBytes || !strings.HasSuffix(gzDetail.ResponseDecodedView, "-truncated") {
		t.Fatalf("decoded response body not capped at 256 KiB: len=%d view=%q", len(gzDetail.ResponseDecodedBody), gzDetail.ResponseDecodedView)
	}

	// 3. Export still contains the full untruncated request payload.
	status, zipBody, _ := webGet(t, server, web.token, "/api/sessions/"+sid+"/requests/big-raw/export")
	if status != http.StatusOK {
		t.Fatalf("export failed: %d %s", status, zipBody)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBody), int64(len(zipBody)))
	if err != nil {
		t.Fatal(err)
	}
	foundFull := false
	for _, f := range zr.File {
		if f.Name == "request.http" && int(f.UncompressedSize64) == len(rawReq) {
			foundFull = true
		}
	}
	if !foundFull {
		t.Fatal("export did not retain full request.http payload")
	}
}

func TestWebAnalysisStatusSlimsHistoryReports(t *testing.T) {
	writer := tuiTestStore(t)
	putTUITransaction(t, writer, Transaction{ID: "r1", Time: time.Now().UTC(), Method: "GET", URL: "/ok"})
	web := newWebServer([]string{writer.dir}, "secret-token-1234", time.Second)
	defer web.close()

	rs, err := rulesFromYAML(nil)
	if err != nil {
		t.Fatal(err)
	}
	fullReport := &analysisReport{
		EngineVersion:     analysisEngineVersion,
		Completed:         time.Now().UTC(),
		Transactions:      123,
		Alerts:            4,
		RulesSHA256:       "deadbeef",
		Rules:             rs,
		IntegrityWarnings: []string{"large warning"},
		Reconstruction:    &Stats{Packets: 999},
	}
	job := &webAnalysisJob{
		ID:        "job-1",
		SessionID: webSessionID(writer.dir),
		State:     "succeeded",
		Started:   time.Now().UTC(),
		Finished:  time.Now().UTC(),
		Report:    fullReport,
	}
	web.jobMu.Lock()
	web.job = job
	web.jobHistory = []*webAnalysisJob{job}
	web.jobMu.Unlock()

	server := httptest.NewServer(web.handler())
	defer server.Close()
	status, body, _ := webGet(t, server, web.token, "/api/analysis")
	if status != http.StatusOK {
		t.Fatalf("/api/analysis failed: %d %s", status, body)
	}
	if bytes.Contains(body, []byte(`"rules":`)) || bytes.Contains(body, []byte(`"reconstruction":`)) || bytes.Contains(body, []byte(`"integrity_warnings":`)) {
		t.Fatalf("/api/analysis leaked heavy report fields: %s", body)
	}
	var resp struct {
		Job     webAnalysisJob   `json:"job"`
		History []webAnalysisJob `json:"history"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Job.Report == nil || resp.Job.Report.RuleCount != len(rs) || resp.Job.Report.Transactions != 123 || resp.Job.Report.Alerts != 4 {
		t.Fatalf("slimmed job report lost summary fields: %+v", resp.Job.Report)
	}
	if len(resp.History) != 1 || resp.History[0].Report == nil || resp.History[0].Report.RuleCount != len(rs) {
		t.Fatalf("slimmed history report lost rule_count: %+v", resp.History)
	}
}

func TestTUIModelCloseDefersOwnedDBUntilInFlightLoadReleases(t *testing.T) {
	writer := tuiTestStore(t)
	putTUITransaction(t, writer, Transaction{ID: "r1", Time: time.Now().UTC(), Method: "GET", URL: "/ok"})
	state := probeTUIStoreState(writer.dir)
	initial, err := openStoreSingle(writer.dir)
	if err != nil {
		t.Fatal(err)
	}
	m := &tuiModel{
		store:  initial,
		reader: newTUIStoreSlot(writer.dir, initial, state),
	}

	leased, release, err := m.reader.acquire()
	if err != nil {
		t.Fatal(err)
	}
	if leased != initial {
		t.Fatalf("expected initial store lease")
	}

	// Closing the model while a background load holds a lease must not close the
	// owned DB prematurely underneath the in-flight query.
	m.close()
	var count int
	if err := leased.db.QueryRow("SELECT count(*) FROM entries").Scan(&count); err != nil || count != 1 {
		t.Fatalf("owned DB closed prematurely during in-flight lease: count=%d err=%v", count, err)
	}
	release()
	if err := leased.db.QueryRow("SELECT count(*) FROM entries").Scan(&count); err == nil {
		t.Fatal("owned DB was not closed after final in-flight lease released")
	}
}
