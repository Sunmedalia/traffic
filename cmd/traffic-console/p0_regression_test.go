package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sunmedalia/traffic/internal/index"
)

func TestWebRulesHEADDoesNotDelete(t *testing.T) {
	rulesDir := t.TempDir()
	yamlBody := "- id: CUSTOM-HEAD-1\n  version: 1\n  severity: medium\n  field: url\n  pattern: /head-check\n"
	rulePath := filepath.Join(rulesDir, "custom.yaml")
	if err := os.WriteFile(rulePath, []byte(yamlBody), 0600); err != nil {
		t.Fatal(err)
	}
	w := newWebServer([]string{t.TempDir()}, "0123456789abcdef0123456789abcdef", time.Second)
	var err error
	w.ruleLibrary, err = openRuleLibrary(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	h := w.handler()

	// Fetch current revision first.
	getReq := httptest.NewRequest(http.MethodGet, "/api/rules/custom.yaml", nil)
	getReq.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcdef")
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != 200 {
		t.Fatalf("GET rule status %d: %s", getRec.Code, getRec.Body.String())
	}
	var got struct {
		Revision string `json:"revision"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil || got.Revision == "" {
		t.Fatalf("missing revision: %s %v", getRec.Body.String(), err)
	}

	// Send HEAD with a body containing the matching revision; must return 200 and NEVER delete the file.
	headBody, _ := json.Marshal(map[string]string{"revision": got.Revision})
	headReq := httptest.NewRequest(http.MethodHead, "/api/rules/custom.yaml", bytes.NewReader(headBody))
	headReq.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcdef")
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, headReq)
	if headRec.Code != 200 {
		t.Fatalf("HEAD rule status %d: %s", headRec.Code, headRec.Body.String())
	}
	if _, err := os.Stat(rulePath); err != nil {
		t.Fatalf("HEAD request deleted rule file: %v", err)
	}
}

type lockProbeResponseWriter struct {
	*httptest.ResponseRecorder
	onWrite func()
}

func (l *lockProbeResponseWriter) Write(p []byte) (int, error) {
	if l.onWrite != nil {
		l.onWrite()
	}
	return l.ResponseRecorder.Write(p)
}

func TestWebAnalysisStatusDoesNotHoldJobMuAcrossNetworkWrite(t *testing.T) {
	w := newWebServer([]string{t.TempDir()}, "0123456789abcdef0123456789abcdef", time.Second)
	defer w.close()
	w.job = &webAnalysisJob{ID: "job1", State: "running", Started: time.Now().UTC()}
	w.jobHistory = []*webAnalysisJob{w.job}
	w.jobCancel = func() {}

	h := w.handler()
	checkUnlocked := func(req *http.Request) {
		t.Helper()
		req.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcdef")
		called := false
		probe := &lockProbeResponseWriter{
			ResponseRecorder: httptest.NewRecorder(),
			onWrite: func() {
				called = true
				if !w.jobMu.TryLock() {
					t.Error("w.jobMu was held while writing HTTP response")
					return
				}
				w.jobMu.Unlock()
			},
		}
		h.ServeHTTP(probe, req)
		if !called {
			t.Fatalf("handler wrote no response body (status=%d)", probe.Code)
		}
	}
	checkUnlocked(httptest.NewRequest(http.MethodGet, "/api/analysis", nil))
	checkUnlocked(httptest.NewRequest(http.MethodDelete, "/api/analysis", strings.NewReader(`{"id":"job1"}`)))
}

func TestRulePrefilterNestedStarsBoundedTime(t *testing.T) {
	// Previously 30+ nested groups with x* caused O(2^30) exponential explosion.
	pattern := strings.Repeat("(", 35) + "needle" + strings.Repeat("x*)", 35)
	rs := []Rule{{ID: "NESTED-STAR", Version: 1, Severity: "high", Field: "request", Pattern: pattern}}
	start := time.Now()
	if err := compileRules(rs); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("nested-star prefilter compilation took too long: %s", elapsed)
	}
	if matchView(rs[0], "hello needlexxx world", "request") == nil {
		t.Fatal("compiled nested-star rule failed to match valid input")
	}
}

func TestExportRejectsSymlinkAuxiliaryFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix")
	}
	dir := t.TempDir()
	// Create minimal v1 session with one record and capture.lock.
	if err := os.WriteFile(filepath.Join(dir, "capture.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := openStoreForTestWithRecord(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()

	secret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secret, []byte(`{"leaked":"host-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "status.json")); err != nil {
		t.Fatal(err)
	}
	var rec Transaction
	var raw []byte
	if err := s.db.QueryRow("SELECT data FROM records LIMIT 1").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	outZip := filepath.Join(t.TempDir(), "evidence.zip")
	if err := exportEvidenceContext(context.Background(), s, rec, raw, outZip); err == nil {
		t.Fatal("export accepted symlinked status.json and leaked host file")
	}
}

func openStoreForTestWithRecord(t *testing.T, dir string) (*Store, error) {
	t.Helper()
	db, err := index.OpenDB(dir, true)
	if err != nil {
		return nil, err
	}
	rec := Transaction{
		ID:      "tx-sym-1",
		Time:    time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		Source:  "pcap:lo",
		Method:  "GET",
		Host:    "example.test",
		URL:     "/test",
		Client:  "192.0.2.1:1234",
		Status:  200,
		Request: []byte("GET /test HTTP/1.1\r\nHost: example.test\r\n\r\n"),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`INSERT INTO requests(id,time,client,alert,data) VALUES(?,?,?,?,?)`, rec.ID, rec.Time.Format(indexTimeFormat), rec.Client, 0, raw); err != nil {
		db.Close()
		return nil, err
	}
	db.Close()
	return openStore(dir)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebhookOfflineSendDrainsAbove128AndBlocksSpecialRanges(t *testing.T) {
	for _, blocked := range []string{
		"::127.0.0.1",
		"::169.254.169.254",
		"::ffff:0:127.0.0.1",
		"::ffff:0:0:127.0.0.1",
		"2002:7f00:1::1",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"fec0::1",
		"100::1",
		"2001:db8::1",
		"198.18.0.1",
		"192.0.2.1",
		"240.0.0.1",
	} {
		if err := checkWebhookIP(netip.MustParseAddr(blocked), true, false); err == nil {
			t.Fatalf("special-purpose / tunneling IP %s must be blocked", blocked)
		}
	}

	var delivered atomic.Int64
	report := &deliveryReport{}
	webhook := newAlertWebhookContext(context.Background(), report, "https://hooks.example.test/alerts", "")
	webhook.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		delivered.Add(1)
		return &http.Response{StatusCode: 204, Body: http.NoBody, Header: make(http.Header)}, nil
	})
	defer webhook.close()

	const total = 200
	for i := 0; i < total; i++ {
		if err := webhook.send(context.Background(), []byte(fmt.Sprintf(`{"id":"a-%d"}`, i))); err != nil {
			t.Fatalf("send %d failed: %v", i, err)
		}
	}
	if err := webhook.drain(context.Background()); err != nil {
		t.Fatalf("drain failed: %v", err)
	}
	if delivered.Load() != total || report.stats.AlertDelivered != total || report.stats.AlertDeliveryDropped != 0 || report.stats.AlertDeliveryFailed != 0 {
		t.Fatalf("delivered=%d stats=%+v", delivered.Load(), report.stats)
	}
}

func TestDetectionLargeMalformedHeadersAndRuleEvasions(t *testing.T) {
	rs := append([]Rule(nil), builtinRules...)
	rs = append(rs, Rule{ID: "CUSTOM-HDR", Version: 1, Severity: "high", Field: "request.header.X-Evil", Pattern: "trigger"})
	if err := compileRules(rs); err != nil {
		t.Fatal(err)
	}

	// 1. Malformed URL escape (%zz) + >5 KiB padded headers + x-gzip multiline PHP webshell body.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("<?php\neval($_POST['x']);"))
	_ = gw.Close()
	pad := strings.Repeat("X-Pad: "+strings.Repeat("a", 100)+"\r\n", 50)
	rawReq := fmt.Sprintf("POST /up?x=%%zz HTTP/1.1\r\nHost: target\r\n%sX-Evil: trigger\r\nContent-Encoding: x-gzip\r\nContent-Length: %d\r\n\r\n", pad, gzBuf.Len())
	tx := Transaction{
		URL:     "/up?x=%zz",
		Request: append([]byte(rawReq), gzBuf.Bytes()...),
	}
	alerts := detectWithRules(tx, rs)
	gotRules := map[string]bool{}
	for _, a := range alerts {
		gotRules[a.Rule] = true
	}
	if !gotRules["CUSTOM-HDR"] {
		t.Fatalf("large malformed request bypassed request.header.* rule: %+v", alerts)
	}
	if !gotRules["WEBSHELL-UPLOAD-001"] {
		t.Fatalf("large malformed x-gzip multiline PHP webshell bypassed WEBSHELL-UPLOAD-001: %+v", alerts)
	}

	// 2. Deflate-encoded request body with SQLi inline comments.
	var flBuf bytes.Buffer
	fw, _ := flate.NewWriter(&flBuf, flate.DefaultCompression)
	_, _ = fw.Write([]byte("q=1+UNION/**/SELECT+password+FROM+users"))
	_ = fw.Close()
	deflateReq := fmt.Sprintf("POST /search HTTP/1.1\r\nHost: target\r\nContent-Encoding: deflate\r\nContent-Length: %d\r\n\r\n", flBuf.Len())
	alerts = detectWithRules(Transaction{URL: "/search", Request: append([]byte(deflateReq), flBuf.Bytes()...)}, rs)
	foundSQLi := false
	for _, a := range alerts {
		if a.Rule == "SQLI-001" {
			foundSQLi = true
		}
	}
	if !foundSQLi {
		t.Fatalf("deflate SQLi inline comment bypassed SQLI-001: %+v", alerts)
	}
}
