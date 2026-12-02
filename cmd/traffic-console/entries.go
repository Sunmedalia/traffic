package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strings"

	"github.com/Sunmedalia/traffic/internal/index"
)

// Every store exposes two relations to the query layer:
//
//   - entries: one narrow row per transaction carrying the fields lists,
//     filters and summaries need, plus the alert array. It never holds bodies.
//   - records: id, time, client, alert and the full transaction JSON with its
//     alerts merged in. Only single-record reads (detail, export) use it.
//
// Analyses from engine 5 store entries as a table, so filtering no longer
// parses every body-sized JSON record. Engine 9 adds client_host, is_static,
// normalized entry_alerts, optional FTS5 trigram search, and stores
// reconstructed requests in a separate immutable reconstruction-*.sqlite file.
// Older layouts (v1 indexes and engines 4-8) remain readable.
const entriesTable = `CREATE TABLE entries(
 id TEXT PRIMARY KEY,
 time TEXT NOT NULL,
 client TEXT NOT NULL,
 alert INTEGER NOT NULL,
 severity INTEGER NOT NULL,
 rule TEXT NOT NULL,
 alerts TEXT NOT NULL,
 method TEXT NOT NULL,
 host TEXT NOT NULL,
 url TEXT NOT NULL,
 status INTEGER NOT NULL,
 service TEXT NOT NULL,
 incomplete INTEGER NOT NULL,
 truncated INTEGER NOT NULL,
 client_host TEXT NOT NULL DEFAULT '',
 is_static INTEGER NOT NULL DEFAULT 0)`

const entryAlertsTable = `CREATE TABLE entry_alerts(
 entry_id TEXT NOT NULL,
 ord INTEGER NOT NULL,
 time TEXT NOT NULL,
 rule TEXT NOT NULL,
 severity INTEGER NOT NULL,
 client_host TEXT NOT NULL,
 match TEXT NOT NULL)`

// Indexes are built after the bulk insert, which is cheaper than maintaining them per row.
// entries_alert_time covers severity and is declared after entries_time so SQLite's
// planner prefers the compact partial index for alert/severity-filtered queries.
const entriesIndexes = `CREATE INDEX entries_time ON entries(time,id,alert,severity,status);
CREATE INDEX entries_alert_time ON entries(time,id,alert,severity) WHERE alert>0;
CREATE INDEX entries_client_host_time ON entries(client_host,time,id);`

const entryAlertsIndexes = `CREATE INDEX entry_alerts_rule_sev ON entry_alerts(rule,severity,time,entry_id);
CREATE INDEX entry_alerts_entry ON entry_alerts(entry_id,ord);`

// storeCaps records optional engine 9+ schema optimizations available on an
// opened Store so older generations (engines 4-8 and v1 indexes) fall back cleanly.
type storeCaps struct {
	hasEntryExtras bool
	hasEntryAlerts bool
	hasEntriesFTS  bool
	legacyView     bool
}

// recordsSelect merges alerts from an entries or legacy results relation into
// the stored transaction JSON. Both relations carry an alerts array column.
func recordsSelect(requests, alerts string) string {
	return `SELECT r.id,r.time,r.client,
 CASE WHEN a.id IS NULL THEN r.alert WHEN a.alerts='[]' THEN 0 ELSE json_array_length(a.alerts) END AS alert,
 CASE WHEN a.id IS NULL OR (r.alert=0 AND a.alerts='[]') THEN r.data ELSE json_set(CAST(r.data AS TEXT),'$.alerts',json(a.alerts)) END AS data
FROM ` + requests + ` r LEFT JOIN ` + alerts + ` a ON a.id=r.id`
}

// blobRecordsSelect is recordsSelect for engine 7+ reconstructions, whose
// requests keep metadata JSON in data and the bodies in request_raw and
// response_raw (optionally compressed with CompressBlob in engine 9+).
func blobRecordsSelect(requests, alerts string, compressed bool) string {
	fn := "traffic_record_json"
	if compressed {
		fn = "traffic_record_json_compressed"
	}
	return `SELECT r.id,r.time,r.client,
 CASE WHEN a.id IS NULL THEN r.alert WHEN a.alerts='[]' THEN 0 ELSE json_array_length(a.alerts) END AS alert,
 ` + fn + `(r.data,r.request_raw,r.response_raw,a.alerts) AS data
FROM ` + requests + ` r LEFT JOIN ` + alerts + ` a ON a.id=r.id`
}

// storedRecordsView exposes stored_records(id,data): each collected or
// reconstructed record as stored, with its bodies but without analysis alerts.
func storedRecordsView(source string, blob, compressed bool) index.Statement {
	data := "data"
	if blob {
		if compressed {
			data = "traffic_record_json_compressed(data,request_raw,response_raw,NULL)"
		} else {
			data = "traffic_record_json(data,request_raw,response_raw,NULL)"
		}
	}
	return index.Statement{SQL: "CREATE TEMP VIEW stored_records AS SELECT id," + data + " AS data FROM " + source}
}

// analysisLayout is the storage generation of a published analysis.
type analysisLayout int

const (
	// layoutResults: a results table only (engine 4 and earlier).
	layoutResults analysisLayout = iota
	// layoutEntries: the entries table, bodies inside requests.data JSON (engines 5 and 6).
	layoutEntries
	// layoutBlob: entries plus requests with raw BLOB bodies inside analysis-*.sqlite (engines 7 and 8).
	layoutBlob
	// layoutSplit: thin analysis-*.sqlite referencing immutable reconstruction-*.sqlite (engine 9+).
	layoutSplit
)

var staticExtensionSet = func() map[string]bool {
	m := make(map[string]bool, len(staticExtensions))
	for _, ext := range staticExtensions {
		m[ext] = true
	}
	return m
}()

// stripClientPort matches sqlClientHost: strips the port from host:port or
// [ipv6]:port without mangling portless IPv4/IPv6 addresses.
func stripClientPort(client string) string {
	if strings.HasPrefix(client, "[") {
		if idx := strings.Index(client, "]:"); idx > 0 {
			return client[1:idx]
		}
		return client
	}
	if first := strings.IndexByte(client, ':'); first >= 0 && strings.IndexByte(client[first+1:], ':') < 0 {
		return client[:first]
	}
	return client
}

// isStaticURL matches the web "隐藏静态资源" extension check on the URL path.
func isStaticURL(rawURL string) bool {
	path, _, _ := strings.Cut(rawURL, "?")
	dot := strings.LastIndexByte(path, '.')
	if dot < 0 || dot+1 >= len(path) {
		return false
	}
	return staticExtensionSet[strings.ToLower(path[dot+1:])]
}

func sqlStaticPredicate(urlCol string) string {
	path := `lower(CASE WHEN instr(` + urlCol + `,'?')>0 THEN substr(` + urlCol + `,1,instr(` + urlCol + `,'?')-1) ELSE ` + urlCol + ` END)`
	tests := make([]string, 0, len(staticExtensions))
	for _, extension := range staticExtensions {
		tests = append(tests, path+" LIKE '%."+extension+"'")
	}
	return "(" + strings.Join(tests, " OR ") + ")"
}

// legacyEntriesView computes entries from JSON records. results names a legacy
// analysis results table, or is empty when alerts live inside the records.
func legacyEntriesView(results string) string {
	embedded := `COALESCE(json_extract(CAST(r.data AS TEXT),'$.alerts'),'[]')`
	alert, alerts, join := "r.alert", embedded, ""
	if results != "" {
		join = " LEFT JOIN " + results + " a ON a.id=r.id"
		alert = "CASE WHEN a.id IS NULL THEN r.alert ELSE json_array_length(a.alerts) END"
		alerts = "CASE WHEN a.id IS NULL THEN " + embedded + " ELSE a.alerts END"
	}
	urlExpr := `COALESCE(json_extract(b.d,'$.url'),'')`
	clientHostExpr := strings.ReplaceAll(sqlClientHost, "client", "b.client")
	return `CREATE TEMP VIEW entries AS
SELECT b.id,b.time,b.client,b.alert,b.alerts,
 COALESCE((SELECT max(` + sqlSeverityRank + `) FROM json_each(b.alerts) a),0) AS severity,
 COALESCE((SELECT json_extract(a.value,'$.rule') FROM json_each(b.alerts) a ORDER BY ` + sqlSeverityRank + ` DESC,a.key LIMIT 1),'') AS rule,
 COALESCE(json_extract(b.d,'$.method'),'') AS method,
 COALESCE(json_extract(b.d,'$.host'),'') AS host,
 ` + urlExpr + ` AS url,
 COALESCE(json_extract(b.d,'$.status'),0) AS status,
 COALESCE(json_extract(b.d,'$.service'),'') AS service,
 COALESCE(json_extract(b.d,'$.incomplete'),0) AS incomplete,
 COALESCE(json_extract(b.d,'$.truncated'),0) AS truncated,
 ` + clientHostExpr + ` AS client_host,
 CASE WHEN ` + sqlStaticPredicate(urlExpr) + ` THEN 1 ELSE 0 END AS is_static
FROM (SELECT r.id,COALESCE(r.time,'') AS time,COALESCE(r.client,'') AS client,CAST(r.data AS TEXT) AS d,` + alert + ` AS alert,` + alerts + ` AS alerts
 FROM main.requests r` + join + `) b`
}

// legacyViews prepares a connection over a layout without an entries table.
func legacyViews(results string) []index.Statement {
	records := `CREATE TEMP VIEW records AS SELECT id,time,client,alert,data FROM main.requests`
	if results != "" {
		records = `CREATE TEMP VIEW records AS ` + recordsSelect("main.requests", results)
	}
	return []index.Statement{{SQL: legacyEntriesView(results)}, {SQL: records}}
}

// entryAlertsColumn is the position of the alerts JSON in an entryValues row.
const entryAlertsColumn = 6

// entryValues returns the entries row of record, whose alerts are final.
func entryValues(id, at, client string, record Transaction) ([]any, string, error) {
	alerts, err := json.Marshal(record.Alerts)
	if err != nil {
		return nil, "", err
	}
	severity, rule := -1, ""
	for _, alert := range record.Alerts {
		if rank := severityRank(alert.Severity); rank > severity {
			severity, rule = rank, alert.Rule
		}
	}
	clientHost := stripClientPort(client)
	isStatic := 0
	if isStaticURL(record.URL) {
		isStatic = 1
	}
	return []any{id, at, client, len(record.Alerts), max(severity, 0), rule, string(alerts),
		record.Method, record.Host, record.URL, record.Status, record.Service, record.Incomplete, record.Truncated,
		clientHost, isStatic}, clientHost, nil
}

func sqliteHasFTS5(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) bool {
	var enabled int
	return q.QueryRowContext(ctx, "SELECT sqlite_compileoption_used('ENABLE_FTS5')").Scan(&enabled) == nil && enabled == 1
}

// inspectAnalysis reads a published generation's metadata, storage layout and capabilities.
// A stale or unreadable generation is an error.
func inspectAnalysis(dir, path string) (*analysisReport, analysisLayout, storeCaps, error) {
	db, err := sql.Open(index.Driver, analysisURL(path, "ro"))
	if err != nil {
		return nil, layoutResults, storeCaps{}, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	report, layout, caps, err := readAnalysisSchema(context.Background(), db, "main")
	if err != nil {
		return nil, layoutResults, storeCaps{}, err
	}
	signature, err := sourceSignature(dir)
	if err != nil {
		return nil, layoutResults, storeCaps{}, err
	}
	if signature != report.Source {
		return nil, layoutResults, storeCaps{}, os.ErrInvalid
	}
	return report, layout, caps, nil
}

// readAnalysisSchema reads the metadata, layout and optional query capabilities
// of the analysis database attached as schema on q.
func readAnalysisSchema(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, schema string) (*analysisReport, analysisLayout, storeCaps, error) {
	var raw []byte
	var report analysisReport
	if err := q.QueryRowContext(ctx, "SELECT data FROM "+schema+".metadata WHERE id=1").Scan(&raw); err != nil {
		return nil, layoutResults, storeCaps{}, err
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, layoutResults, storeCaps{}, err
	}
	var entries int
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM "+schema+".sqlite_master WHERE type='table' AND name='entries'").Scan(&entries); err != nil {
		return nil, layoutResults, storeCaps{}, err
	}
	if entries == 0 {
		return &report, layoutResults, storeCaps{hasEntryExtras: true, legacyView: true}, nil
	}
	var caps storeCaps
	var extras int
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM pragma_table_info('entries','"+schema+"') WHERE name IN ('client_host','is_static')").Scan(&extras); err == nil && extras == 2 {
		caps.hasEntryExtras = true
	}
	var entryAlerts int
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM "+schema+".sqlite_master WHERE type='table' AND name='entry_alerts'").Scan(&entryAlerts); err == nil && entryAlerts == 1 {
		caps.hasEntryAlerts = true
	}
	var fts int
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM "+schema+".sqlite_master WHERE type='table' AND name='entries_fts'").Scan(&fts); err == nil && fts == 1 && sqliteHasFTS5(ctx, q) {
		caps.hasEntriesFTS = true
	}
	if report.Reconstructed && report.ReconstructionFile != "" {
		return &report, layoutSplit, caps, nil
	}
	var blob int
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM pragma_table_info('requests','"+schema+"') WHERE name IN ('request_raw','response_raw')").Scan(&blob); err != nil {
		return nil, layoutResults, storeCaps{}, err
	}
	if blob == 2 {
		return &report, layoutBlob, caps, nil
	}
	return &report, layoutEntries, caps, nil
}

// storeReaders is the read connection count of file-backed stores. Every
// connection carries its own temporary views, so concurrent web requests no
// longer queue behind a single connection.
const storeReaders = 4

// checkStoreSchema verifies the relations the query layer depends on.
func checkStoreSchema(ctx context.Context, db *sql.DB) error {
	for _, query := range []string{
		"SELECT id,time,client,alert,data FROM records LIMIT 0",
		"SELECT id,data FROM stored_records LIMIT 0",
		"SELECT id,time,client,alert,severity,rule,alerts,method,host,url,status,service,incomplete,truncated FROM entries LIMIT 0",
	} {
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		rows.Close()
	}
	return nil
}
