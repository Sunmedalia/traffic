package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/Sunmedalia/traffic/internal/index"
	"github.com/Sunmedalia/traffic/internal/replay"
)

func rawSession(dir string) bool {
	var manifest struct {
		Mode string `json:"capture_mode"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	return err == nil && json.Unmarshal(data, &manifest) == nil && manifest.Mode == "raw"
}

func openRawStore(dir string) (*Store, error) {
	return openRawStoreConns(dir, storeReaders)
}

func validateRegularFileInDir(dir, name string) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", os.ErrInvalid
	}
	return filepath.Join(dir, name), nil
}

func openRawStoreConns(dir string, conns int) (*Store, error) {
	if err := validateAnalysisDestination(dir); err != nil {
		return nil, err
	}
	if analysisExists(dir) {
		path, err := analysisDatabasePath(dir)
		if err != nil {
			return nil, err
		}
		if report, layout, caps, inspectErr := inspectAnalysis(dir, path); inspectErr == nil {
			var setup []index.Statement
			ok := true
			switch layout {
			case layoutResults:
				setup = legacyViews("main.results")
				setup = append(setup, storedRecordsView("main.requests", false, false))
			case layoutEntries:
				setup = append(setup, storedRecordsView("main.requests", false, false))
			case layoutBlob:
				// Engine 7-8 publishes no records view: assembling bodies needs
				// a connection function, so the view is per connection.
				compressed := report.BodyCodec == index.BlobCodecFlate1
				setup = []index.Statement{
					{SQL: "CREATE TEMP VIEW records AS " + blobRecordsSelect("main.requests", "main.entries", compressed)},
					storedRecordsView("main.requests", true, compressed),
				}
			case layoutSplit:
				// Engine 9 stores immutable requests in reconstruction-*.sqlite
				// and attaches it read-only alongside the thin analysis-*.sqlite.
				if !reconstructionGeneration.MatchString(report.ReconstructionFile) {
					ok = false
				} else if reconPath, reconErr := validateRegularFileInDir(dir, report.ReconstructionFile); reconErr != nil {
					ok = false
				} else {
					compressed := report.BodyCodec == index.BlobCodecFlate1
					setup = []index.Statement{
						{SQL: "ATTACH DATABASE ? AS recon", Args: []any{analysisURL(reconPath, "ro")}},
						{SQL: "CREATE TEMP VIEW requests AS SELECT * FROM recon.requests"},
						{SQL: "CREATE TEMP VIEW records AS " + blobRecordsSelect("recon.requests", "main.entries", compressed)},
						storedRecordsView("recon.requests", true, compressed),
					}
				}
			}
			if ok {
				db, err := index.OpenReader(analysisURL(path, "ro"), conns, setup...)
				if err != nil {
					return nil, err
				}
				return &Store{db: db, dir: dir, reader: true, analysis: report, analysisPath: path, caps: caps}, nil
			}
		}
	}
	// Each :memory: connection is a separate database, so keep exactly one.
	db, err := sql.Open(index.Driver, ":memory:")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(replay.RequestsTable + `;` + entriesTable + `;` + entryAlertsTable + `;CREATE VIEW records AS ` + blobRecordsSelect("requests", "entries", false) + `;` + storedRecordsView("main.requests", true, false).SQL); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, dir: dir, reader: true, caps: storeCaps{hasEntryExtras: true, hasEntryAlerts: true}, analysisNote: "原始采集会话尚未还原或输入已变化；请运行 traffic-console analyze，或在 Web「分析」页中开始分析"}, nil
}
