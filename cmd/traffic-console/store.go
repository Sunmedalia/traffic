package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/Sunmedalia/traffic/internal/index"
	"github.com/Sunmedalia/traffic/internal/session"
)

type Transaction = session.Transaction
type Alert = session.Alert
type Stats = session.Stats

const indexTimeFormat = session.IndexTimeFormat

// The analyst opens existing sessions read-only and keeps no capture state.
type Store struct {
	db           *sql.DB
	dir          string
	reader       bool
	analysis     *analysisReport
	analysisPath string
	analysisNote string
	caps         storeCaps
}

func openStore(dir string) (*Store, error) {
	return openStoreConns(dir, storeReaders)
}

func openStoreSingle(dir string) (*Store, error) {
	return openStoreConns(dir, 1)
}

func openStoreConns(dir string, conns int) (*Store, error) {
	before, _ := analysisDatabasePath(dir)
	s, err := openStoreOnce(dir, conns)
	if err != nil {
		after, pathErr := analysisDatabasePath(dir)
		if pathErr == nil && before != after {
			return openStoreOnce(dir, conns)
		}
	}
	return s, err
}

func openStoreOnce(dir string, conns int) (*Store, error) {
	if rawSession(dir) {
		return openRawStoreConns(dir, conns)
	}
	dsn, err := index.IndexDSN(dir, "ro")
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, reader: true}
	var setup []index.Statement
	if analysisExists(dir) {
		if err := validateAnalysisDestination(dir); err != nil {
			return nil, err
		}
		path, err := analysisDatabasePath(dir)
		if err != nil {
			return nil, err
		}
		report, layout, caps, err := inspectAnalysis(dir, path)
		if err != nil {
			s.analysisNote = "本地分析结果不可用：采集索引已变化或分析库无效，请重新运行 traffic-console analyze"
			setup = legacyViews("")
			s.caps = storeCaps{hasEntryExtras: true, legacyView: true}
		} else {
			// Results contain alerts and list fields only; bodies always come from collected evidence.
			setup = []index.Statement{{SQL: "ATTACH DATABASE ? AS analysis", Args: []any{analysisURL(path, "ro")}}}
			if layout != layoutResults {
				setup = append(setup, index.Statement{SQL: "CREATE TEMP VIEW records AS " + recordsSelect("main.requests", "analysis.entries")})
			} else {
				setup = append(setup, legacyViews("analysis.results")...)
			}
			s.analysis = report
			s.analysisPath = path
			s.caps = caps
		}
	} else {
		setup = legacyViews("")
		s.caps = storeCaps{hasEntryExtras: true, legacyView: true}
		var manifest struct {
			DetectionMode string `json:"detection_mode"`
		}
		if data, err := os.ReadFile(filepath.Join(dir, "manifest.json")); err == nil && json.Unmarshal(data, &manifest) == nil && manifest.DetectionMode == "offline" {
			s.analysisNote = "尚未执行本地规则分析；运行 traffic-console analyze --session DIR 后查看告警"
		}
	}
	// A v1 index stores each record as one JSON including its bodies.
	setup = append(setup, storedRecordsView("main.requests", false, false))
	if s.db, err = index.OpenReader(dsn, conns, setup...); err != nil {
		return nil, err
	}
	return s, nil
}
