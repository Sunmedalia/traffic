package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Sunmedalia/traffic/internal/index"
	"github.com/Sunmedalia/traffic/internal/session"
	"github.com/mattn/go-sqlite3"
)

const analysisPointer = "analysis-current.json"
const analysisPublishLock = ".analysis-publish.lock"

var analysisGeneration = regexp.MustCompile(`^analysis-[0-9a-f]{32}\.sqlite$`)
var reconstructionGeneration = regexp.MustCompile(`^reconstruction-[0-9a-f]{32}\.sqlite$`)
var reconstructionBuild = regexp.MustCompile(`^\.reconstruction-build-[0-9a-f]{32}\.sqlite$`)
var analysisPointerTmp = regexp.MustCompile(`^\.analysis-pointer-[0-9a-f]{32}\.tmp$`)

// A small atomic pointer selects an immutable database generation. Publishing
// never opens a session-supplied database for writing and never replaces a live
// SQLite reader (including on Windows, where readers can prevent replacement).
func validateAnalysisDestination(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range []string{"analysis.sqlite", "analysis.sqlite-journal", "analysis.sqlite-wal", "analysis.sqlite-shm", analysisPointer, analysisPublishLock} {
		info, err := root.Lstat(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("analysis paths must be regular files, not symlinks")
		}
	}
	return nil
}

func analysisDatabasePath(dir string) (string, error) {
	if err := validateAnalysisDestination(dir); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	file, err := root.Open(analysisPointer)
	if os.IsNotExist(err) {
		return filepath.Join(dir, "analysis.sqlite"), nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	var pointer struct {
		File string `json:"file"`
	}
	if err = json.NewDecoder(io.LimitReader(file, 1024)).Decode(&pointer); err != nil {
		return "", err
	}
	if !analysisGeneration.MatchString(pointer.File) {
		return "", errors.New("invalid analysis generation pointer")
	}
	info, err := root.Lstat(pointer.File)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("analysis generation must be a regular file")
	}
	return filepath.Join(dir, pointer.File), nil
}

func analysisExists(dir string) bool {
	path, err := analysisDatabasePath(dir)
	if err != nil {
		return true
	}
	_, err = os.Stat(path)
	return err == nil
}

// analysisBuild names unpublished generations. They are hidden, never
// selected by the pointer, and removed by publication or failure cleanup.
var analysisBuild = regexp.MustCompile(`^\.analysis-build-[0-9a-f]{32}\.sqlite$`)

func analysisNonce() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}

// createAnalysisBuild creates an empty build file inside dir and returns its name.
func createAnalysisBuild(dir string) (string, error) {
	if err := validateAnalysisDestination(dir); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	suffix, err := analysisNonce()
	if err != nil {
		return "", err
	}
	name := ".analysis-build-" + suffix + ".sqlite"
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	return name, file.Close()
}

func buildLockName(build string) string {
	return strings.TrimSuffix(build, ".sqlite") + ".lock"
}

// createLockedAnalysisBuild creates an unpublished build file plus a companion
// exclusively locked file so a subsequent publication can immediately reclaim
// builds left by crashed processes without waiting 24 hours.
func createLockedAnalysisBuild(dir string) (string, *os.File, error) {
	if err := validateAnalysisDestination(dir); err != nil {
		return "", nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", nil, err
	}
	defer root.Close()
	suffix, err := analysisNonce()
	if err != nil {
		return "", nil, err
	}
	name := ".analysis-build-" + suffix + ".sqlite"
	lockName := buildLockName(name)
	lockFile, err := root.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return "", nil, err
	}
	if err := session.LockFile(lockFile, true); err != nil {
		lockFile.Close()
		_ = root.Remove(lockName)
		return "", nil, err
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		_ = session.UnlockFile(lockFile)
		lockFile.Close()
		_ = root.Remove(lockName)
		return "", nil, err
	}
	if err := file.Close(); err != nil {
		_ = root.Remove(name)
		_ = session.UnlockFile(lockFile)
		lockFile.Close()
		_ = root.Remove(lockName)
		return "", nil, err
	}
	return name, lockFile, nil
}

// createLockedReconstructionBuild creates a locked temporary reconstruction
// build file and returns its temporary name, its target immutable filename,
// and the held lock file.
func createLockedReconstructionBuild(dir string) (string, string, *os.File, error) {
	if err := validateAnalysisDestination(dir); err != nil {
		return "", "", nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", "", nil, err
	}
	defer root.Close()
	suffix, err := analysisNonce()
	if err != nil {
		return "", "", nil, err
	}
	buildName := ".reconstruction-build-" + suffix + ".sqlite"
	finalName := "reconstruction-" + suffix + ".sqlite"
	lockName := buildLockName(buildName)
	lockFile, err := root.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return "", "", nil, err
	}
	if err := session.LockFile(lockFile, true); err != nil {
		lockFile.Close()
		_ = root.Remove(lockName)
		return "", "", nil, err
	}
	file, err := root.OpenFile(buildName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		_ = session.UnlockFile(lockFile)
		lockFile.Close()
		_ = root.Remove(lockName)
		return "", "", nil, err
	}
	if err := file.Close(); err != nil {
		_ = root.Remove(buildName)
		_ = session.UnlockFile(lockFile)
		lockFile.Close()
		_ = root.Remove(lockName)
		return "", "", nil, err
	}
	return buildName, finalName, lockFile, nil
}

func releaseBuildLock(dir, build string, lockFile *os.File) {
	if lockFile != nil {
		_ = session.UnlockFile(lockFile)
		_ = lockFile.Close()
	}
	if build == "" {
		return
	}
	if root, err := os.OpenRoot(dir); err == nil {
		_ = root.Remove(buildLockName(build))
		root.Close()
	}
}

// removeAnalysisBuild deletes a build left unpublished; it is a no-op afterwards.
func removeAnalysisBuild(dir, name string) {
	if !analysisBuild.MatchString(name) && !reconstructionBuild.MatchString(name) {
		return
	}
	if root, err := os.OpenRoot(dir); err == nil {
		_ = root.Remove(name)
		_ = root.Remove(name + "-journal")
		_ = root.Remove(name + "-wal")
		_ = root.Remove(name + "-shm")
		root.Close()
	}
}

func syncRegularRootFile(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("analysis build must be a regular file")
	}
	input, err := root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	err = input.Sync()
	if closed := input.Close(); err == nil {
		err = closed
	}
	return err
}

// publishAnalysis syncs the finished build named build inside dir, renames it to
// a fresh immutable generation and atomically points analysis-current.json at it.
func publishAnalysis(ctx context.Context, dir, build string) error {
	return publishAnalysisWithRecon(ctx, dir, build, "", "")
}

// publishAnalysisWithRecon publishes build and, when reconBuild is non-empty,
// atomically publishes reconBuild -> reconFinal under the same publication lock
// so concurrent cleanups never observe an unreferenced reconstruction database.
func publishAnalysisWithRecon(ctx context.Context, dir, build, reconBuild, reconFinal string) error {
	if !analysisBuild.MatchString(build) {
		return errors.New("invalid analysis build name")
	}
	if reconBuild != "" && (!reconstructionBuild.MatchString(reconBuild) || !reconstructionGeneration.MatchString(reconFinal)) {
		return errors.New("invalid reconstruction build name")
	}
	if err := validateAnalysisDestination(dir); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := syncRegularRootFile(root, build); err != nil {
		return err
	}
	if reconBuild != "" {
		if err := syncRegularRootFile(root, reconBuild); err != nil {
			return err
		}
	}
	// Keep this file in place so every publisher locks the same inode.
	// Builds can proceed concurrently, but the pointer and cleanup form one
	// publication and must be serialized across processes.
	lock, err := root.OpenFile(analysisPublishLock, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if errors.Is(err, os.ErrExist) {
		lock, err = root.OpenFile(analysisPublishLock, os.O_RDWR, 0)
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := session.LockFileContext(ctx, lock, true); err != nil {
		return err
	}
	defer session.UnlockFile(lock)

	suffix, err := analysisNonce()
	if err != nil {
		return err
	}
	name := "analysis-" + suffix + ".sqlite"
	if _, err = root.Lstat(name); !os.IsNotExist(err) {
		if err == nil {
			err = os.ErrExist
		}
		return err
	}
	// The generation being replaced stays as a fallback; older ones are removed.
	previous := ""
	if current, pathErr := analysisDatabasePath(dir); pathErr == nil {
		previous = filepath.Base(current)
	}
	published := false
	if reconBuild != "" {
		if _, err = root.Lstat(reconFinal); !os.IsNotExist(err) {
			if err == nil {
				err = os.ErrExist
			}
			return err
		}
		if err = root.Rename(reconBuild, reconFinal); err != nil {
			return err
		}
		defer func() {
			if !published {
				_ = root.Remove(reconFinal)
			}
		}()
	} else if reconFinal != "" {
		info, statErr := root.Lstat(reconFinal)
		if statErr != nil || !info.Mode().IsRegular() {
			return errors.New("reused reconstruction database disappeared before publication")
		}
	}
	if err = root.Rename(build, name); err != nil {
		return err
	}
	defer func() {
		if !published {
			root.Remove(name)
		}
	}()
	tmp := ".analysis-pointer-" + suffix + ".tmp"
	file, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	err = json.NewEncoder(file).Encode(map[string]string{"file": name})
	if err == nil {
		err = file.Sync()
	}
	closed := file.Close()
	if err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	if err = validateAnalysisDestination(dir); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = root.Rename(tmp, analysisPointer); err != nil {
		return err
	}
	published = true
	syncDir(dir)
	removeStaleAnalyses(root, dir, name, previous)
	return nil
}

func generationReconstructionFile(dir, generation string) string {
	if generation == "" || !analysisGeneration.MatchString(generation) {
		return ""
	}
	db, err := sql.Open(index.Driver, analysisURL(filepath.Join(dir, generation), "ro"))
	if err != nil {
		return ""
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var raw []byte
	if err := db.QueryRow("SELECT data FROM metadata WHERE id=1").Scan(&raw); err != nil {
		return ""
	}
	var meta struct {
		ReconstructionFile string `json:"reconstruction_file"`
	}
	if json.Unmarshal(raw, &meta) != nil || !reconstructionGeneration.MatchString(meta.ReconstructionFile) {
		return ""
	}
	return meta.ReconstructionFile
}

// buildAbandoned reports whether an unpublished build file can be reclaimed.
// Builds carrying a companion .lock file are probed with a non-blocking lock
// so dead/crashed builds are cleaned immediately; unlocked legacy/test builds
// retain the 24-hour mtime grace window.
func buildAbandoned(root *os.Root, entry os.DirEntry) (abandoned bool, hasLock bool) {
	name := entry.Name()
	lockName := buildLockName(name)
	f, err := root.OpenFile(lockName, os.O_RDWR, 0)
	if err == nil {
		lockErr := session.LockFile(f, true)
		if lockErr != nil {
			f.Close()
			return false, true
		}
		_ = session.UnlockFile(f)
		f.Close()
		return true, true
	}
	if info, statErr := entry.Info(); statErr == nil && time.Since(info.ModTime()) > 24*time.Hour {
		return true, false
	}
	return false, false
}

// removeStaleAnalyses keeps the current and previous generations (and the
// reconstruction files they reference) and deletes the rest, so repeated
// re-analysis holds at most two result databases.
func removeStaleAnalyses(root *os.Root, dir, current, previous string) {
	file, err := root.Open(".")
	if err != nil {
		return
	}
	entries, _ := file.ReadDir(-1)
	file.Close()
	keepRecon := map[string]bool{}
	for _, gen := range []string{current, previous} {
		if recon := generationReconstructionFile(dir, gen); recon != "" {
			keepRecon[recon] = true
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case analysisGeneration.MatchString(name):
			if name != current && name != previous {
				_ = root.Remove(name)
			}
		case reconstructionGeneration.MatchString(name):
			if !keepRecon[name] {
				_ = root.Remove(name)
			}
		case analysisBuild.MatchString(name), reconstructionBuild.MatchString(name):
			if abandoned, hasLock := buildAbandoned(root, entry); abandoned {
				_ = root.Remove(name)
				_ = root.Remove(name + "-journal")
				_ = root.Remove(name + "-wal")
				_ = root.Remove(name + "-shm")
				if hasLock {
					_ = root.Remove(buildLockName(name))
				}
			}
		case analysisPointerTmp.MatchString(name):
			if info, err := entry.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
				_ = root.Remove(name)
			}
		}
	}
}

// diskFull reports whether err comes from a filesystem out of space or quota.
func diskFull(err error) bool {
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) && sqliteErr.Code == sqlite3.ErrFull {
		return true
	}
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}
