package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/Sunmedalia/traffic/internal/session"
)

// resolvePreloadSocketGroup picks a single group ID that grants socket access
// to every allowlisted non-collector UID, rejecting incompatible multi-GID sets
// instead of silently locking out all UIDs after allowedUIDs[0].
func resolvePreloadSocketGroup(allowedUIDs []uint32) (int, bool, error) {
	if len(allowedUIDs) == 0 {
		return -1, false, nil
	}
	euid := uint32(os.Geteuid())
	var targetUIDs []uint32
	seen := map[uint32]bool{}
	for _, uid := range allowedUIDs {
		if seen[uid] {
			continue
		}
		seen[uid] = true
		if uid != euid {
			targetUIDs = append(targetUIDs, uid)
		}
	}
	// If only the collector's own UID was listed, still resolve its primary GID
	// for consistent 0660 group ownership.
	if len(targetUIDs) == 0 {
		targetUIDs = []uint32{allowedUIDs[0]}
	}
	var common map[string]bool
	var primaryGID string
	for i, uid := range targetUIDs {
		account, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if err != nil {
			return -1, false, fmt.Errorf("preload sender UID %d: %w", uid, err)
		}
		groups := map[string]bool{account.Gid: true}
		if supp, err := account.GroupIds(); err == nil {
			for _, g := range supp {
				groups[g] = true
			}
		}
		if i == 0 {
			primaryGID = account.Gid
			common = groups
			continue
		}
		for g := range common {
			if !groups[g] {
				delete(common, g)
			}
		}
	}
	chosen := primaryGID
	if !common[chosen] {
		if len(common) == 0 {
			return -1, false, fmt.Errorf("preload sender UIDs %v do not share a common group for socket access", allowedUIDs)
		}
		var ids []string
		for g := range common {
			ids = append(ids, g)
		}
		sort.Strings(ids)
		chosen = ids[0]
	}
	group, err := strconv.Atoi(chosen)
	if err != nil {
		return -1, false, fmt.Errorf("preload sender group %q: %w", chosen, err)
	}
	return group, true, nil
}

func ensureSafePreloadDir(directory string) (int, error) {
	euid := uint32(os.Geteuid())
	clean := filepath.Clean(directory)
	// Walk up to find the deepest existing ancestor.
	existing := clean
	var missing []string
	for {
		info, err := os.Lstat(existing)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				if existing == clean {
					return -1, fmt.Errorf("preload socket directory must not be a symlink: %s", existing)
				}
				st, ok := info.Sys().(*syscall.Stat_t)
				if !ok || (st.Uid != 0 && st.Uid != euid) {
					return -1, fmt.Errorf("preload socket ancestor symlink is untrusted: %s", existing)
				}
			} else if !info.IsDir() {
				return -1, fmt.Errorf("preload socket ancestor is not a directory: %s", existing)
			}
			break
		}
		if !os.IsNotExist(err) {
			return -1, fmt.Errorf("preload socket directory: %w", err)
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return -1, fmt.Errorf("preload socket directory: %w", err)
		}
		missing = append(missing, filepath.Base(existing))
		existing = parent
	}
	// Create missing subdirectories step-by-step with 0755 so private umask does
	// not leave newly created intermediate parents 0700 and untraversable.
	current := existing
	for i := len(missing) - 1; i >= 0; i-- {
		next := filepath.Join(current, missing[i])
		if err := os.Mkdir(next, 0755); err != nil {
			return -1, fmt.Errorf("preload socket directory: %w", err)
		}
		if err := os.Chmod(next, 0755); err != nil {
			return -1, fmt.Errorf("preload socket directory mode: %w", err)
		}
		current = next
	}
	// Open the final parent directory without following symlinks and verify ownership
	// and write permissions so no untrusted user can swap the socket path.
	dirfd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("preload socket directory: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(dirfd, &st); err != nil {
		unix.Close(dirfd)
		return -1, fmt.Errorf("preload socket directory stat: %w", err)
	}
	if st.Uid != 0 && st.Uid != euid {
		unix.Close(dirfd)
		return -1, fmt.Errorf("preload socket directory %s must be owned by root or collector UID %d", clean, euid)
	}
	if st.Mode&0022 != 0 {
		unix.Close(dirfd)
		return -1, fmt.Errorf("preload socket directory %s must not be group- or world-writable (mode %04o)", clean, st.Mode&07777)
	}
	return dirfd, nil
}

// The socket is private to the collector UID by default. An explicit UID
// allowlist opens it to the service account (for example nginx workers running
// as www-data) and keeps kernel credentials as the first identity check.
func openPreloadSocket(path string, allowedUIDs []uint32) (*net.UnixConn, error) {
	if len([]byte(path)) >= 108 {
		return nil, fmt.Errorf("preload socket path must be shorter than 108 bytes")
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("--openssl-preload-socket must be absolute")
	}
	group, hasGroup, err := resolvePreloadSocketGroup(allowedUIDs)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return nil, fmt.Errorf("preload socket path must not exist: %s", path)
	}
	directory := filepath.Dir(path)
	base := filepath.Base(path)
	// Existing directory permissions belong to the operator. The UID opt-in
	// grants access to the socket; it must not expose a private parent directory.
	dirfd, err := ensureSafePreloadDir(directory)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)
	connection, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, err
	}
	cleanup := func(err error) (*net.UnixConn, error) {
		connection.Close()
		_ = unix.Unlinkat(dirfd, base, 0)
		return nil, err
	}
	// Verify via anchored dirfd that the bound entry is our own socket, not a symlink.
	var sockStat unix.Stat_t
	if err := unix.Fstatat(dirfd, base, &sockStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return cleanup(err)
	}
	if sockStat.Mode&unix.S_IFMT != unix.S_IFSOCK || sockStat.Uid != uint32(os.Geteuid()) {
		return cleanup(fmt.Errorf("preload socket %s changed unexpectedly during bind", path))
	}
	mode := uint32(0600)
	if hasGroup {
		mode = 0660
		if err := unix.Fchownat(dirfd, base, -1, group, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return cleanup(err)
		}
	}
	if err := unix.Fchmodat(dirfd, base, mode, 0); err != nil {
		return cleanup(err)
	}
	raw, err := connection.SyscallConn()
	if err != nil {
		return cleanup(err)
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) { optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) }); err != nil {
		return cleanup(err)
	}
	if optionErr != nil {
		return cleanup(optionErr)
	}
	if err := connection.SetReadBuffer(4 << 20); err != nil {
		return cleanup(err)
	}
	return connection, nil
}

func preloadUIDAllowed(uid uint32, allowedUIDs []uint32) bool {
	if uid == uint32(os.Geteuid()) {
		return true
	}
	for _, allowed := range allowedUIDs {
		if uid == allowed {
			return true
		}
	}
	return false
}

// stopPreloadAccepting unlinks the socket path and shuts down receive-side
// intake (SHUT_RD) so new and already-connected senders immediately receive
// ENOENT/EPIPE, while datagrams already queued in SO_RCVBUF remain readable.
func stopPreloadAccepting(connection *net.UnixConn, path string) error {
	var removeErr error
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		removeErr = err
	}
	raw, err := connection.SyscallConn()
	if err != nil {
		return errors.Join(removeErr, err)
	}
	var shutdownErr error
	controlErr := raw.Control(func(fd uintptr) {
		if err := unix.Shutdown(int(fd), unix.SHUT_RD); err != nil && !errors.Is(err, unix.ENOTCONN) {
			shutdownErr = err
		}
	})
	return errors.Join(removeErr, controlErr, shutdownErr)
}

func recvPreloadNonblocking(raw syscall.RawConn, buffer, ancillary []byte) (n, oobn, flags int, empty bool, err error) {
	var recvErr error
	ctlErr := raw.Control(func(fd uintptr) {
		n, oobn, flags, _, recvErr = unix.Recvmsg(int(fd), buffer, ancillary, unix.MSG_DONTWAIT)
	})
	if ctlErr != nil {
		return 0, 0, 0, false, ctlErr
	}
	if errors.Is(recvErr, unix.EAGAIN) || errors.Is(recvErr, unix.EWOULDBLOCK) {
		return 0, 0, 0, true, nil
	}
	if recvErr != nil {
		return 0, 0, 0, false, recvErr
	}
	if n == 0 && oobn == 0 {
		return 0, 0, 0, true, nil
	}
	return n, oobn, flags, false, nil
}

// parsePreloadCredentials extracts SCM_CREDENTIALS in-place without allocating
// in the common single-cmsg case, falling back to ParseSocketControlMessage
// when multiple ancillary messages are present.
func parsePreloadCredentials(oob []byte) (unix.Ucred, bool) {
	hdrSize := unix.CmsgLen(0)
	wantLen := unix.CmsgLen(unix.SizeofUcred)
	if len(oob) >= wantLen {
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		if int(hdr.Len) == wantLen && hdr.Level == unix.SOL_SOCKET && hdr.Type == unix.SCM_CREDENTIALS && len(oob) <= unix.CmsgSpace(unix.SizeofUcred) {
			cred := *(*unix.Ucred)(unsafe.Pointer(&oob[hdrSize]))
			return cred, true
		}
	}
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return unix.Ucred{}, false
	}
	var cred unix.Ucred
	found := false
	for _, message := range messages {
		if c, e := unix.ParseUnixCredentials(&message); e == nil && c != nil {
			cred = *c
			found = true
		}
	}
	return cred, found
}

func capturePreload(ctx context.Context, s *Store, p *eventRecorder, path string, allowedUIDs []uint32) error {
	connection, err := openPreloadSocket(path, allowedUIDs)
	if err != nil {
		return err
	}
	defer connection.Close()
	defer os.Remove(path)
	rawConn, err := connection.SyscallConn()
	if err != nil {
		return err
	}
	type rawTarget struct {
		pid          int
		pidPrefix    string
		sourceKey    string
		verifiedAt   time.Time
		target       session.Target
		lastSequence uint64
	}
	assemblers := map[string]*rawTarget{}
	byPID := map[int]*rawTarget{}
	endReason := "probe_stopped"
	exitRecorded := false
	defer func() {
		ids := make([]string, 0, len(assemblers))
		for id := range assemblers {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			a := assemblers[id]
			if err := p.record(a.sourceKey, "openssl-preload", a.target, session.RawEvent{Type: "end", Reason: endReason}); err != nil {
				s.fail(err)
			}
		}
		if !exitRecorded {
			s.recordProbeExit("openssl-preload", session.ProbeExit{
				DataDrained:  false,
				RuntimeState: "preload collector exited before completing socket drain",
			})
		}
	}()
	stopDone := make(chan struct{})
	defer close(stopDone)
	var stopAcceptOnce sync.Once
	var stopAcceptErr error
	stopAccepting := func() {
		stopAcceptOnce.Do(func() {
			stopAcceptErr = stopPreloadAccepting(connection, path)
		})
	}
	go func() {
		select {
		case <-ctx.Done():
			stopAccepting()
			_ = connection.SetReadDeadline(time.Now())
		case <-stopDone:
		}
	}()
	buffer := make([]byte, 32768)
	ancillary := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	s.mu.Lock()
	s.stats.TLS = "listening-preload"
	s.mu.Unlock()
	s.report()
	activeTLS := false
	localDrainTimeout := drainTimeout
	draining := false
	var drainDeadline time.Time
	socketDrained := false
	drainTimedOut := false
	for {
		if !draining && ctx.Err() != nil {
			draining = true
			stopAccepting()
			drainDeadline = time.Now().Add(localDrainTimeout)
		}
		var (
			n, oobn, flags int
			empty          bool
		)
		if draining {
			if !time.Now().Before(drainDeadline) {
				drainTimedOut = true
				break
			}
			n, oobn, flags, empty, err = recvPreloadNonblocking(rawConn, buffer, ancillary)
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, unix.EBADF) {
					break
				}
				exitRecorded = true
				s.recordProbeExit("openssl-preload", session.ProbeExit{
					DataDrained:  false,
					RuntimeState: "preload socket read failed during drain",
				})
				return err
			}
			if empty {
				socketDrained = true
				break
			}
		} else {
			n, oobn, flags, _, err = connection.ReadMsgUnix(buffer, ancillary)
			if err != nil {
				if ctx.Err() != nil {
					draining = true
					stopAccepting()
					drainDeadline = time.Now().Add(localDrainTimeout)
					continue
				}
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
					continue
				}
				endReason = "transport_interrupted"
				s.gap("openssl-preload", path, "transport_interrupted", "transports", 1)
				exitRecorded = true
				s.recordProbeExit("openssl-preload", session.ProbeExit{
					DataDrained:  false,
					RuntimeState: "preload socket interrupted",
				})
				return err
			}
			if n == 0 && oobn == 0 {
				continue
			}
		}
		credentials, ok := parsePreloadCredentials(ancillary[:oobn])
		if !ok || !preloadUIDAllowed(credentials.Uid, allowedUIDs) {
			continue
		}
		if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			s.noteTLSDropped(1)
			continue
		}
		var event struct {
			opensslEvent
			ProcessID string `json:"process_id"`
		}
		if err := json.Unmarshal(buffer[:n], &event); err != nil {
			continue
		}
		if event.Protocol != "traffic-openssl-v1" {
			s.noteTLSDropped(1)
			continue
		}
		pid := int(credentials.Pid)
		now := time.Now()
		var identity string
		assembler := byPID[pid]
		if assembler != nil && assembler.target.ID == event.ProcessID && now.Sub(assembler.verifiedAt) < 5*time.Second {
			identity = assembler.target.ID
		} else {
			live, idErr := processIdentity("/proc", pid)
			if idErr != nil || live != event.ProcessID {
				s.noteTLSDropped(1)
				continue
			}
			identity = live
			assembler = assemblers[identity]
			if assembler != nil {
				assembler.verifiedAt = now
				byPID[pid] = assembler
			}
		}
		if event.Type != "data" && event.Type != "loss" && event.Type != "close" {
			continue
		}
		if assembler == nil {
			if event.Type != "loss" && !strings.HasPrefix(event.Connection, strconv.Itoa(pid)+"-") {
				continue
			}
			oldIDs := make([]string, 0, len(assemblers))
			for id := range assemblers {
				oldIDs = append(oldIDs, id)
			}
			sort.Strings(oldIDs)
			for _, id := range oldIDs {
				old := assemblers[id]
				live, err := processIdentity("/proc", old.pid)
				if err != nil || live != id {
					if err := p.record(old.sourceKey, "openssl-preload", old.target, session.RawEvent{Type: "end", Reason: "target_exited"}); err != nil {
						return err
					}
					delete(assemblers, id)
					if byPID[old.pid] == old {
						delete(byPID, old.pid)
					}
				}
			}
			if len(assemblers) >= 256 {
				s.noteTLSDropped(1)
				continue
			}
			assembler = &rawTarget{
				pid:        pid,
				pidPrefix:  strconv.Itoa(pid) + "-",
				sourceKey:  "preload/" + identity,
				verifiedAt: now,
				target:     session.Target{PID: pid, ID: identity, Service: "openssl"},
			}
			assemblers[identity] = assembler
			byPID[pid] = assembler
			target, err := processTarget("/proc", assembler.pid)
			if err == nil {
				populateTarget("/proc", &target)
				if target.Service == "unknown" {
					target.Service = "openssl"
				}
				target.State = "active-preload"
				assembler.target = target
				s.mu.Lock()
				var active []session.Target
				for _, previous := range s.stats.Targets {
					if assemblers[previous.ID] != nil && previous.ID != identity {
						active = append(active, previous)
					}
				}
				s.stats.Targets = append(active, target)
				s.mu.Unlock()
			}
		} else if event.Type != "loss" && !strings.HasPrefix(event.Connection, assembler.pidPrefix) {
			continue
		}
		if event.Sequence > 0 {
			if assembler.lastSequence > 0 && event.Sequence != assembler.lastSequence+1 {
				reason, unit, count := sequenceDiscontinuity(assembler.lastSequence, event.Sequence)
				s.gap("openssl-preload", identity, reason, unit, count)
				if err := p.record(assembler.sourceKey, "openssl-preload", assembler.target, session.RawEvent{Type: "loss", Reason: reason, Unit: unit, Count: count}); err != nil {
					return err
				}
			}
			assembler.lastSequence = event.Sequence
		}
		if err := p.openssl(assembler.sourceKey, "openssl-preload", assembler.target, event.opensslEvent); err != nil {
			return err
		}
		if !activeTLS {
			s.mu.Lock()
			s.stats.TLS = "active-preload"
			s.mu.Unlock()
			activeTLS = true
		}
	}
	exitRecorded = true
	if drainTimedOut {
		s.gap("openssl-preload", path, "drain_timeout", "shutdowns", 1)
		s.gap("openssl-preload", path, "drain_unconfirmed", "shutdowns", 1)
		s.recordProbeExit("openssl-preload", session.ProbeExit{
			DataDrained:       false,
			TransportDetached: false,
			RuntimeState:      "preload socket drain timed out; in-process sender final sequence unconfirmed",
		})
		return nil
	}
	if stopAcceptErr != nil {
		s.problem(fmt.Errorf("preload socket shutdown: %w", stopAcceptErr))
	}
	// Preload lives inside independent service processes without a reverse
	// stop/final-sequence channel; keep DataDrained=false (unverified) even
	// after draining the local kernel socket queue.
	s.gap("openssl-preload", path, "drain_unconfirmed", "shutdowns", 1)
	runtimeState := "preload socket queue drained; in-process sender final sequence unconfirmed"
	if !socketDrained || stopAcceptErr != nil {
		runtimeState = "preload socket closed; in-process sender final sequence unconfirmed"
	}
	s.recordProbeExit("openssl-preload", session.ProbeExit{
		DataDrained:       false,
		TransportDetached: socketDrained && stopAcceptErr == nil,
		RuntimeState:      runtimeState,
	})
	return nil
}
