package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// AuditEvent is one structured effect observation. Digests are recorded
// instead of raw command output or secrets; the token itself is never logged.
type AuditEvent struct {
	Time        string   `json:"time"`
	Method      string   `json:"method"`
	SessionID   string   `json:"session_id,omitempty"`
	GrantHash   string   `json:"grant_hash,omitempty"`
	ImageDigest string   `json:"image_digest,omitempty"`
	CommandHash string   `json:"command_hash,omitempty"`
	StateDigest string   `json:"state_digest,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	ExitCode    int      `json:"exit_code,omitempty"`
	Outcome     string   `json:"outcome"` // ok | denied | error
	Detail      string   `json:"detail,omitempty"`
	PeerPID     int32    `json:"peer_pid,omitempty"`
}

// CommandDigest hashes a command's canonical argv and cwd for audit records.
func CommandDigest(command string, args []string, cwd string) string {
	h := sha256.New()
	h.Write([]byte(cwd))
	h.Write([]byte{0})
	h.Write([]byte(command))
	for _, a := range args {
		h.Write([]byte{0})
		h.Write([]byte(a))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// AuditLogger records effect observations.
type AuditLogger interface {
	Record(event AuditEvent)
}

// FileAuditLogger is an append-only JSONL audit log backed by an O_APPEND file.
type FileAuditLogger struct {
	mu sync.Mutex
	f  *os.File
}

// NewFileAuditLogger opens (creating if necessary) an append-only audit log.
// Paths under host-mounted directories are refused so logs never write onto
// host filesystems.
func NewFileAuditLogger(path string) (*FileAuditLogger, error) {
	if path == "" {
		return nil, errors.New("audit log path is required")
	}
	for _, prefix := range hostMountPrefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return nil, fmt.Errorf("audit log path %q is under host mount %q", path, prefix)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	info, err := f.Stat()
	// POSIX permission bits are meaningful on Unix; on Windows ACLs govern
	// privacy and os.Stat always reports 0666 for a writable regular file.
	insecureMode := runtime.GOOS != "windows" && (err == nil && info.Mode().Perm()&0o077 != 0)
	if err != nil || !info.Mode().IsRegular() || insecureMode {
		_ = f.Close()
		return nil, fmt.Errorf("audit log %q must be a private regular file (0600), mode %v", path, info.Mode())
	}
	return &FileAuditLogger{f: f}, nil
}

func (l *FileAuditLogger) Record(e AuditEvent) {
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.f.Write(append(b, '\n'))
}

// Close closes the underlying log file.
func (l *FileAuditLogger) Close() error { return l.f.Close() }

// MemoryAuditLogger collects audit events for tests.
type MemoryAuditLogger struct {
	mu     sync.Mutex
	events []AuditEvent
}

func (m *MemoryAuditLogger) Record(e AuditEvent) {
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
}

// Events returns a snapshot of recorded events.
func (m *MemoryAuditLogger) Events() []AuditEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuditEvent, len(m.events))
	copy(out, m.events)
	return out
}
