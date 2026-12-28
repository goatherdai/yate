// Package server implements yate's Linux-side service surface behind a
// platform-neutral Driver interface. The in-memory fake in this package lets
// the entire gRPC + client stack be tested on any OS; the real croft-backed
// driver lives behind a linux build tag in a separate file.
package server

import (
	"context"
	"io"
	"io/fs"
	"time"

	"github.com/goatherdai/yate/grant"
	yateproto "github.com/goatherdai/yate/proto"
)

// WorldState is the honest lifecycle state of a remote world.
type WorldState string

const (
	WorldActive      WorldState = "active"
	WorldPaused      WorldState = "paused"
	WorldSnapshotted WorldState = "snapshotted"
	WorldReclaimed   WorldState = "reclaimed"
)

// Capability names advertised by Probe and Capabilities.
const (
	CapabilityFiles            = "files"
	CapabilityStreamingExec    = "streaming_exec"
	CapabilityBootstrap        = "bootstrap"
	CapabilityCapture          = "capture"
	CapabilityRetainedWorld    = "retained_world"
	CapabilityCheckpoint       = "checkpoint"
	CapabilitySealedArtifacts  = "sealed_artifacts"
	CapabilityEnforcementAudit = "enforcement_audit"
)

// FileInfo is the platform-neutral file metadata carried over the wire.
type FileInfo struct {
	Name    string
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
	IsDir   bool
}

// ExecSpec mirrors yate's process contract. Shell() is fixed to (sh, -c); no
// client-supplied OCI spec or raw command override exists.
type ExecSpec struct {
	Command         string
	Args            []string
	Cwd             string
	SeparateStreams bool
	Timeout         time.Duration
}

// ExecFrame is one output chunk from a streaming exec.
type ExecFrame struct {
	Stdout []byte
	Stderr []byte
}

// StateToken is an opaque captured state reference. Its ID never exposes a
// containerd snapshot key.
type StateToken struct {
	ID         string
	Digest     string
	BaseDigest string
	CreatedAt  time.Time
}

// DeltaOp is a settlement operation on one path.
type DeltaOp string

const (
	DeltaWrite  DeltaOp = "write"
	DeltaDelete DeltaOp = "delete"
)

// DeltaEntry is one whole-path post-image in a sealed delta.
type DeltaEntry struct {
	Op   DeltaOp
	Path string
	Data []byte
	Mode fs.FileMode
}

// SealedDelta is the digest-bound settlement artifact. Base and post image
// digests are carried for future three-way merge in yaah's WorldLane.
type SealedDelta struct {
	Base            StateToken
	Post            StateToken
	Digest          string
	Signature       string
	Entries         []DeltaEntry
	BaseImageDigest string
	PostImageDigest string
}

// DiffResult is the diff and sealed delta relative to a captured state.
type DiffResult struct {
	Diff  string
	Files []string
	Delta SealedDelta
}

// ApplyOutResult reports which paths passed the server-side grant preview.
// The host's apply_out accept seam remains authoritative.
type ApplyOutResult struct {
	Allowed []string
	Denied  []string
}

// WorldInfo reports the current retained-world handle.
type WorldInfo struct {
	ID          string
	State       WorldState
	StateDigest string
	ExpiresAt   time.Time
}

// ProbeInfo is the unauthenticated service attestation.
type ProbeInfo struct {
	ServiceVersion      string
	ProtocolVersion     string
	ImageDigest         string
	DaemonVersion       string
	EnforcementEvidence string
	Capabilities        []string
}

// CapabilitiesInfo is the authenticated capability view for a session.
type CapabilitiesInfo struct {
	EnforcementEvidence string
	WorldState          WorldState
	Capabilities        []string
	ServiceVersion      string
	ProtocolVersion     string
}

// Session is one remote workspace bound to an immutable grant.
type Session interface {
	ID() string
	Grant() grant.Grant
	Workdir() string

	Create(ctx context.Context) error
	Destroy(ctx context.Context) error

	ReadFile(ctx context.Context, path string) ([]byte, error)
	WriteFile(ctx context.Context, path string, data []byte, perm fs.FileMode) error
	Append(ctx context.Context, path string, data []byte, perm fs.FileMode) error
	ReadRange(ctx context.Context, path string, offset, length int64) ([]byte, error)
	Stat(ctx context.Context, path string, follow bool) (FileInfo, error)
	ReadDir(ctx context.Context, path string) ([]FileInfo, error)
	Remove(ctx context.Context, path string) error
	RemoveAll(ctx context.Context, path string) error
	MkdirAll(ctx context.Context, path string, perm fs.FileMode) error
	Move(ctx context.Context, src, dst string) error
	Copy(ctx context.Context, src, dst string) error

	Exec(ctx context.Context, spec ExecSpec, stdin <-chan []byte, out chan<- ExecFrame) (int, error)
	Bootstrap(ctx context.Context, r io.Reader) (string, error)

	Capture(ctx context.Context) (StateToken, error)
	DiffSinceBaseline(ctx context.Context, base StateToken, maxLines int) (DiffResult, error)
	ApplyOut(ctx context.Context, delta SealedDelta, dryRun bool, paths []string) (ApplyOutResult, error)
	Seal(ctx context.Context, state StateToken) (SealedDelta, error)

	Pause(ctx context.Context) (WorldInfo, error)
	Resume(ctx context.Context) (WorldInfo, error)
	Checkpoint(ctx context.Context) (WorldInfo, error)
	Reclaim(ctx context.Context) (WorldInfo, error)
}

// Driver provisions sessions from validated grants and owns the substrate.
type Driver interface {
	Probe(ctx context.Context, imageDigest string) (ProbeInfo, error)
	Open(ctx context.Context, sessionID string, g grant.Grant, macKey []byte) (Session, error)
	Capabilities(ctx context.Context) (CapabilitiesInfo, error)
}

// Conversion helpers between server-neutral types and the wire.
func fileInfoToProto(fi FileInfo) *yateproto.FileInfo {
	return &yateproto.FileInfo{
		Name:         fi.Name,
		Size:         fi.Size,
		Mode:         uint32(fi.Mode),
		ModTimeNanos: fi.ModTime.UnixNano(),
		IsDir:        fi.IsDir,
	}
}

func stateTokenToProto(t StateToken) *yateproto.StateToken {
	return &yateproto.StateToken{
		Id:            t.ID,
		Digest:        t.Digest,
		BaseDigest:    t.BaseDigest,
		CreatedAtUnix: t.CreatedAt.Unix(),
	}
}

func stateTokenFromProto(t *yateproto.StateToken) StateToken {
	if t == nil {
		return StateToken{}
	}
	return StateToken{
		ID:         t.Id,
		Digest:     t.Digest,
		BaseDigest: t.BaseDigest,
		CreatedAt:  time.Unix(t.CreatedAtUnix, 0).UTC(),
	}
}

func deltaToProto(d SealedDelta) *yateproto.SealedDelta {
	out := &yateproto.SealedDelta{
		Base:            stateTokenToProto(d.Base),
		Post:            stateTokenToProto(d.Post),
		Digest:          d.Digest,
		Signature:       d.Signature,
		BaseImageDigest: d.BaseImageDigest,
		PostImageDigest: d.PostImageDigest,
		Entries:         make([]*yateproto.DeltaEntry, 0, len(d.Entries)),
	}
	for _, e := range d.Entries {
		op := yateproto.DeltaEntry_OP_UNSPECIFIED
		switch e.Op {
		case DeltaWrite:
			op = yateproto.DeltaEntry_OP_WRITE
		case DeltaDelete:
			op = yateproto.DeltaEntry_OP_DELETE
		}
		out.Entries = append(out.Entries, &yateproto.DeltaEntry{
			Op:   op,
			Path: e.Path,
			Data: e.Data,
			Mode: uint32(e.Mode),
		})
	}
	return out
}

func worldInfoToProto(w WorldInfo) *yateproto.WorldHandle {
	return &yateproto.WorldHandle{
		Id:            w.ID,
		State:         string(w.State),
		StateDigest:   w.StateDigest,
		ExpiresAtUnix: w.ExpiresAt.Unix(),
	}
}
