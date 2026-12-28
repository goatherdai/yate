//go:build linux

package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/goatherdai/yate/grant"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ContainerGuard performs kernel-enforced file operations relative to an
// already-opened workspace root directory inside a container's mount
// namespace. Every path resolution uses openat2(RESOLVE_BENEATH), so symlinks
// or '..' can never escape the workspace root and cannot be raced by a guest
// swapping links between check and use.
type ContainerGuard struct {
	mu     sync.RWMutex
	dirfd  int
	closed bool
	grant  grant.Grant
}

// OpenContainerWorkspaceRoot opens the workspace directory inside another
// process's mount namespace via /proc/<pid>/root and openat2(RESOLVE_BENEATH).
func OpenContainerWorkspaceRoot(procRoot string, workspace string) (int, error) {
	rootFD, err := unix.Open(procRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, guardErr(err)
	}
	defer unix.Close(rootFD)
	rel := strings.TrimPrefix(path.Clean(workspace), "/")
	if rel == "" {
		rel = "."
	}
	fd, err := openat2(rootFD, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, guardErr(err)
	}
	return fd, nil
}

// NewContainerGuard wraps an owned directory fd (caller must not close it).
func NewContainerGuard(dirfd int, g grant.Grant) *ContainerGuard {
	return &ContainerGuard{dirfd: dirfd, grant: g}
}

// Close releases the pinned workspace directory fd.
func (g *ContainerGuard) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		g.closed = true
		_ = unix.Close(g.dirfd)
	}
}

func openat2(dirfd int, rel string, flags uint64, mode uint64) (int, error) {
	fd, err := unix.Openat2(dirfd, rel, &unix.OpenHow{
		Flags:   flags,
		Mode:    mode,
		Resolve: unix.RESOLVE_BENEATH,
	})
	if err == unix.ENOSYS {
		// Never fall back to lexical checks: an older kernel without openat2
		// fails closed rather than exposing symlink escapes.
		return -1, status.Error(codes.Unimplemented, "kernel lacks openat2; refusing to open paths")
	}
	return fd, err
}

func guardErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		switch errno {
		case unix.EXDEV, unix.ELOOP:
			return status.Error(codes.PermissionDenied, "path escapes workspace root (symlink or traversal refused)")
		case unix.ENOENT, unix.ENOTDIR:
			return status.Errorf(codes.NotFound, "path not found: %v", errno)
		case unix.EACCES, unix.EPERM:
			return status.Error(codes.PermissionDenied, "permission denied by container filesystem")
		case unix.EISDIR:
			return status.Error(codes.FailedPrecondition, "operation on a directory failed")
		}
	}
	return status.Error(codes.Internal, err.Error())
}

// rel converts a workspace-absolute path into a root-relative path for
// openat2. Only clean paths without '..' segments are accepted.
func (g *ContainerGuard) rel(p string) (string, error) {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return "", status.Error(codes.PermissionDenied, "path contains . or .. segments")
		}
	}
	root := g.grant.Root
	if p != root && !strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/") {
		return "", status.Error(codes.PermissionDenied, "path outside workspace root")
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(p, root), "/")
	if rel == "" {
		rel = "."
	}
	return rel, nil
}

func (g *ContainerGuard) rootFD() (int, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		return -1, status.Error(codes.FailedPrecondition, "guard closed")
	}
	return g.dirfd, nil
}

// openDirAt opens a directory without following a final symlink, relative to
// dirfd (pass rootFD() for workspace-root-relative lookups).
func (g *ContainerGuard) openDirAt(dirfd int, rel string) (int, error) {
	fd, err := openat2(dirfd, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, guardErr(err)
	}
	return fd, nil
}

// openParentAt opens rel's parent directory via openat2 and returns the
// basename, keeping the parent directory pinned by fd for subsequent ops.
func (g *ContainerGuard) openParentAt(dirfd int, rel string) (parentFD int, base string, err error) {
	dir := path.Dir(rel)
	base = path.Base(rel)
	if base == "." || base == "/" {
		return -1, "", status.Error(codes.PermissionDenied, "refusing operation on workspace root")
	}
	parentFD, err = g.openDirAt(dirfd, dir)
	return parentFD, base, err
}

func statFDAt(dirfd int, name string, follow bool) (FileInfo, error) {
	flags := uint64(unix.O_PATH | unix.O_CLOEXEC)
	if !follow {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := openat2(dirfd, name, flags, 0)
	if err != nil {
		return FileInfo{}, guardErr(err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return FileInfo{}, guardErr(err)
	}
	return statFromStatT(&st, name), nil
}

func statFromStatT(st *unix.Stat_t, name string) FileInfo {
	return FileInfo{
		Name:    name,
		Size:    st.Size,
		Mode:    statModeToFSMode(st.Mode),
		ModTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
		IsDir:   st.Mode&unix.S_IFMT == unix.S_IFDIR,
	}
}

func (g *ContainerGuard) ReadFile(p string) ([]byte, error) {
	rel, err := g.rel(p)
	if err != nil {
		return nil, err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return nil, err
	}
	fd, err := openat2(dirfd, rel, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, guardErr(err)
	}
	f := os.NewFile(uintptr(fd), path.Base(p))
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, guardErr(err)
	}
	if !fi.Mode().IsRegular() {
		return nil, status.Error(codes.PermissionDenied, "refusing to read non-regular file")
	}
	var r io.Reader = f
	if cap := g.grant.Limits.MaxFileBytes; cap > 0 {
		r = io.LimitReader(f, cap+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, guardErr(err)
	}
	if cap := g.grant.Limits.MaxFileBytes; cap > 0 && int64(len(data)) > cap {
		return nil, status.Errorf(codes.ResourceExhausted, "file exceeds grant max_file_bytes %d", cap)
	}
	return data, nil
}

func (g *ContainerGuard) WriteFile(p string, data []byte, perm fs.FileMode) error {
	if err := CheckGrantWrite(g.grant, p); err != nil {
		return err
	}
	rel, err := g.rel(p)
	if err != nil {
		return err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return err
	}
	if dir := path.Dir(rel); dir != "." && dir != "/" {
		if err := g.mkdirParentsRel(dir); err != nil {
			return err
		}
	}
	parentFD, base, err := g.openParentAt(dirfd, rel)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	_ = perm
	if perm == 0 {
		perm = 0o644
	}
	return writeAtomicAt(parentFD, base, data, perm)
}

func writeAtomicAt(parentFD int, base string, data []byte, perm fs.FileMode) error {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpName := ".yate-tmp-" + hex.EncodeToString(rnd[:])
	fd, err := openat2(parentFD, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, uint64(perm.Perm()))
	if err != nil {
		return guardErr(err)
	}
	f := os.NewFile(uintptr(fd), tmpName)
	if err := f.Chmod(perm.Perm()); err != nil {
		_ = f.Close()
		_ = unix.Unlinkat(parentFD, tmpName, 0)
		return guardErr(err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = unix.Unlinkat(parentFD, tmpName, 0)
		return guardErr(errors.Join(werr, cerr))
	}
	// Rename relative to the pinned parent fd: neither source nor destination
	// final components are dereferenced, and the parent directory cannot move.
	if err := unix.Renameat(parentFD, tmpName, parentFD, base); err != nil {
		_ = unix.Unlinkat(parentFD, tmpName, 0)
		return guardErr(err)
	}
	return nil
}

func (g *ContainerGuard) Append(p string, data []byte, perm fs.FileMode) error {
	if err := CheckGrantWrite(g.grant, p); err != nil {
		return err
	}
	rel, err := g.rel(p)
	if err != nil {
		return err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o644
	}
	fd, err := openat2(dirfd, rel, unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NONBLOCK, uint64(perm.Perm()))
	if err != nil {
		return guardErr(err)
	}
	f := os.NewFile(uintptr(fd), path.Base(p))
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return status.Error(codes.FailedPrecondition, "cannot append to non-regular file")
	}
	if _, err := f.Write(data); err != nil {
		return guardErr(err)
	}
	return nil
}

func (g *ContainerGuard) ReadRange(p string, offset, length int64) ([]byte, error) {
	if offset < 0 || length < 0 {
		return nil, status.Error(codes.InvalidArgument, "negative offset or length")
	}
	if length == 0 {
		return nil, nil
	}
	rel, err := g.rel(p)
	if err != nil {
		return nil, err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return nil, err
	}
	fd, err := openat2(dirfd, rel, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, guardErr(err)
	}
	f := os.NewFile(uintptr(fd), path.Base(p))
	defer f.Close()
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && err != io.EOF {
		return nil, guardErr(err)
	}
	return buf[:n], nil
}

func (g *ContainerGuard) Stat(p string, follow bool) (FileInfo, error) {
	rel, err := g.rel(p)
	if err != nil {
		return FileInfo{}, err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := statFDAt(dirfd, rel, follow)
	if err != nil {
		return FileInfo{}, err
	}
	fi.Name = path.Base(p)
	return fi, nil
}

func (g *ContainerGuard) ReadDir(p string) ([]FileInfo, error) {
	rel, err := g.rel(p)
	if err != nil {
		return nil, err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return nil, err
	}
	dfd, err := g.openDirAt(dirfd, rel)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dfd)
	f := os.NewFile(uintptr(dfd), ".")
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, guardErr(err)
	}
	out := make([]FileInfo, 0, len(entries))
	for _, e := range entries {
		info := FileInfo{Name: e.Name(), Mode: e.Type(), IsDir: e.IsDir()}
		if st, err := statFDAt(dfd, e.Name(), false); err == nil {
			info = st
			info.Name = e.Name()
		}
		out = append(out, info)
	}
	return out, nil
}

func (g *ContainerGuard) Remove(p string) error {
	if err := CheckGrantWrite(g.grant, p); err != nil {
		return err
	}
	rel, err := g.rel(p)
	if err != nil {
		return err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return err
	}
	parentFD, base, err := g.openParentAt(dirfd, rel)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	flags := 0
	if fi, err := statFDAt(parentFD, base, false); err == nil {
		if fi.IsDir {
			flags = unix.AT_REMOVEDIR
		}
	} else {
		return err
	}
	if err := unix.Unlinkat(parentFD, base, flags); err != nil {
		return guardErr(err)
	}
	return nil
}

func (g *ContainerGuard) RemoveAll(p string) error {
	if p == g.grant.Root {
		return status.Error(codes.PermissionDenied, "refusing to remove workspace root")
	}
	if err := CheckGrantWrite(g.grant, p); err != nil {
		return err
	}
	rel, err := g.rel(p)
	if err != nil {
		return err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return err
	}
	parentFD, base, err := g.openParentAt(dirfd, rel)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	return removeTreeAt(parentFD, base)
}

// removeTreeAt removes an entry relative to parentFD using only directory fds
// and Unlinkat. Symlinks are unlinked, never descended into.
func removeTreeAt(parentFD int, name string) error {
	subFD, err := openat2(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		// Regular file, symlink, or raced non-directory: unlink without descending.
		return guardUnlink(unix.Unlinkat(parentFD, name, 0))
	}
	f := os.NewFile(uintptr(subFD), name)
	entries, rerr := f.ReadDir(-1)
	if rerr != nil {
		_ = f.Close()
		return guardErr(rerr)
	}
	for _, e := range entries {
		if cerr := removeTreeAt(subFD, e.Name()); cerr != nil {
			_ = f.Close()
			return cerr
		}
	}
	_ = f.Close()
	return guardUnlink(unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR))
}

func guardUnlink(err error) error {
	if err != nil {
		return guardErr(err)
	}
	return nil
}

func (g *ContainerGuard) MkdirAll(p string, perm fs.FileMode) error {
	if err := CheckGrantWrite(g.grant, p); err != nil {
		return err
	}
	rel, err := g.rel(p)
	if err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o755
	}
	curFD, err := g.rootFD()
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	var chain []int
	defer func() {
		for _, fd := range chain {
			_ = unix.Close(fd)
		}
	}()
	lastCreated := false
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		lastCreated = false
		nextFD, oerr := openat2(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if oerr != nil {
			if oerr != unix.ENOENT {
				return guardErr(oerr)
			}
			if merr := unix.Mkdirat(curFD, seg, uint32(perm.Perm())); merr != nil && merr != unix.EEXIST {
				return guardErr(merr)
			}
			nextFD, oerr = openat2(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if oerr != nil {
				return guardErr(oerr)
			}
			lastCreated = true
		}
		chain = append(chain, nextFD)
		curFD = nextFD
	}
	// Match os.MkdirAll: apply perm to newly created directories, never
	// loosen or tighten the mode of a pre-existing directory.
	if lastCreated {
		if err := unix.Fchmod(curFD, uint32(perm.Perm())); err != nil {
			return guardErr(err)
		}
	}
	return nil
}

// mkdirParentsRel creates any missing parent directories (mode 0755) inside
// the workspace root without altering the mode of existing directories.
func (g *ContainerGuard) mkdirParentsRel(rel string) error {
	curFD, err := g.rootFD()
	if err != nil {
		return err
	}
	if rel == "." || rel == "/" {
		return nil
	}
	var chain []int
	defer func() {
		for _, fd := range chain {
			_ = unix.Close(fd)
		}
	}()
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		nextFD, oerr := openat2(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if oerr != nil {
			if oerr != unix.ENOENT {
				return guardErr(oerr)
			}
			if merr := unix.Mkdirat(curFD, seg, 0o755); merr != nil && merr != unix.EEXIST {
				return guardErr(merr)
			}
			nextFD, oerr = openat2(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if oerr != nil {
				return guardErr(oerr)
			}
		}
		chain = append(chain, nextFD)
		curFD = nextFD
	}
	return nil
}

func (g *ContainerGuard) Move(src, dst string) error {
	if err := CheckGrantWrite(g.grant, src); err != nil {
		return err
	}
	if err := CheckGrantWrite(g.grant, dst); err != nil {
		return err
	}
	sRel, err := g.rel(src)
	if err != nil {
		return err
	}
	dRel, err := g.rel(dst)
	if err != nil {
		return err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return err
	}
	sParent, sBase, err := g.openParentAt(dirfd, sRel)
	if err != nil {
		return err
	}
	defer unix.Close(sParent)
	dParent, dBase, err := g.openParentAt(dirfd, dRel)
	if err != nil {
		return err
	}
	defer unix.Close(dParent)
	err = unix.Renameat(sParent, sBase, dParent, dBase)
	if err == nil {
		return nil
	}
	if err != unix.EXDEV {
		return guardErr(err)
	}
	// croft bind-mounts writable roots separately; rename(2) across mountpoints
	// returns EXDEV. Fall back to copy + unlink for regular files (matching
	// coreutils mv semantics for the Workspace Move contract).
	if info, serr := g.Stat(src, false); serr == nil && info.IsDir {
		return status.Error(codes.FailedPrecondition, "Move across writable roots does not support directories")
	}
	data, rerr := g.ReadFile(src)
	if rerr != nil {
		return rerr
	}
	perm := fs.FileMode(0o644)
	if info, serr := g.Stat(src, false); serr == nil {
		perm = info.Mode.Perm()
	}
	if werr := g.WriteFile(dst, data, perm); werr != nil {
		return werr
	}
	return g.Remove(src)
}

func (g *ContainerGuard) Copy(src, dst string) error {
	data, err := g.ReadFile(src)
	if err != nil {
		return err
	}
	perm := fs.FileMode(0o644)
	if info, err := g.Stat(src, true); err == nil {
		perm = info.Mode.Perm()
	}
	return g.WriteFile(dst, data, perm)
}

func statModeToFSMode(m uint32) fs.FileMode { return linuxModeToFileMode(m) }

// Symlink creates a symlink at linkPath inside the workspace whose target
// also resolves lexically inside the workspace root.
func (g *ContainerGuard) Symlink(target, linkPath string) error {
	if err := CheckGrantWrite(g.grant, linkPath); err != nil {
		return err
	}
	rel, err := g.rel(linkPath)
	if err != nil {
		return err
	}
	resolved := target
	if !strings.HasPrefix(target, "/") {
		resolved = path.Join(path.Dir(linkPath), target)
	}
	if cleanResolved := path.Clean(resolved); cleanResolved != g.grant.Root && !strings.HasPrefix(cleanResolved, strings.TrimSuffix(g.grant.Root, "/")+"/") {
		return status.Error(codes.PermissionDenied, "symlink target points outside workspace root")
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return err
	}
	parentFD, base, err := g.openParentAt(dirfd, rel)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	if err := unix.Symlinkat(target, parentFD, base); err != nil {
		return guardErr(err)
	}
	return nil
}

// Readlink returns the link target without following it.
func (g *ContainerGuard) Readlink(p string) (string, error) {
	rel, err := g.rel(p)
	if err != nil {
		return "", err
	}
	dirfd, err := g.rootFD()
	if err != nil {
		return "", err
	}
	parentFD, base, err := g.openParentAt(dirfd, rel)
	if err != nil {
		return "", err
	}
	defer unix.Close(parentFD)
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(parentFD, base, buf)
	if err != nil {
		return "", guardErr(err)
	}
	return string(buf[:n]), nil
}
