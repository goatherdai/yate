package server

import (
	"fmt"
	"path"
	"runtime"
	"sort"
	"strings"

	croftadapter "github.com/goatherdai/goatherd-runtime/sandbox/croft"
	"github.com/goatherdai/yate/grant"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// execCapabilities are the capabilities allowed inside a yate container exec.
// CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE, CAP_SYS_RAWIO and friends are
// deliberately absent so a guest cannot remount its workspace or tamper with
// VM processes. (croft applies an equivalent exec capability set plus seccomp.)
var execCapabilities = []string{
	"CAP_CHOWN",
	"CAP_DAC_OVERRIDE",
	"CAP_FSETID",
	"CAP_FOWNER",
	"CAP_MKNOD",
	"CAP_NET_RAW",
	"CAP_SETGID",
	"CAP_SETUID",
	"CAP_SETFCAP",
	"CAP_SETPCAP",
	"CAP_NET_BIND_SERVICE",
	"CAP_SYS_CHROOT",
	"CAP_KILL",
	"CAP_AUDIT_WRITE",
}

// deniedSeccompSyscalls are high-value exploit primitives blocked by yate's
// baseline seccomp profile. croft's default profile denies a superset of these.
var deniedSeccompSyscalls = []string{
	"mount", "umount2", "pivot_root", "chroot",
	"init_module", "finit_module", "delete_module",
	"kexec_load", "kexec_file_load", "reboot",
	"bpf", "perf_event_open", "userfaultfd",
	"io_uring_setup", "io_uring_enter", "io_uring_register",
	"ptrace", "process_vm_readv", "process_vm_writev", "process_madvise", "pidfd_getfd",
	"open_by_handle_at", "name_to_handle_at", "setns", "unshare",
}

// LoweredConfig is yate's single-source-of-truth lowering of a grant into the
// croft container shape plus a canonical OCI containment profile. No field
// comes from a client-supplied OCI spec or containerd option.
type LoweredConfig struct {
	AdapterConfig croftadapter.Config
	OCISpec       *specs.Spec
}

// LowerGrantToOCI maps a validated grant onto croft's Config and a canonical
// OCI spec expressing the same containment contract (read-only rootfs, granted
// writable mounts, network namespace posture, seccomp and cgroup limits).
//
// stageDir and fifoDir must already be validated VM-local paths.
func LowerGrantToOCI(
	g grant.Grant,
	imageRef string,
	containerdAddress string,
	namespace string,
	fifoDir string,
	stageDir string,
) (*LoweredConfig, error) {
	if err := g.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, fmt.Sprintf("invalid grant: %v", err))
	}
	if imageRef == "" {
		return nil, status.Error(codes.Internal, "image reference must come from server config")
	}
	network, brokerHosts, err := EgressLowering(g)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{fifoDir, stageDir} {
		for _, prefix := range hostMountPrefixes {
			if dir == prefix || strings.HasPrefix(dir, prefix+"/") {
				return nil, status.Errorf(codes.PermissionDenied, "FIFO/staging path %q lies under host mount %q", dir, prefix)
			}
		}
	}

	var limits *croftadapter.Limits
	l := g.Limits
	if l.CPUQuotaNanos != 0 || l.MemoryBytes != 0 || l.Pids != 0 {
		limits = &croftadapter.Limits{
			CPUQuota:    l.CPUQuotaNanos / 1000, // CPU-time nanos per 100ms period -> microseconds
			MemoryBytes: l.MemoryBytes,
			Pids:        l.Pids,
		}
	}

	adapterCfg := croftadapter.Config{
		Address:        containerdAddress,
		Namespace:      namespace,
		Image:          imageRef,
		Workdir:        g.Root,
		FIFODir:        fifoDir,
		StagingDir:     stageDir,
		WritableRoots:  append([]string(nil), g.WritableRoots...),
		MaskWorkspace:  len(g.WritableRoots) == 0,
		Limits:         limits,
		Network:        network,
		BrokerHosts:    brokerHosts,
		MaxOutputBytes: int(l.MaxOutputBytes),
	}
	// Snapshotter and address are server-configured; set separately below if needed.

	spec := buildGrantOCISpec(g, network, brokerHosts)
	if err := VerifyOCISpec(spec, g); err != nil {
		return nil, err
	}
	return &LoweredConfig{AdapterConfig: adapterCfg, OCISpec: spec}, nil
}

func buildGrantOCISpec(g grant.Grant, network string, brokerHosts []string) *specs.Spec {
	namespaces := []specs.LinuxNamespace{{Type: specs.PIDNamespace}}
	if network != "host" {
		// deny_all and broker both unshare the network namespace; broker uses a
		// VM-side proxy broker, never the VM's external network stack.
		namespaces = append(namespaces, specs.LinuxNamespace{Type: specs.NetworkNamespace})
	}

	res := &specs.LinuxResources{}
	if g.Limits.CPUQuotaNanos > 0 {
		q := g.Limits.CPUQuotaNanos / 1000
		p := uint64(100000)
		res.CPU = &specs.LinuxCPU{Quota: &q, Period: &p}
	}
	if g.Limits.MemoryBytes > 0 {
		m := g.Limits.MemoryBytes
		res.Memory = &specs.LinuxMemory{Limit: &m}
	}
	if g.Limits.Pids > 0 {
		p := g.Limits.Pids
		res.Pids = &specs.LinuxPids{Limit: &p}
	}

	seccomp := &specs.LinuxSeccomp{
		DefaultAction: specs.ActAllow,
		Architectures: []specs.Arch{nativeSeccompArch()},
	}
	seccomp.Syscalls = deniedSeccompSyscallsSpec()

	mounts := []specs.Mount{
		{Destination: "/proc", Type: "proc", Source: "proc"},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
	}
	// Mounts describe the workspace containment view: rootfs is read-only and
	// only granted writable roots appear as rw bind mounts. In the croft-backed
	// implementation no host worktree is bind-mounted at all: the workspace is
	// shaped inside the container's own overlayfs mount namespace via bind/remount
	// over its own layer, with staging isolated to a private VM dir.
	if !grantCoversRoot(g) {
		mounts = append(mounts, specs.Mount{
			Destination: g.Root,
			Type:        "bind",
			Source:      g.Root,
			Options:     []string{"rbind", "ro"},
		})
	}
	for _, w := range sortedCopy(g.WritableRoots) {
		mounts = append(mounts, specs.Mount{
			Destination: w,
			Type:        "bind",
			Source:      w,
			Options:     []string{"rbind", "rw"},
		})
	}

	caps := append([]string(nil), execCapabilities...)
	return &specs.Spec{
		Version: specs.Version,
		Process: &specs.Process{
			User:            specs.User{UID: 0, GID: 0},
			Cwd:             g.Root,
			Capabilities:    &specs.LinuxCapabilities{Effective: caps, Bounding: caps, Permitted: caps},
			NoNewPrivileges: true,
		},
		Root:   &specs.Root{Path: "rootfs", Readonly: true},
		Mounts: mounts,
		Linux: &specs.Linux{
			Namespaces: namespaces,
			Resources:  res,
			Seccomp:    seccomp,
		},
	}
}

func nativeSeccompArch() specs.Arch {
	if runtime.GOARCH == "arm64" {
		return specs.ArchAARCH64
	}
	return specs.ArchX86_64
}

func deniedSeccompSyscallsSpec() []specs.LinuxSyscall {
	out := make([]specs.LinuxSyscall, 0, len(deniedSeccompSyscalls))
	for _, name := range deniedSeccompSyscalls {
		out = append(out, specs.LinuxSyscall{
			Names:    []string{name},
			Action:   specs.ActErrno,
			ErrnoRet: uintPtr(1), // EPERM
		})
	}
	return out
}

func uintPtr(u uint) *uint { return &u }

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// VerifyOCISpec checks an OCI spec against a grant's containment invariants.
// It fails closed on missing fields (nil Linux/Process/Root), privileged
// capabilities, host namespaces, host-mount binds, or missing seccomp/limits.
func VerifyOCISpec(spec *specs.Spec, g grant.Grant) error {
	if spec == nil || spec.Process == nil || spec.Root == nil || spec.Linux == nil {
		return status.Error(codes.PermissionDenied, "incomplete OCI spec")
	}
	// Rootfs must be read-only at the spec root level.
	if !spec.Root.Readonly {
		return status.Error(codes.PermissionDenied, "OCI rootfs is not read-only")
	}
	if spec.Process.Capabilities != nil {
		allCaps := append([]string{}, spec.Process.Capabilities.Effective...)
		allCaps = append(allCaps, spec.Process.Capabilities.Bounding...)
		allCaps = append(allCaps, spec.Process.Capabilities.Ambient...)
		for _, c := range allCaps {
			if isDangerousCap(c) {
				return status.Errorf(codes.PermissionDenied, "disallowed capability %s in OCI spec", c)
			}
		}
	}
	if !spec.Process.NoNewPrivileges {
		return status.Error(codes.PermissionDenied, "NoNewPrivileges not set")
	}
	if spec.Linux.Seccomp == nil || len(spec.Linux.Seccomp.Syscalls) == 0 {
		return status.Error(codes.PermissionDenied, "seccomp profile missing or empty")
	}

	// Namespace posture: deny_all and broker require an unshared network
	// namespace; only allow_all may omit NetworkNamespace.
	hasNetNS := false
	for _, ns := range spec.Linux.Namespaces {
		if ns.Type == specs.NetworkNamespace {
			hasNetNS = true
		}
		if ns.Type == specs.UserNamespace {
			return status.Error(codes.PermissionDenied, "user namespace is not permitted")
		}
	}
	if g.Egress != grant.EgressAllowAll && !hasNetNS {
		return status.Error(codes.PermissionDenied, "network namespace must be unshared for non-allow_all egress")
	}
	if g.Egress != grant.EgressAllowAll {
		// Additionally forbid host pid/ipc namespace sharing (Paths equal host path).
		for _, ns := range spec.Linux.Namespaces {
			if (ns.Type == specs.PIDNamespace || ns.Type == specs.IPCNamespace) && ns.Path != "" {
				return status.Error(codes.PermissionDenied, "host namespace path reference is not permitted")
			}
		}
	}

	// Mounts: no client/host bind mounts outside workspace or private staging,
	// and no writable bind mount outside granted writable roots.
	for _, m := range spec.Mounts {
		if m.Type != "bind" {
			continue
		}
		if isHostSecretPath(m.Source) || isHostSecretPath(m.Destination) {
			return status.Errorf(codes.PermissionDenied, "host-sensitive bind mount %s -> %s refused", m.Source, m.Destination)
		}
		if strings.HasPrefix(m.Destination, g.Root) {
			if path.Clean(m.Destination) == path.Clean(g.Root) {
				// Root destination may be rw only when the grant explicitly
				// covers the whole workspace root.
				if hasOption(m.Options, "rw") && !grantCoversRoot(g) {
					return status.Error(codes.PermissionDenied, "workspace root bind mount is writable without a root write grant")
				}
				continue
			}
			allowed := false
			for _, w := range g.WritableRoots {
				if m.Destination == w || strings.HasPrefix(m.Destination, w+"/") {
					allowed = true
				}
			}
			if hasOption(m.Options, "rw") && !allowed {
				return status.Errorf(codes.PermissionDenied, "writable bind mount %s outside granted writable roots", m.Destination)
			}
		} else if hasOption(m.Options, "rw") {
			return status.Errorf(codes.PermissionDenied, "writable bind mount %s outside workspace root", m.Destination)
		}
	}

	// Resource limits: a bounded grant must carry matching cgroup limits.
	if spec.Linux.Resources != nil {
		r := spec.Linux.Resources
		if g.Limits.MemoryBytes > 0 {
			if r.Memory == nil || r.Memory.Limit == nil || *r.Memory.Limit > g.Limits.MemoryBytes {
				return status.Error(codes.PermissionDenied, "cgroup memory limit exceeds or missing vs grant")
			}
		}
		if g.Limits.Pids > 0 {
			if r.Pids == nil || r.Pids.Limit == nil || *r.Pids.Limit == 0 || *r.Pids.Limit > g.Limits.Pids {
				return status.Error(codes.PermissionDenied, "cgroup pids limit exceeds or missing vs grant")
			}
		}
	} else if g.Limits.MemoryBytes > 0 || g.Limits.Pids > 0 || g.Limits.CPUQuotaNanos > 0 {
		return status.Error(codes.PermissionDenied, "cgroup resources missing")
	}
	return nil
}

func grantCoversRoot(g grant.Grant) bool {
	for _, w := range g.WritableRoots {
		if path.Clean(w) == path.Clean(g.Root) {
			return true
		}
	}
	return false
}

func hasOption(opts []string, want string) bool {
	for _, o := range opts {
		if o == want {
			return true
		}
	}
	return false
}

func isDangerousCap(c string) bool {
	switch strings.ToUpper(c) {
	case "CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_PTRACE",
		"CAP_SYS_BOOT", "CAP_SYS_TIME", "CAP_AUDIT_CONTROL", "CAP_SYSLOG",
		"CAP_DAC_READ_SEARCH", "CAP_MAC_ADMIN", "CAP_MAC_OVERRIDE", "CAP_LINUX_IMMUTABLE":
		return true
	}
	return false
}

func isHostSecretPath(p string) bool {
	p = path.Clean(p)
	for _, prefix := range []string{"/Users", "/home", "/root", "/etc", "/var/run", "/run/containerd", "/proc", "/sys"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}
