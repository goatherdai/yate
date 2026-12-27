package server

import (
	"strings"

	"github.com/goatherdai/yate/grant"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const maxBrokerHosts = 256

// EgressLowering lowers a grant's network posture onto the croft container
// network configuration. It is derived exclusively from the grant — a client
// cannot request host networking for a deny_all grant.
func EgressLowering(g grant.Grant) (network string, hosts []string, err error) {
	switch g.Egress {
	case grant.EgressDenyAll:
		if len(g.EgressHosts) != 0 {
			return "", nil, status.Error(codes.InvalidArgument, "deny_all grant carries egress hosts")
		}
		return "none", nil, nil
	case grant.EgressAllowAll:
		if len(g.EgressHosts) != 0 {
			return "", nil, status.Error(codes.InvalidArgument, "allow_all grant carries egress hosts")
		}
		// In a VM boundary "host" shares the VM's namespace, not the host OS's.
		return "host", nil, nil
	case grant.EgressBroker:
		if len(g.EgressHosts) > maxBrokerHosts {
			return "", nil, status.Errorf(codes.InvalidArgument, "broker host list exceeds %d entries", maxBrokerHosts)
		}
		for _, h := range g.EgressHosts {
			// croft's BrokerHosts are exact host names without ports.
			host := h
			if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i+1:], ".") {
				// Strip :port suffix when one is present.
				host = h[:i]
			}
			if strings.ContainsAny(host, "/@") || host == "" {
				return "", nil, status.Errorf(codes.InvalidArgument, "invalid broker host %q", h)
			}
			hosts = append(hosts, host)
		}
		return "broker", hosts, nil
	default:
		return "", nil, status.Errorf(codes.InvalidArgument, "unknown egress posture %q", g.Egress)
	}
}

// CheckGrantWrite enforces writable roots and deny patterns on a cleaned
// workspace-absolute path. Container file IO additionally enforces symlink-safe
// resolution at the kernel level.
func CheckGrantWrite(g grant.Grant, cleanAbs string) error {
	if !g.WriteAllowed(cleanAbs) {
		return status.Error(codes.PermissionDenied, "path outside grant writable roots or denied")
	}
	return nil
}

// CheckGrantRead enforces root containment on a read path.
func CheckGrantRead(g grant.Grant, cleanAbs string) error {
	if cleanAbs != g.Root && !strings.HasPrefix(cleanAbs, strings.TrimSuffix(g.Root, "/")+"/") {
		return status.Error(codes.PermissionDenied, "path outside grant root")
	}
	return nil
}
