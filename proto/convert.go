package yateproto

import (
	"errors"

	"github.com/goatherdai/yate/grant"
)

var errMissingGrant = errors.New("missing grant")

// GrantToProto converts a validated yate grant onto the wire.
func GrantToProto(g grant.Grant) *Grant {
	return &Grant{
		Version:       int32(g.Version),
		Root:          g.Root,
		WritableRoots: append([]string(nil), g.WritableRoots...),
		DenyPatterns:  append([]string(nil), g.DenyPatterns...),
		Egress:        string(g.Egress),
		EgressHosts:   append([]string(nil), g.EgressHosts...),
		Limits: &Limits{
			CpuQuotaNanos:  g.Limits.CPUQuotaNanos,
			MemoryBytes:    g.Limits.MemoryBytes,
			Pids:           g.Limits.Pids,
			MaxOutputBytes: g.Limits.MaxOutputBytes,
			MaxFileBytes:   g.Limits.MaxFileBytes,
			MaxExecSeconds: g.Limits.MaxExecSeconds,
		},
		ImageDigest: g.ImageDigest,
		TtlNanos:    g.TTLNanos,
	}
}

// GrantFromProto converts a wire grant into the neutral schema and validates it.
func GrantFromProto(p *Grant) (grant.Grant, error) {
	if p == nil {
		return grant.Grant{}, errMissingGrant
	}
	var lim grant.Limits
	if p.Limits != nil {
		lim = grant.Limits{
			CPUQuotaNanos:  p.Limits.CpuQuotaNanos,
			MemoryBytes:    p.Limits.MemoryBytes,
			Pids:           p.Limits.Pids,
			MaxOutputBytes: p.Limits.MaxOutputBytes,
			MaxFileBytes:   p.Limits.MaxFileBytes,
			MaxExecSeconds: p.Limits.MaxExecSeconds,
		}
	}
	g := grant.Grant{
		Version:       int(p.Version),
		Root:          p.Root,
		WritableRoots: append([]string(nil), p.WritableRoots...),
		DenyPatterns:  append([]string(nil), p.DenyPatterns...),
		Egress:        grant.EgressPosture(p.Egress),
		EgressHosts:   append([]string(nil), p.EgressHosts...),
		Limits:        lim,
		ImageDigest:   p.ImageDigest,
		TTLNanos:      p.TtlNanos,
	}
	if err := g.Validate(); err != nil {
		return grant.Grant{}, err
	}
	return g, nil
}
