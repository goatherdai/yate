//go:build !linux

package server

import "net"

// WrapPeerCredListener is a no-op off Linux (SO_PEERCRED is Linux-specific).
func WrapPeerCredListener(lis net.Listener) net.Listener {
	return lis
}
