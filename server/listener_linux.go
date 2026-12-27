//go:build linux

package server

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

type peerCredListener struct {
	net.Listener
}

// WrapPeerCredListener wraps accepted Unix connections so RemoteAddr carries
// the connecting process's UID and PID from SO_PEERCRED.
func WrapPeerCredListener(lis net.Listener) net.Listener {
	return &peerCredListener{Listener: lis}
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return conn, nil
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var cred *unix.Ucred
	var ctrlErr error
	err = raw.Control(func(fd uintptr) {
		cred, ctrlErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil || ctrlErr != nil || cred == nil {
		_ = conn.Close()
		if err != nil {
			return nil, err
		}
		if ctrlErr != nil {
			return nil, ctrlErr
		}
		return nil, errors.New("SO_PEERCRED returned no credentials")
	}
	return &peerCredConn{
		Conn: conn,
		remote: &PeerIdentityAddr{
			NetName: "unix",
			AddrStr: conn.RemoteAddr().String(),
			UID:     cred.Uid,
			PID:     cred.Pid,
		},
	}, nil
}

type peerCredConn struct {
	net.Conn
	remote *PeerIdentityAddr
}

func (c *peerCredConn) RemoteAddr() net.Addr { return c.remote }
