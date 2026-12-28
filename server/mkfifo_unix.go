//go:build unix

package server

import "syscall"

func mkfifoVM(path string) error {
	return syscall.Mkfifo(path, 0o600)
}
