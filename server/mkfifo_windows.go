//go:build windows

package server

import "errors"

func mkfifoVM(path string) error {
	return errors.New("VM-local FIFOs are only supported on Unix hosts")
}
