//go:build !linux

package main

func runServePlatform(o serveOptions) error {
	return errServeLinuxOnly
}
