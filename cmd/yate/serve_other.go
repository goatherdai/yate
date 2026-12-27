//go:build !linux

package main

func runServePlatform(address, driverKind, image, imageDigest, containerdAddress, namespace string) error {
	return errServeLinuxOnly
}
