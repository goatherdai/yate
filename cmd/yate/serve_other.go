//go:build !linux

package main

import "context"

func runServePlatform(ctx context.Context, o serveOptions) error {
	return errServeLinuxOnly
}
