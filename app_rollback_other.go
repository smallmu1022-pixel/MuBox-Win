//go:build !windows

package main

import "fmt"

func launchRollbackHelper(installDir string) error {
	return fmt.Errorf("rollback is only supported on Windows")
}
