//go:build !windows

package main

import "errors"

func (c cli) certificate(action string, args []string) error {
	return errors.New("terminal management of Zen's CA is available on Windows")
}
