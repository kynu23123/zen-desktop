//go:build !windows

package main

import (
	"context"
	"errors"
)

func (c cli) proxy(context.Context, []string) error {
	return errors.New("the headless HTTP/HTTPS proxy command is supported on Windows")
}
func (c cli) systemProxy(action string, args []string) error {
	return errors.New("Windows proxy settings are available on Windows")
}
