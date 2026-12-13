//go:build !windows

package main

import (
	"errors"
	"os"
)

func profileDir() (string, error) { return os.UserConfigDir() }

func tcpSnapshot() ([]connectionEndpoint, error) {
	return nil, errors.New("live TCP owner snapshots are available on Windows")
}
