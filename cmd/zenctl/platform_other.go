//go:build !windows

package main

import "errors"

func tcpSnapshot() ([]connectionEndpoint, error) {
	return nil, errors.New("live TCP owner snapshots are available on Windows")
}
