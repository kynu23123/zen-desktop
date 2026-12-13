package main

import (
	"os"

	"github.com/irbis-sh/zen-desktop/internal/process"
)

func profileDir() (string, error) { return os.UserCacheDir() }

func tcpSnapshot() ([]connectionEndpoint, error) {
	rows, err := process.TCPSnapshot()
	if err != nil {
		return nil, err
	}
	endpoints := make([]connectionEndpoint, 0, len(rows))
	for _, r := range rows {
		endpoints = append(endpoints, connectionEndpoint{PID: int(r.PID), App: r.App, IP: r.IP, Port: r.Port})
	}
	return endpoints, nil
}
