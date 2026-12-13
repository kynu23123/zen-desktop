package main

import "net/netip"

type connectionEndpoint struct {
	PID  int        `json:"pid"`
	App  string     `json:"app,omitempty"`
	IP   netip.Addr `json:"destination_ip"`
	Port uint16     `json:"destination_port"`
}
