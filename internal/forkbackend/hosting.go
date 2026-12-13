package forkbackend

import (
	"errors"
	"net/netip"
	"strings"
)

type HostingRecord struct {
	Prefix       netip.Prefix `json:"prefix"`
	ASN          uint32       `json:"asn,omitempty"`
	Organization string       `json:"organization,omitempty"`
	Region       string       `json:"approximate_region,omitempty"`
	Source       string       `json:"source"`
}

func ValidateHosting(records []HostingRecord) error {
	if len(records) > 10000 {
		return errors.New("offline hosting table exceeds 10000 prefixes")
	}
	seen := make(map[netip.Prefix]bool, len(records))
	for _, r := range records {
		if !r.Prefix.IsValid() || r.Prefix != r.Prefix.Masked() || seen[r.Prefix] || strings.TrimSpace(r.Source) == "" {
			return errors.New("hosting records need a unique canonical IP prefix and a source")
		}
		seen[r.Prefix] = true
	}
	return nil
}

func InferHosting(ip netip.Addr, records []HostingRecord) *HostingRecord {
	ip = ip.WithZone("").Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return nil
	}
	var found *HostingRecord
	for i := range records {
		r := &records[i]
		if (found == nil || r.Prefix.Bits() > found.Prefix.Bits()) && r.Prefix.Contains(ip) {
			found = r
		}
	}
	return found
}
