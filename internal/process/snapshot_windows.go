package process

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

type TCPEndpoint struct {
	PID  PID        `json:"pid"`
	App  string     `json:"app,omitempty"`
	IP   netip.Addr `json:"destination_ip"`
	Port uint16     `json:"destination_port"`
}

// TCPSnapshot returns established IPv4 and IPv6 peer endpoints from the OS owner tables.
func TCPSnapshot() ([]TCPEndpoint, error) {
	entries := []TCPEndpoint{}
	names := make(map[PID]string)
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		table, err := ownerTable(family)
		if err != nil {
			return nil, err
		}
		entries, err = parseOwnerTable(entries, table, family, func(pid PID) string {
			if name, ok := names[pid]; ok {
				return name
			}
			path, err := pidExecutablePath(pid)
			if err == nil {
				names[pid] = strings.ToLower(filepath.Base(path))
			} else {
				names[pid] = ""
			}
			return names[pid]
		})
		if err != nil {
			return nil, err
		}
	}
	return entries, nil
}

func ownerTable(family uint32) ([]byte, error) {
	var size uint32
	ret := getExtendedTcpTable(nil, &size, false, family, tcpTableOwnerPidAll, 0)
	for attempts := 0; ret == uint32(windows.ERROR_INSUFFICIENT_BUFFER) && attempts < 6; attempts++ {
		if size < 4 || size > 32<<20 {
			return nil, fmt.Errorf("unexpected TCP table size: %d", size)
		}
		data := make([]byte, size)
		ret = getExtendedTcpTable(&data[0], &size, false, family, tcpTableOwnerPidAll, 0)
		if ret == 0 {
			return data, nil
		}
	}
	return nil, fmt.Errorf("read Windows TCP owner table: %w", syscall.Errno(ret))
}

func parseOwnerTable(dst []TCPEndpoint, data []byte, family uint32, app func(PID) string) ([]TCPEndpoint, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("short TCP table")
	}
	rowSize := 24
	if family == windows.AF_INET6 {
		rowSize = 56
	}
	count := binary.LittleEndian.Uint32(data[:4])
	if uint64(count) > uint64((len(data)-4)/rowSize) {
		return nil, fmt.Errorf("truncated TCP table rows")
	}
	for i := range int(count) {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		var ip netip.Addr
		var port uint16
		var pid PID
		if family == windows.AF_INET6 {
			if binary.LittleEndian.Uint32(row[48:52]) != 5 {
				continue
			}
			ip = netip.AddrFrom16([16]byte(row[24:40])).Unmap()
			if scope := binary.LittleEndian.Uint32(row[40:44]); scope != 0 && ip.Is6() {
				ip = ip.WithZone(fmt.Sprint(scope))
			}
			port = bits.ReverseBytes16(binary.LittleEndian.Uint16(row[44:46]))
			pid = PID(binary.LittleEndian.Uint32(row[52:56]))
		} else {
			if binary.LittleEndian.Uint32(row[:4]) != 5 {
				continue
			}
			ip = netip.AddrFrom4([4]byte(row[12:16]))
			port = bits.ReverseBytes16(binary.LittleEndian.Uint16(row[16:18]))
			pid = PID(binary.LittleEndian.Uint32(row[20:24]))
		}
		if ip.IsUnspecified() || port == 0 {
			continue
		}
		dst = append(dst, TCPEndpoint{PID: pid, App: app(pid), IP: ip, Port: port})
	}
	return dst, nil
}
