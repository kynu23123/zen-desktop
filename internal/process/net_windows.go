package process

import (
	"encoding/binary"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

func findPIDByIP(srcPort, dstPort uint16, srcIP, dstIP net.IP) (PID, error) {
	src, dst := srcIP.To4(), dstIP.To4()
	if src == nil || dst == nil || srcPort == 0 || dstPort == 0 {
		return 0, ErrNotFound
	}
	table, err := ownerTable(windows.AF_INET)
	if err != nil {
		return 0, err
	}
	return matchIPv4Owner(table, [4]byte(src), [4]byte(dst), srcPort, dstPort)
}

func matchIPv4Owner(table []byte, src, dst [4]byte, srcPort, dstPort uint16) (PID, error) {
	const size = 24
	if len(table) < 4 {
		return 0, fmt.Errorf("short IPv4 TCP owner table")
	}
	count := binary.LittleEndian.Uint32(table[:4])
	if uint64(count) > uint64((len(table)-4)/size) {
		return 0, fmt.Errorf("truncated IPv4 TCP owner table")
	}
	var found PID
	for i := range int(count) {
		row := table[4+i*size : 4+(i+1)*size]
		if binary.LittleEndian.Uint32(row[:4]) != 5 ||
			[4]byte(row[4:8]) != src || [4]byte(row[12:16]) != dst ||
			binary.BigEndian.Uint16(row[8:10]) != srcPort || binary.BigEndian.Uint16(row[16:18]) != dstPort {
			continue
		}
		pid := PID(binary.LittleEndian.Uint32(row[20:24]))
		if found != 0 && found != pid {
			return 0, ErrNotFound
		}
		found = pid
	}
	if found == 0 {
		return 0, ErrNotFound
	}
	return found, nil
}
