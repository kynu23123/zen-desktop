package process

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestOwnerLookupUsesBothAddressesAndPorts(t *testing.T) {
	t.Parallel()
	src, dst := [4]byte{127, 0, 0, 1}, [4]byte{127, 0, 0, 2}
	rows := make([]byte, 4+2*24)
	binary.LittleEndian.PutUint32(rows, 2)
	setIPv4Row(rows[4:28], src, [4]byte{127, 0, 0, 3}, 52017, 8079, 18)
	setIPv4Row(rows[28:], src, dst, 52017, 8079, 42)
	if got, err := matchIPv4Owner(rows, src, dst, 52017, 8079); got != 42 || err != nil {
		t.Fatalf("matching owner = %v (%v), want PID 42", got, err)
	}
	if _, err := matchIPv4Owner(rows, src, dst, 52017, 8080); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong destination port = %v, want no match", err)
	}
	setIPv4Row(rows[4:28], src, dst, 52017, 8079, 18)
	if _, err := matchIPv4Owner(rows, src, dst, 52017, 8079); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ambiguous socket = %v, want no match", err)
	}
}

func setIPv4Row(row []byte, src, dst [4]byte, srcPort, dstPort uint16, pid uint32) {
	binary.LittleEndian.PutUint32(row[:4], 5)
	copy(row[4:8], src[:])
	binary.BigEndian.PutUint16(row[8:10], srcPort)
	copy(row[12:16], dst[:])
	binary.BigEndian.PutUint16(row[16:18], dstPort)
	binary.LittleEndian.PutUint32(row[20:24], pid)
}
