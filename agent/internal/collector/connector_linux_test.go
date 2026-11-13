//go:build linux

package collector

import (
	"encoding/binary"
	"testing"
)

func TestParseConnectorMessages(t *testing.T) {
	data := make([]byte, 68)
	binary.NativeEndian.PutUint32(data[0:4], uint32(len(data)))
	binary.NativeEndian.PutUint32(data[16:20], 1)
	binary.NativeEndian.PutUint32(data[20:24], 1)
	binary.NativeEndian.PutUint16(data[32:34], 32)
	binary.NativeEndian.PutUint32(data[36:40], eventExit)
	binary.NativeEndian.PutUint32(data[52:56], 123)
	binary.NativeEndian.PutUint32(data[60:64], 7)
	events, err := ParseConnectorMessages(data)
	if err != nil || len(events) != 1 || events[0].PID != 123 || *events[0].ExitCode != 7 {
		t.Fatalf("events %+v err %v", events, err)
	}
	data[0] = 255
	if _, err := ParseConnectorMessages(data); err == nil {
		t.Fatal("expected invalid length")
	}
}
