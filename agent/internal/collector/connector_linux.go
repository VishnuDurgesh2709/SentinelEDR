//go:build linux

package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"syscall"
	"time"

	"github.com/sentineledr/sentineledr/agent/internal/model"
	"github.com/sentineledr/sentineledr/agent/internal/process"
)

const netlinkConnector = 11
const eventExec uint32 = 2
const eventExit uint32 = 0x80000000

type ProcessSignal struct {
	Type     string
	PID      uint32
	ExitCode *uint32
}

// ParseConnectorMessages validates netlink and connector lengths before reading
// proc_event. Fork notifications are intentionally excluded: exec is the start
// semantic used by this agent.
func ParseConnectorMessages(data []byte) ([]ProcessSignal, error) {
	var result []ProcessSignal
	for len(data) >= 16 {
		length := int(binary.NativeEndian.Uint32(data[0:4]))
		if length < 16 || length > len(data) {
			return result, fmt.Errorf("invalid netlink length")
		}
		msg := data[:length]
		if len(msg) >= 36 {
			idx := binary.NativeEndian.Uint32(msg[16:20])
			val := binary.NativeEndian.Uint32(msg[20:24])
			cnLen := int(binary.NativeEndian.Uint16(msg[32:34]))
			if idx == 1 && val == 1 {
				if 36+cnLen > len(msg) {
					return result, fmt.Errorf("invalid connector length")
				}
				if cnLen >= 24 {
					p := msg[36 : 36+cnLen]
					switch binary.NativeEndian.Uint32(p[0:4]) {
					case eventExec:
						result = append(result, ProcessSignal{Type: "PROCESS_START", PID: binary.NativeEndian.Uint32(p[16:20])})
					case eventExit:
						if cnLen >= 32 {
							code := binary.NativeEndian.Uint32(p[24:28])
							result = append(result, ProcessSignal{Type: "PROCESS_EXIT", PID: binary.NativeEndian.Uint32(p[16:20]), ExitCode: &code})
						}
					}
				}
			}
		}
		aligned := (length + 3) &^ 3
		if aligned > len(data) {
			break
		}
		data = data[aligned:]
	}
	return result, nil
}

func Listen(ctx context.Context, endpointID, bootID string, submit func(model.Event) error, log *slog.Logger) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM, netlinkConnector)
	if err != nil {
		return fmt.Errorf("proc connector socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Pid: uint32(os.Getpid()), Groups: 1}); err != nil {
		return fmt.Errorf("proc connector bind: %w", err)
	}
	msg := make([]byte, 40)
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:6], 3)
	binary.NativeEndian.PutUint32(msg[12:16], uint32(os.Getpid()))
	binary.NativeEndian.PutUint32(msg[16:20], 1)
	binary.NativeEndian.PutUint32(msg[20:24], 1)
	binary.NativeEndian.PutUint16(msg[32:34], 4)
	binary.NativeEndian.PutUint32(msg[36:40], 1)
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("proc connector subscribe: %w", err)
	}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1})
	buf := make([]byte, 1<<16)
	identities := make(map[uint32]uint64)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.ENOBUFS) {
				log.Error("kernel event loss", "reason", "netlink_receive_overflow")
				continue
			}
			return fmt.Errorf("proc connector receive: %w", err)
		}
		signals, err := ParseConnectorMessages(buf[:n])
		if err != nil {
			log.Warn("invalid connector message", "error", err)
			continue
		}
		for _, signal := range signals {
			e := model.Event{ID: newID(), EndpointID: endpointID, Timestamp: time.Now().UTC(), Type: signal.Type, Source: "proc_connector", BootID: bootID, PID: signal.PID, ExitCode: signal.ExitCode}
			if signal.Type == "PROCESS_START" {
				_ = process.Enrich("/proc", &e)
				if e.StartTicks != nil {
					if len(identities) >= 100000 {
						log.Warn("process identity cache reset", "reason", "capacity_reached", "entries", len(identities))
						clear(identities)
					}
					identities[e.PID] = *e.StartTicks
				}
			} else if ticks, ok := identities[e.PID]; ok {
				e.StartTicks = &ticks
				delete(identities, e.PID)
			}
			if err := submit(e); err != nil {
				log.Error("event dropped", "reason", "queue_write_failed", "event_id", e.ID, "error", err)
			}
		}
	}
}
