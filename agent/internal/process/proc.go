package process

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sentineledr/sentineledr/agent/internal/model"
)

// ParseStat handles parentheses and spaces inside comm. Fields after the last
// closing parenthesis are Linux stat fields 3 onward.
func ParseStat(data []byte) (name string, ppid uint32, startTicks uint64, err error) {
	s := string(data)
	left, right := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if left < 0 || right <= left {
		return "", 0, 0, fmt.Errorf("malformed proc stat")
	}
	fields := strings.Fields(s[right+1:])
	if len(fields) < 20 {
		return "", 0, 0, fmt.Errorf("short proc stat")
	}
	p, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return "", 0, 0, fmt.Errorf("ppid: %w", err)
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return "", 0, 0, fmt.Errorf("start ticks: %w", err)
	}
	return s[left+1 : right], uint32(p), start, nil
}

func Enrich(root string, event *model.Event) error {
	base := filepath.Join(root, strconv.FormatUint(uint64(event.PID), 10))
	stat, err := os.ReadFile(filepath.Join(base, "stat"))
	if err != nil {
		return err
	}
	name, ppid, ticks, err := ParseStat(stat)
	if err != nil {
		return err
	}
	event.Name, event.PPID, event.StartTicks = name, &ppid, &ticks
	if exe, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
		event.Executable = exe
	}
	if cmd, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil {
		for _, arg := range bytes.Split(bytes.TrimRight(cmd, "\x00"), []byte{0}) {
			if len(arg) > 0 {
				event.CommandLine = append(event.CommandLine, string(arg))
			}
		}
	}
	if status, err := os.ReadFile(filepath.Join(base, "status")); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			parts := strings.Fields(line)
			if len(parts) < 2 {
				continue
			}
			n, parseErr := strconv.ParseUint(parts[1], 10, 32)
			if parseErr != nil {
				continue
			}
			switch parts[0] {
			case "Uid:":
				v := uint32(n)
				event.UID = &v
			case "Gid:":
				v := uint32(n)
				event.GID = &v
			}
		}
	}
	if ppid > 0 {
		if parentStat, err := os.ReadFile(filepath.Join(root, strconv.FormatUint(uint64(ppid), 10), "stat")); err == nil {
			if _, _, parentTicks, err := ParseStat(parentStat); err == nil {
				event.ParentStartTicks = &parentTicks
			}
		}
		if exe, err := os.Readlink(filepath.Join(root, strconv.FormatUint(uint64(ppid), 10), "exe")); err == nil {
			event.ParentExecutable = exe
		}
	}
	return nil
}
