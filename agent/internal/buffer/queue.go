package buffer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/sentineledr/sentineledr/agent/internal/model"
)

var ErrFull = errors.New("persistent queue disk limit reached")

type Queue struct {
	mu       sync.Mutex
	dir      string
	maxBytes int64
	bytes    int64
	dropped  uint64
}

func Open(dir string, maxBytes int64) (*Queue, error) {
	if maxBytes <= 0 {
		return nil, errors.New("maxBytes must be positive")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	q := &Queue{dir: dir, maxBytes: maxBytes}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			info, err := e.Info()
			if err != nil {
				return nil, err
			}
			q.bytes += info.Size()
		}
	}
	return q, nil
}

func (q *Queue) Add(e model.Event) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.bytes+int64(len(data)) > q.maxBytes {
		q.dropped++
		return ErrFull
	}
	tmp, err := os.CreateTemp(q.dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	name := filepath.Join(q.dir, e.ID+".json")
	if _, err := os.Stat(name); err == nil {
		return fmt.Errorf("duplicate event ID %s", e.ID)
	}
	if err := os.Rename(tmp.Name(), name); err != nil {
		return err
	}
	q.bytes += int64(len(data))
	return nil
}

func (q *Queue) Batch(limit int) ([]model.Event, error) {
	if limit <= 0 {
		return nil, errors.New("limit must be positive")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var events []model.Event
	for _, name := range names {
		if len(events) == limit {
			break
		}
		data, err := os.ReadFile(filepath.Join(q.dir, name))
		if err != nil {
			return nil, err
		}
		var e model.Event
		if err := json.Unmarshal(data, &e); err != nil {
			return nil, fmt.Errorf("queue event %s: %w", name, err)
		}
		events = append(events, e)
	}
	return events, nil
}

func (q *Queue) Ack(events []model.Event) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, e := range events {
		name := filepath.Join(q.dir, e.ID+".json")
		info, err := os.Stat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := os.Remove(name); err != nil {
			return err
		}
		q.bytes -= info.Size()
	}
	return nil
}

func (q *Queue) Stats() (bytes int64, dropped uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes, q.dropped
}
