package buffer

import (
	"errors"
	"github.com/sentineledr/sentineledr/agent/internal/model"
	"testing"
	"time"
)

func TestPersistenceAckAndLimit(t *testing.T) {
	dir := t.TempDir()
	q, err := Open(dir, 1024)
	if err != nil {
		t.Fatal(err)
	}
	e := model.Event{ID: "one", EndpointID: "host", Timestamp: time.Now(), Type: "PROCESS_START"}
	if err := q.Add(e); err != nil {
		t.Fatal(err)
	}
	q, err = Open(dir, 1024)
	if err != nil {
		t.Fatal(err)
	}
	items, err := q.Batch(10)
	if err != nil || len(items) != 1 || items[0].ID != "one" {
		t.Fatalf("batch: %+v %v", items, err)
	}
	if err := q.Ack(items); err != nil {
		t.Fatal(err)
	}
	items, _ = q.Batch(10)
	if len(items) != 0 {
		t.Fatal("ack did not remove event")
	}
	small, _ := Open(t.TempDir(), 1)
	if err := small.Add(e); !errors.Is(err, ErrFull) {
		t.Fatalf("wanted full: %v", err)
	}
	_, drops := small.Stats()
	if drops != 1 {
		t.Fatal("drop counter missing")
	}
}
