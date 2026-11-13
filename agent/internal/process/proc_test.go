package process

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/sentineledr/agent/internal/model"
)

func TestParseStat(t *testing.T) {
	data := []byte(statFixture("a tricky) name"))
	name, ppid, ticks, err := ParseStat(data)
	if err != nil || name != "a tricky) name" || ppid != 42 || ticks != 777 {
		t.Fatalf("got %q %d %d %v", name, ppid, ticks, err)
	}
	if _, _, _, err := ParseStat([]byte("bad")); err == nil {
		t.Fatal("expected malformed stat error")
	}
}

func statFixture(name string) string {
	fields := []string{"S", "42"}
	for i := 0; i < 17; i++ {
		fields = append(fields, "0")
	}
	fields = append(fields, "777", "0")
	return "123 (" + name + ") " + strings.Join(fields, " ")
}

func TestEnrich(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "123")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"stat": statFixture("test"), "cmdline": "/bin/test\x00--safe\x00", "status": "Uid:\t1000\t1000\nGid:\t1001\t1001\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e := model.Event{PID: 123}
	if err := Enrich(root, &e); err != nil {
		t.Fatal(err)
	}
	if e.StartTicks == nil || *e.StartTicks != 777 || e.UID == nil || *e.UID != 1000 || len(e.CommandLine) != 2 {
		t.Fatalf("bad enrichment: %+v", e)
	}
}
