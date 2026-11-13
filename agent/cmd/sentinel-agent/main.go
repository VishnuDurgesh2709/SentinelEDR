package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/sentineledr/sentineledr/agent/internal/buffer"
	"github.com/sentineledr/sentineledr/agent/internal/collector"
	"github.com/sentineledr/sentineledr/agent/internal/transport"
)

type Config struct {
	EndpointID    string `json:"endpoint_id"`
	BackendURL    string `json:"backend_url"`
	TokenFile     string `json:"token_file"`
	QueueDir      string `json:"queue_dir"`
	QueueMaxBytes int64  `json:"queue_max_bytes"`
	BatchSize     int    `json:"batch_size"`
}

func load(path string) (Config, error) {
	var c Config
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	if c.EndpointID == "" || c.TokenFile == "" || c.QueueDir == "" || c.BackendURL == "" {
		return c, errors.New("endpoint_id, token_file, queue_dir and backend_url are required")
	}
	if c.QueueMaxBytes <= 0 {
		c.QueueMaxBytes = 64 << 20
	}
	if c.BatchSize <= 0 || c.BatchSize > 1000 {
		c.BatchSize = 100
	}
	return c, nil
}

func run(ctx context.Context, cfg Config, log *slog.Logger) error {
	token, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return err
	}
	client, err := transport.New(cfg.BackendURL, string(bytesTrimSpace(token)))
	if err != nil {
		return err
	}
	queue, err := buffer.Open(cfg.QueueDir, cfg.QueueMaxBytes)
	if err != nil {
		return err
	}
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fmt.Errorf("boot ID: %w", err)
	}
	collectorErr := make(chan error, 1)
	go func() {
		collectorErr <- collector.Listen(ctx, cfg.EndpointID, string(bytesTrimSpace(bootID)), queue.Add, log)
	}()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	health := time.NewTicker(time.Minute)
	defer health.Stop()
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-collectorErr:
			return err
		case <-health.C:
			bytes, dropped := queue.Stats()
			log.Info("agent health", "queue_bytes", bytes, "queue_dropped", dropped, "goroutines", runtime.NumGoroutine())
		case <-ticker.C:
			batch, err := queue.Batch(cfg.BatchSize)
			if err != nil {
				log.Error("queue read", "error", err)
				continue
			}
			if len(batch) == 0 {
				backoff = time.Second
				continue
			}
			if err := client.Send(ctx, batch); err != nil {
				log.Warn("delivery failed", "error", err, "batch_size", len(batch))
				wait := backoff/2 + time.Duration(rand.Int63n(int64(backoff/2)+1))
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(wait):
				}
				if backoff < time.Minute {
					backoff *= 2
					if backoff > time.Minute {
						backoff = time.Minute
					}
				}
				continue
			}
			if err := queue.Ack(batch); err != nil {
				log.Error("queue ack", "error", err)
			}
			backoff = time.Second
		}
	}
}

func bytesTrimSpace(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}

func main() {
	path := flag.String("config", "/etc/sentineledr/agent.json", "agent configuration")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := load(*path)
	if err != nil {
		log.Error("configuration", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("agent starting", "endpoint_id", cfg.EndpointID)
	if err := run(ctx, cfg, log); err != nil {
		log.Error("agent stopped", "error", err)
		os.Exit(1)
	}
	log.Info("agent stopped")
}
