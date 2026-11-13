//go:build !linux

package collector

import (
	"context"
	"errors"
	"github.com/sentineledr/sentineledr/agent/internal/model"
	"log/slog"
)

func Listen(context.Context, string, string, func(model.Event) error, *slog.Logger) error {
	return errors.New("process connector requires Linux")
}
