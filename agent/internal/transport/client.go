package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sentineledr/sentineledr/agent/internal/model"
)

type Client struct {
	URL, Token string
	HTTP       *http.Client
}

func New(url, token string) (*Client, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("backend URL must use HTTPS")
	}
	if token == "" {
		return nil, fmt.Errorf("agent token is required")
	}
	return &Client{URL: strings.TrimRight(url, "/") + "/api/v1/events/batch", Token: token, HTTP: &http.Client{Timeout: 15 * time.Second}}, nil
}

func (c *Client) Send(ctx context.Context, events []model.Event) error {
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("ingestion status %d", res.StatusCode)
	}
	return nil
}
