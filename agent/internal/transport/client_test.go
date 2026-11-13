package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sentineledr/sentineledr/agent/internal/model"
)

func TestNewRequiresTLSAndToken(t *testing.T) {
	if _, err := New("http://localhost", "token"); err == nil {
		t.Fatal("HTTP accepted")
	}
	if _, err := New("https://localhost", ""); err == nil {
		t.Fatal("empty token accepted")
	}
}

func TestSendBatch(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/events/batch" || r.Header.Get("Authorization") != "Bearer secret" {
			t.Errorf("unexpected request: %s %s", r.URL.Path, r.Header.Get("Authorization"))
		}
		var body struct {
			Events []model.Event `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Events) != 1 || body.Events[0].ID != "event1" {
			t.Errorf("unexpected body: %+v %v", body, err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	c, err := New(server.URL, "secret")
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = server.Client()
	if err := c.Send(context.Background(), []model.Event{{ID: "event1"}}); err != nil {
		t.Fatal(err)
	}
}
