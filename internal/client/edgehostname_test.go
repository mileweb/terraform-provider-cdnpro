package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEdgeHostnameOutcome(t *testing.T) {
	history := func(status string) []EdgeHostnameEvent { return []EdgeHostnameEvent{{Status: status}} }
	cases := []struct {
		name string
		view EdgeHostnameView
		want Outcome
	}{
		{"status wins over history", EdgeHostnameView{Status: "updating", History: history("succeeded")}, Pending},
		{"active", EdgeHostnameView{Status: "active"}, Succeeded},
		{"error", EdgeHostnameView{Status: "error"}, Failed},
		{"no status, pending history", EdgeHostnameView{History: history("inprogress")}, Pending},
		{"no status, failed history", EdgeHostnameView{History: history("failed")}, Failed},
		{"unknown status, succeeded history", EdgeHostnameView{Status: "paused", History: history("succeeded")}, Succeeded},
		{"no status, no history", EdgeHostnameView{}, Succeeded},
	}
	for _, c := range cases {
		if got := c.view.Outcome(); got != c.want {
			t.Errorf("%s: Outcome() = %v, want %v", c.name, got, c.want)
		}
	}
}

// edgeHostnameServer answers successive GETs with the given bodies, repeating
// the last one; an empty body is a 404.
func edgeHostnameServer(t *testing.T, bodies ...string) *Client {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := bodies[min(calls, len(bodies)-1)]
		calls++
		w.Header().Set("Content-Type", "application/json")
		if body == "" {
			w.WriteHeader(http.StatusNotFound)
			body = `{"code":"InvalidEdgeHostname","message":"not found"}`
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{Server: srv.URL, APIUser: "user", APIKey: "key"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var fastPoll = PollConfig{Interval: time.Millisecond, Timeout: 10 * time.Second}

func TestWaitForEdgeHostname(t *testing.T) {
	c := edgeHostnameServer(t, `{"status":"creating"}`, `{"status":"active"}`)
	view, _, err := c.WaitForEdgeHostname(context.Background(), "a.example.com", fastPoll)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != "active" {
		t.Errorf("status = %q, want active", view.Status)
	}
}

func TestWaitForEdgeHostnameError(t *testing.T) {
	cases := map[string]string{
		`{"status":"error","history":[{"operation":"update","status":"failed","statusDetails":"boom"}]}`: "edge hostname a.example.com: update failed: boom",
		`{"status":"error"}`: "edge hostname a.example.com: operation failed",
	}
	for body, want := range cases {
		c := edgeHostnameServer(t, body)
		_, _, err := c.WaitForEdgeHostname(context.Background(), "a.example.com", fastPoll)
		var failed *EdgeHostnameFailedError
		if !errors.As(err, &failed) || err.Error() != want {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}

func TestWaitForEdgeHostnameDeletion(t *testing.T) {
	c := edgeHostnameServer(t, `{"status":"deleting"}`, "")
	if err := c.WaitForEdgeHostnameDeletion(context.Background(), "a.example.com", fastPoll); err != nil {
		t.Fatal(err)
	}

	c = edgeHostnameServer(t, `{"status":"deleting"}`, `{"status":"error"}`)
	err := c.WaitForEdgeHostnameDeletion(context.Background(), "a.example.com", fastPoll)
	var failed *EdgeHostnameFailedError
	if !errors.As(err, &failed) {
		t.Fatalf("err = %v, want EdgeHostnameFailedError", err)
	}
}
