package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"msbx/internal/access"
)

// The --json documents are an interface: lists are [], unset times null,
// and nothing unexported leaks.
func TestJSONShapes(t *testing.T) {
	b, _ := json.Marshal(struct {
		A []string `json:"a"`
	}{nonNil([]string(nil))})
	if string(b) != `{"a":[]}` {
		t.Fatalf("nonNil: %s", b)
	}

	r := requestJSON{Request: access.Request{ID: "r1", Host: "example.com", Port: 443, Status: access.Pending, Created: time.Unix(0, 0).UTC()},
		Target: "example.com:443", Addrs: []string{}, Notes: []string{}}
	b, _ = json.Marshal(r)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["decided"] != nil || m["expires_at"] != nil {
		t.Fatalf("unset times must be null: %s", b)
	}
	if m["created"] != "1970-01-01T00:00:00Z" || m["status"] != "pending" || m["target"] != "example.com:443" {
		t.Fatalf("request: %s", b)
	}

	b, _ = json.Marshal(vmRow{Name: "x", State: "running", hvState: "Running"})
	if strings.Contains(string(b), "Running") || !strings.Contains(string(b), `"sessions":null`) {
		t.Fatalf("vmRow: %s", b)
	}
}
