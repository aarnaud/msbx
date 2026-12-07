package chapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestCreateBootAgainstFakeVMM(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ch.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/vmm.ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"v55.0"}`))
	})
	mux.HandleFunc("PUT /api/v1/vm.create", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /api/v1/vm.boot", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "VmBoot: already booted", http.StatusInternalServerError)
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	defer srv.Close()

	c := New(sock)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	err = c.Create(ctx, &VmConfig{
		Memory:  &MemoryConfig{Size: 512 << 20, Shared: true},
		Payload: PayloadConfig{Kernel: "/k", Cmdline: "quiet"},
		Disks:   []DiskConfig{{Path: "/d", Readonly: true, ImageType: "Raw"}},
		Vsock:   &VsockConfig{Cid: 3, Socket: "/v"},
		Console: &ConsoleConfig{Mode: "File", File: "/c"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Field names must match the OpenAPI schema of the pinned release.
	mem := got["memory"].(map[string]any)
	if mem["shared"] != true || mem["size"].(float64) != 512<<20 {
		t.Errorf("memory = %v", mem)
	}
	if got["payload"].(map[string]any)["kernel"] != "/k" {
		t.Errorf("payload = %v", got["payload"])
	}
	if got["vsock"].(map[string]any)["cid"].(float64) != 3 {
		t.Errorf("vsock = %v", got["vsock"])
	}
	if d := got["disks"].([]any)[0].(map[string]any); d["image_type"] != "Raw" || d["readonly"] != true {
		t.Errorf("disk = %v", d)
	}

	err = c.Boot(ctx)
	var apiErr *Error
	if err == nil || !asErr(err, &apiErr) || apiErr.Status != 500 {
		t.Fatalf("Boot error = %v", err)
	}
}

func asErr(err error, target **Error) bool {
	e, ok := err.(*Error)
	if ok {
		*target = e
	}
	return ok
}
