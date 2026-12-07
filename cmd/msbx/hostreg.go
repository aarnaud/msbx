package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"msbx/internal/config"
	"msbx/internal/registry"
)

// hostRegistryEnsure: runtime: host's shared registry proxy (a host process
// started through the launcher). Same strictest-merge as container mode,
// over the running host-mode VMs.
func hostRegistryEnsure(ctx context.Context, dataDir string, r config.Registries) error {
	others := []config.Registries{r}
	if h, err := newHostRuntime(); err == nil {
		vms, _ := h.List(ctx, "msbx.role", "vm")
		var ids []string
		for _, v := range vms {
			if v.Running {
				ids = append(ids, v.Labels["msbx.id"])
			}
		}
		others = append(others, registry.RequestsOf(dataDir, ids)...)
	}
	merged := registry.Merge(others...)
	cfg, err := registry.RenderHostConfig(merged)
	if err != nil {
		return err
	}
	dir := filepath.Join(dataDir, "registry")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, "host-config.yaml")
	old, _ := os.ReadFile(path)
	if bytes.Equal(old, cfg) && hostRegistryHealthy(ctx) {
		return nil
	}
	if err := os.WriteFile(path, cfg, 0o644); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, "sudo", "-n", hostLauncher(), "host-registry", "--config", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("host registry proxy: %v: %s", err, strings.TrimSpace(string(out)))
	}
	for i := 0; i < 50; i++ {
		if hostRegistryHealthy(ctx) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("host registry proxy not healthy on %s:%d", registry.HostIP, registry.Port)
}

func hostRegistryHealthy(ctx context.Context) bool {
	c := http.Client{Timeout: time.Second}
	resp, err := c.Get(fmt.Sprintf("http://%s:%d/health", registry.HostIP, registry.Port))
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}
