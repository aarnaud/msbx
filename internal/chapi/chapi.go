// Package chapi is a minimal client for the Cloud Hypervisor REST API over its
// Unix socket. Field names follow vmm/src/api/openapi/cloud-hypervisor.yaml of
// the pinned release (copy in docs/verified/).
package chapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

type Client struct {
	http *http.Client
}

func New(socketPath string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives: true,
	}
	return &Client{http: &http.Client{Transport: tr, Timeout: 30 * time.Second}}
}

// Error is returned for non-2xx answers from the VMM.
type Error struct {
	Endpoint string
	Status   int
	Body     string
}

func (e *Error) Error() string {
	return fmt.Sprintf("cloud-hypervisor %s: HTTP %d: %s", e.Endpoint, e.Status, e.Body)
}

func (c *Client) do(ctx context.Context, method, endpoint string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost/api/v1/"+endpoint, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cloud-hypervisor %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return &Error{Endpoint: endpoint, Status: resp.StatusCode, Body: string(bytes.TrimSpace(b))}
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (c *Client) Ping(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "vmm.ping", nil, nil)
}
func (c *Client) Create(ctx context.Context, cfg *VmConfig) error {
	return c.do(ctx, http.MethodPut, "vm.create", cfg, nil)
}
func (c *Client) Boot(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "vm.boot", nil, nil)
}
func (c *Client) Pause(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "vm.pause", nil, nil)
}
func (c *Client) Resume(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "vm.resume", nil, nil)
}

// ResizeDisk grows (or shrinks) a disk by its id; CH resizes the file and
// signals the capacity change to the guest.
func (c *Client) ResizeDisk(ctx context.Context, id string, bytes int64) error {
	return c.do(ctx, http.MethodPut, "vm.resize-disk", map[string]any{"id": id, "desired_size": bytes}, nil)
}

// AddFs hot-plugs a virtio-fs device (PCI hotplug; the guest kernel needs
// CONFIG_HOTPLUG_PCI_ACPI). CH connects to the vhost-user socket at once.
func (c *Client) AddFs(ctx context.Context, fs FsConfig) error {
	return c.do(ctx, http.MethodPut, "vm.add-fs", fs, nil)
}

// RemoveDevice hot-unplugs a device by id (ACPI eject: completes when the
// guest releases it).
func (c *Client) RemoveDevice(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPut, "vm.remove-device", map[string]string{"id": id}, nil)
}

func (c *Client) Shutdown(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "vm.shutdown", nil, nil)
}
func (c *Client) ShutdownVMM(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "vmm.shutdown", nil, nil)
}

// Info returns the raw vm.info document; State is the only field msbx relies on.
func (c *Client) Info(ctx context.Context) (*VmInfo, error) {
	var v VmInfo
	if err := c.do(ctx, http.MethodGet, "vm.info", nil, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// BalloonStats returns the cached virtio-balloon statistics and asks the
// guest for fresh ones (LastUpdate is 0 before the first report).
func (c *Client) BalloonStats(ctx context.Context) (*BalloonStatsResponse, error) {
	var v BalloonStatsResponse
	if err := c.do(ctx, http.MethodGet, "vm.balloon-stats", nil, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

type BalloonStatsResponse struct {
	BalloonActual int64        `json:"balloon_actual"`
	LastUpdate    int64        `json:"last_update"` // host unix ms
	Stats         BalloonStats `json:"stats"`
}

// BalloonStats: the subset msbx reads; bytes.
type BalloonStats struct {
	FreeMemory      int64 `json:"free_memory"`
	TotalMemory     int64 `json:"total_memory"`
	AvailableMemory int64 `json:"available_memory"`
	DiskCaches      int64 `json:"disk_caches"`
}

// WaitReady polls vmm.ping until the API socket answers or ctx expires.
func (c *Client) WaitReady(ctx context.Context) error {
	for {
		if err := c.Ping(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("cloud-hypervisor API not ready: %w", ctx.Err())
		case <-time.After(2 * time.Millisecond):
		}
	}
}

type VmInfo struct {
	State string `json:"state"` // Created, Running, Shutdown, Paused
}

// VmConfig is the subset of the vm.create body msbx uses.
type VmConfig struct {
	Cpus    *CpusConfig    `json:"cpus,omitempty"`
	Memory  *MemoryConfig  `json:"memory,omitempty"`
	Payload PayloadConfig  `json:"payload"`
	Disks   []DiskConfig   `json:"disks,omitempty"`
	Net     []NetConfig    `json:"net,omitempty"`
	Fs      []FsConfig     `json:"fs,omitempty"`
	Vsock   *VsockConfig   `json:"vsock,omitempty"`
	Balloon *BalloonConfig `json:"balloon,omitempty"`
	Serial  *ConsoleConfig `json:"serial,omitempty"`
	Console *ConsoleConfig `json:"console,omitempty"`
	Rng     *RngConfig     `json:"rng,omitempty"`
}

type CpusConfig struct {
	BootVcpus int `json:"boot_vcpus"`
	MaxVcpus  int `json:"max_vcpus"`
}

type MemoryConfig struct {
	Size      int64 `json:"size"` // bytes
	Shared    bool  `json:"shared"`
	Mergeable bool  `json:"mergeable,omitempty"`
	Thp       *bool `json:"thp,omitempty"`
}

type PayloadConfig struct {
	Kernel  string `json:"kernel,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

// DiskConfig: discard is advertised to the guest when Sparse is true (the
// default upstream) and the backing file supports punching holes; verified in
// virtio-devices/src/block.rs of v55.0.
type DiskConfig struct {
	Path     string `json:"path"`
	Readonly bool   `json:"readonly,omitempty"`
	Direct   bool   `json:"direct,omitempty"`
	Sparse   *bool  `json:"sparse,omitempty"`
	ID       string `json:"id,omitempty"`
	Serial   string `json:"serial,omitempty"`
	// ImageType is "Raw" for all msbx disks; setting it disables format probing.
	ImageType string `json:"image_type,omitempty"`
}

type NetConfig struct {
	Tap string `json:"tap,omitempty"`
	Mac string `json:"mac,omitempty"`
	Mtu int    `json:"mtu,omitempty"`
	ID  string `json:"id,omitempty"`
}

type FsConfig struct {
	Tag       string `json:"tag"`
	Socket    string `json:"socket"`
	NumQueues int    `json:"num_queues,omitempty"`
	QueueSize int    `json:"queue_size,omitempty"`
	ID        string `json:"id,omitempty"`
}

type VsockConfig struct {
	Cid    uint32 `json:"cid"`
	Socket string `json:"socket"`
	ID     string `json:"id,omitempty"`
}

type BalloonConfig struct {
	Size              int64 `json:"size"`
	DeflateOnOom      bool  `json:"deflate_on_oom"`
	FreePageReporting bool  `json:"free_page_reporting"`
}

// ConsoleConfig.Mode is one of Off, Pty, Tty, File, Socket, Tcp, Null.
type ConsoleConfig struct {
	Mode   string `json:"mode"`
	File   string `json:"file,omitempty"`
	Socket string `json:"socket,omitempty"`
}

type RngConfig struct {
	Src string `json:"src"`
}

func Bool(b bool) *bool { return &b }
