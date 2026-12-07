// Package hvsock connects host-side code to guest vsock ports through Cloud
// Hypervisor's hybrid vsock Unix socket.
//
// Protocol (verified in docs/vsock.md and virtio-devices/src/vsock/unix/muxer.rs
// of Cloud Hypervisor v55.0):
//   - host -> guest: connect to the --vsock socket path, write "CONNECT <port>\n",
//     read "OK <host_port>\n", then the stream is raw bytes.
//   - guest -> host: the guest connects to CID 2, port P; CH connects to the Unix
//     socket "<vsock socket path>_P", which the host side must be listening on.
package hvsock

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Conn is a connected stream. Reads go through the bufio.Reader used for the
// handshake so no byte after "OK ...\n" is lost.
type Conn struct {
	*net.UnixConn
	r *bufio.Reader
}

func (c *Conn) Read(p []byte) (int, error) { return c.r.Read(p) }

// Dial opens a stream to guest port `port`. The handshake is bounded by ctx; a
// guest with nothing listening makes CH close the socket, reported as an error.
func Dial(ctx context.Context, socketPath string, port uint32) (*Conn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	uc := nc.(*net.UnixConn)
	if dl, ok := ctx.Deadline(); ok {
		_ = uc.SetDeadline(dl)
	} else {
		_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if _, err := fmt.Fprintf(uc, "CONNECT %d\n", port); err != nil {
		uc.Close()
		return nil, fmt.Errorf("vsock CONNECT %d: %w", port, err)
	}
	r := bufio.NewReaderSize(uc, 4096)
	line, err := r.ReadString('\n')
	if err != nil {
		uc.Close()
		return nil, fmt.Errorf("vsock CONNECT %d: no answer from guest (port closed or VM not running): %w", port, err)
	}
	if err := parseOK(line); err != nil {
		uc.Close()
		return nil, fmt.Errorf("vsock CONNECT %d: %w", port, err)
	}
	_ = uc.SetDeadline(time.Time{})
	return &Conn{UnixConn: uc, r: r}, nil
}

func parseOK(line string) error {
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) != 2 || f[0] != "OK" {
		return fmt.Errorf("unexpected handshake reply %q", line)
	}
	if _, err := strconv.ParseUint(f[1], 10, 32); err != nil {
		return fmt.Errorf("unexpected handshake reply %q", line)
	}
	return nil
}

// ListenPath is the Unix socket path CH connects to for guest-initiated
// connections to host port `port`.
func ListenPath(socketPath string, port uint32) string {
	return fmt.Sprintf("%s_%d", socketPath, port)
}
