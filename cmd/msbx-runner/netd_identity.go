package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"msbx/internal/mdserver"
	"msbx/internal/proto"
)

// The credential endpoints (v4, DESIGN.md §21): GCE metadata on
// 169.254.169.254:80 and the AWS container credential endpoint on
// 169.254.170.2:80, both redirected by the nat rules to netd on the tap
// address. netd holds no secret and no cache: each credential request is
// one call to the host daemon's identity socket.

// signerClient talks to the host daemon (one connection per request).
type signerClient struct{ path string }

func (s signerClient) Call(req proto.IdentityRequest) (*proto.IdentityResponse, error) {
	c, err := net.DialTimeout("unix", s.path, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(45 * time.Second))
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReaderSize(c, 64<<10).ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	var r proto.IdentityResponse
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, errors.New("bad response from the host signer")
	}
	return &r, nil
}

// serveIdentity starts the enabled endpoints (listeners opened before
// readiness).
func (d *netd) serveIdentity(sock string, gcp, aws bool, errc chan<- error) error {
	be := signerClient{path: sock}
	start := func(port int, h http.Handler) error {
		ln, err := net.Listen("tcp", net.JoinHostPort(d.tapIP.String(), fmt.Sprint(port)))
		if err != nil {
			return err
		}
		srv := mdserver.Server(h)
		go func() { errc <- srv.Serve(ln) }()
		return nil
	}
	if gcp {
		if err := start(gcpMetadataPort, mdserver.GCP(be)); err != nil {
			return fmt.Errorf("gcp metadata: %w", err)
		}
		d.localNames = map[string]netip.Addr{"metadata.google.internal": netip.MustParseAddr(gcpMetadataIP), "metadata": netip.MustParseAddr(gcpMetadataIP)}
	}
	if aws {
		if err := start(awsCredPort, mdserver.AWS(be)); err != nil {
			return fmt.Errorf("aws credentials: %w", err)
		}
	}
	return nil
}
