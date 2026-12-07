// Package baseimage holds the msbx-base Dockerfile, embedded in the CLI.
package baseimage

import (
	"archive/tar"
	"bytes"
	_ "embed"
)

// Tag is the local tag `msbx build-base` produces.
const Tag = "msbx-base:latest"

//go:embed Dockerfile
var Dockerfile []byte

// Context returns a tar build context containing only the Dockerfile.
func Context() *bytes.Reader {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o644, Size: int64(len(Dockerfile))})
	_, _ = tw.Write(Dockerfile)
	_ = tw.Close()
	return bytes.NewReader(buf.Bytes())
}
