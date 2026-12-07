package baseimage

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"testing"
)

// The base image's pinned images must equal versions.env (one source of truth).
func TestBasePinnedLikeVersionsEnv(t *testing.T) {
	b, err := os.ReadFile("../../versions.env")
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			pins[k] = v
		}
	}
	for _, k := range []string{"DEBIAN_IMAGE", "NODE_IMAGE", "GOLANG_IMAGE", "UV_IMAGE"} {
		pin := pins[k]
		if !strings.Contains(pin, "@sha256:") {
			t.Errorf("%s not pinned by digest in versions.env: %q", k, pin)
			continue
		}
		if !bytes.Contains(Dockerfile, []byte("ARG "+k+"="+pin+"\n")) {
			t.Errorf("Dockerfile ARG %s does not match versions.env (%s)", k, pin)
		}
	}
	if !bytes.Contains(Dockerfile, []byte("FROM ${DEBIAN_IMAGE}\n")) {
		t.Error("final stage must be FROM ${DEBIAN_IMAGE}")
	}
}
