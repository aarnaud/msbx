package baseimage

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"testing"
)

// The base image must use exactly the pinned Debian image of versions.env.
func TestBasePinnedLikeVersionsEnv(t *testing.T) {
	b, err := os.ReadFile("../../versions.env")
	if err != nil {
		t.Fatal(err)
	}
	var pin string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "DEBIAN_IMAGE="); ok {
			pin = v
		}
	}
	if pin == "" || !strings.Contains(pin, "@sha256:") {
		t.Fatalf("DEBIAN_IMAGE not pinned in versions.env: %q", pin)
	}
	if !bytes.Contains(Dockerfile, []byte("FROM "+pin+"\n")) {
		t.Fatalf("Dockerfile FROM does not match versions.env DEBIAN_IMAGE=%s", pin)
	}
}
