package main

import (
	"strings"
	"testing"
)

func TestParseMemInfo(t *testing.T) {
	in := "MemTotal:        4012345 kB\nMemFree:          100000 kB\nMemAvailable:    3000000 kB\nBuffers:           20000 kB\nCached:          2500000 kB\nSwapCached:            0 kB\n"
	m, err := parseMemInfo(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if m.Total != 4012345<<10 || m.Free != 100000<<10 || m.Available != 3000000<<10 || m.Cache != 2520000<<10 {
		t.Fatalf("%+v", m)
	}
	if _, err := parseMemInfo(strings.NewReader("")); err == nil {
		t.Fatal("empty meminfo accepted")
	}
}
