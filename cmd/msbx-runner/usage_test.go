package main

import (
	"strings"
	"testing"
)

func TestParseStat(t *testing.T) {
	// A command name with spaces and a parenthesis must not shift fields.
	line := "42 (cloud (hyp) x) S 1 42 42 0 -1 4194560 100 0 0 0 1234 567 0 0 20 0 9 0 8888 1000 200 18446744073709551615"
	p, ok := parseStat([]byte(line))
	if !ok || p.ticks != 1234+567 || p.start != 8888 {
		t.Fatalf("got %+v ok=%v", p, ok)
	}
	if _, ok := parseStat([]byte("1 (x) S 1")); ok {
		t.Fatal("short line accepted")
	}
}

func TestParseRss(t *testing.T) {
	st := "Name:\tcloud-hyperviso\nVmRSS:\t  1050000 kB\nRssAnon:\t   50000 kB\nRssFile:\t    1000 kB\nRssShmem:\t 999000 kB\n"
	anon, shmem, ok := parseRss(strings.NewReader(st))
	if !ok || anon != 50000<<10 || shmem != 999000<<10 {
		t.Fatalf("anon=%d shmem=%d ok=%v", anon, shmem, ok)
	}
	if _, _, ok := parseRss(strings.NewReader("Name:\tkthreadd\n")); ok {
		t.Fatal("kernel thread counted")
	}
}
