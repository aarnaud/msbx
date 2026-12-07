// fwdbench: test server (run in the guest) and load client (run on the host)
// for port-forwarding acceptance tests.
//
//	fwdbench server :3000
//	fwdbench client http://127.0.0.1:3000 seq 1000
//	fwdbench client http://127.0.0.1:3000 conc 100
//	fwdbench client http://127.0.0.1:3000 bytes 536870912
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: fwdbench server ADDR | client URL seq|conc|bytes N")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "server":
		server(os.Args[2])
	case "client":
		if len(os.Args) != 5 {
			os.Exit(2)
		}
		n, _ := strconv.Atoi(os.Args[4])
		client(os.Args[2], os.Args[3], n)
	}
}

func server(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "hello from the guest\n") })
	buf := make([]byte, 1<<20)
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		for n > 0 {
			c := int64(len(buf))
			if n < c {
				c = n
			}
			if _, err := w.Write(buf[:c]); err != nil {
				return
			}
			n -= c
		}
	})
	fmt.Fprintln(os.Stderr, "fwdbench listening on", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type result struct {
	Mode   string  `json:"mode"`
	N      int     `json:"n"`
	OK     int     `json:"ok"`
	Errors int     `json:"errors"`
	FirstE string  `json:"first_error,omitempty"`
	WallMs float64 `json:"wall_ms"`
	P50Ms  float64 `json:"p50_ms,omitempty"`
	P99Ms  float64 `json:"p99_ms,omitempty"`
	MaxMs  float64 `json:"max_ms,omitempty"`
	MiBps  float64 `json:"mib_per_s,omitempty"`
}

func client(url, mode string, n int) {
	// A new TCP connection per request: every request is a new forwarded
	// stream through the host daemon, the runner and the guest agent.
	tr := &http.Transport{DisableKeepAlives: true, MaxConnsPerHost: 0}
	c := &http.Client{Transport: tr, Timeout: 60 * time.Second}
	res := result{Mode: mode, N: n}
	var mu sync.Mutex
	var lat []time.Duration
	one := func(u string) error {
		t := time.Now()
		resp, err := c.Get(u)
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err == nil && resp.StatusCode != 200 {
			err = fmt.Errorf("status %d", resp.StatusCode)
		}
		mu.Lock()
		lat = append(lat, time.Since(t))
		mu.Unlock()
		return err
	}
	record := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			res.Errors++
			if res.FirstE == "" {
				res.FirstE = err.Error()
			}
		} else {
			res.OK++
		}
	}
	t0 := time.Now()
	switch mode {
	case "seq":
		for i := 0; i < n; i++ {
			record(one(url + "/"))
		}
	case "conc":
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; record(one(url + "/")) }()
		}
		close(start)
		wg.Wait()
	case "bytes":
		record(one(fmt.Sprintf("%s/bytes?n=%d", url, n)))
		res.MiBps = float64(n) / (1 << 20) / time.Since(t0).Seconds()
	}
	res.WallMs = ms(time.Since(t0))
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		res.P50Ms, res.P99Ms, res.MaxMs = ms(lat[len(lat)/2]), ms(lat[len(lat)*99/100]), ms(lat[len(lat)-1])
	}
	_ = json.NewEncoder(os.Stdout).Encode(res)
	if res.Errors > 0 {
		os.Exit(1)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
