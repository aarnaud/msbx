package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/chapi"
	"msbx/internal/hvsock"
	"msbx/internal/proto"
	"msbx/internal/session"
)

// spaceWatch pauses the VM when the filesystem holding its disks has less
// free space than the floor, and resumes it once there is floor + margin
// again. A full host filesystem turns guest writes into raw I/O errors (ext4
// then remounts read-only, or worse); a paused guest just waits.
type spaceWatch struct {
	api   *chapi.Client
	dir   string // a directory on the disks' filesystem
	vsock string // guest agent (clock sync after resume); set once serving
	floor uint64 // bytes

	mu     sync.Mutex
	paused bool // paused by us (not by the user)
	free   uint64
	since  time.Time
}

const (
	spaceInterval = 250 * time.Millisecond // statfs is cheap; bounds the overshoot past the floor
	// Resume only with this much above the floor: no pause/resume flapping
	// while something on the host hovers at the floor.
	spaceMargin = 512 << 20
)

func newSpaceWatch(api *chapi.Client, dir string, floorMiB int64) *spaceWatch {
	if floorMiB <= 0 {
		return nil
	}
	return &spaceWatch{api: api, dir: dir, floor: uint64(floorMiB) << 20}
}

func freeBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

func (w *spaceWatch) run(ctx context.Context) {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-runner: "+f+"\n", a...) }
	t := time.NewTicker(spaceInterval)
	defer t.Stop()
	for {
		free, err := freeBytes(w.dir)
		if err == nil {
			w.mu.Lock()
			w.free = free
			paused := w.paused
			w.mu.Unlock()
			switch {
			case !paused && free < w.floor:
				cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := w.api.Pause(cctx)
				cancel()
				if err == nil {
					w.mu.Lock()
					w.paused, w.since = true, time.Now()
					w.mu.Unlock()
					logf("host free space %d MiB is below the floor (%d MiB): VM paused; it resumes when %d MiB are free", free>>20, w.floor>>20, (w.floor+spaceMargin)>>20)
				}
			case paused && free >= w.floor+spaceMargin:
				cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := w.api.Resume(cctx)
				cancel()
				if err == nil {
					w.mu.Lock()
					w.paused = false
					w.mu.Unlock()
					logf("host free space back to %d MiB: VM resumed", free>>20)
					w.mu.Lock()
					vs := w.vsock
					w.mu.Unlock()
					if vs != "" {
						if err := syncClock(vs); err != nil {
							logf("clock sync after resume: %v", err)
						}
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (w *spaceWatch) setVsock(p string) {
	w.mu.Lock()
	w.vsock = p
	w.mu.Unlock()
}

// state for the control socket.
func (w *spaceWatch) state() *proto.SpaceState {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	s := &proto.SpaceState{Free: w.free, Floor: w.floor, Paused: w.paused}
	if w.paused {
		s.Since = w.since.UTC()
	}
	return s
}

// userResumed: the human resumed by hand; re-evaluate on the next tick
// (pauses again at once if still below the floor).
func (w *spaceWatch) userResumed() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.paused = false
	w.mu.Unlock()
}

// guestOp sends one control request to the guest session agent.
func guestOp(vsock string, req session.Request, timeout time.Duration) (*session.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	g, err := hvsock.Dial(ctx, vsock, proto.PortSession)
	if err != nil {
		return nil, fmt.Errorf("guest agent: %w", err)
	}
	defer g.Close()
	_ = g.SetDeadline(time.Now().Add(timeout))
	conn := session.NewConn(g)
	if err := conn.WriteJSON(session.FrameCtrl, req); err != nil {
		return nil, err
	}
	typ, p, err := conn.ReadFrame()
	if err != nil {
		return nil, err
	}
	if typ != session.FrameCtrl {
		return nil, errors.New("guest agent: unexpected frame")
	}
	var resp session.Response
	if err := json.Unmarshal(p, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}

// syncClock sets the guest wall clock to the host's (the runner shares the
// host kernel's clock). The guest agent applies it with clock_settime.
func syncClock(vsock string) error {
	_, err := guestOp(vsock, session.Request{Op: session.OpSetTime, UnixNanos: time.Now().UnixNano()}, 3*time.Second)
	return err
}
