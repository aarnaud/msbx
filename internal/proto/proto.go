// Package proto holds wire constants and messages shared by the host CLI, the
// runner and the guest init.
package proto

// Guest CID assigned to every msbx VM. Each VM has its own VMM and its own
// hybrid vsock Unix socket, so CIDs never collide across VMs.
const GuestCID = 3

// vsock ports.
const (
	// Guest -> host: the init reports boot progress (one JSON line per event).
	PortBootReport uint32 = 1024
	// Host -> guest: session agent (phase d).
	PortSession uint32 = 1025
	// Host -> guest: port-forward streams (phase e).
	PortForward uint32 = 1026
	// Guest -> host: msbxctl requests to the supervisor (phase g).
	PortControl uint32 = 1027
)

// BootEvent is sent by the init over PortBootReport.
type BootEvent struct {
	Event       string `json:"event"`
	UptimeNanos int64  `json:"uptime_ns"`
	Kernel      string `json:"kernel,omitempty"`
	Cmdline     string `json:"cmdline,omitempty"`
	InitPID     int    `json:"init_pid"`
	Error       string `json:"error,omitempty"`
}
