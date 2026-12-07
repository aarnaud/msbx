// Package scripts embeds the helper scripts the msbx binary runs itself
// (a released binary has no checkout next to it).
package scripts

import _ "embed"

//go:embed host-setup.sh
var HostSetup []byte
