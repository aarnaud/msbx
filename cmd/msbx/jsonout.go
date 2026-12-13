package main

import (
	"encoding/json"
	"flag"
	"os"
)

// --json: machine-readable output of the read-only commands, for scripts
// and desktop widgets (Quickshell, waybar...). The document goes to stdout
// (one JSON value, then a newline); errors and notices stay on stderr and
// the exit status is the text mode's. Lists are [] when empty, never null.
// Fields are only ever added: a consumer must ignore the ones it does not
// know. Sizes are bytes, times RFC 3339.

func jsonFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("json", false, "print JSON on stdout (scripts, status bars)")
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// nonNil turns a nil slice into an empty one, so it prints as [].
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
