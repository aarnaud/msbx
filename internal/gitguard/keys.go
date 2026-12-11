package gitguard

import "strings"

// SafeKey: config entries the guest may add without a finding. Everything
// else is flagged: keys that run commands (core.fsmonitor, core.hooksPath,
// core.sshCommand, core.pager, core.editor, alias.*, filter.*, diff.*.textconv,
// credential.*, gpg.program, ...), and keys that redirect what git reads,
// writes or sends (core.worktree, include.*, url.*.insteadOf, http.*,
// protocol.*). The list is of what is harmless, not of what is dangerous:
// a key missing from it is a false alarm, not a hole.
func SafeKey(key, value string) bool {
	sec, rest, ok := strings.Cut(key, ".")
	if !ok {
		return false
	}
	sub, name := "", rest
	if i := strings.LastIndex(rest, "."); i >= 0 {
		sub, name = rest[:i], rest[i+1:]
	}
	switch sec {
	case "advice", "color", "column", "extensions", "feature", "fetch", "gc", "index", "init",
		"maintenance", "pack", "rerere", "status", "log", "blame":
		return true
	case "core":
		if sub != "" {
			return false
		}
		if name == "fsmonitor" { // true/false: the built-in daemon; a path runs it
			return isBool(value)
		}
		return coreSafe[name]
	case "user":
		return sub == "" && (name == "name" || name == "email" || name == "signingkey" || name == "useconfigonly")
	case "remote":
		if sub == "" {
			return name == "pushdefault"
		}
		return remoteSafe[name]
	case "branch":
		return true // branch.<name>.remote/merge/rebase/description, tools' own keys
	case "submodule":
		if sub == "" {
			return name == "recurse" || name == "fetchjobs" || name == "active"
		}
		if name == "update" { // "!command" runs it
			return value == "checkout" || value == "rebase" || value == "merge" || value == "none"
		}
		return name == "url" || name == "active" || name == "branch" || name == "path" ||
			name == "fetchrecursesubmodules" || name == "ignore" || name == "shallow"
	case "pull", "push", "rebase", "commit", "tag":
		return sub == ""
	case "merge":
		return sub == "" && mergeSafe[name]
	case "diff":
		return sub == "" && diffSafe[name]
	case "gpg":
		return sub == "" && name == "format"
	case "lfs":
		if sub != "" {
			return name == "access"
		}
		return name == "url" || name == "pushurl" || name == "repositoryformatversion" ||
			name == "locksverify" || name == "fetchrecentalways" || name == "setlockablereadonly"
	case "filter":
		return sub == "lfs" && lfsFilter[name] == value
	}
	return false
}

func isBool(v string) bool {
	switch strings.ToLower(v) {
	case "true", "false", "yes", "no", "on", "off", "1", "0", "":
		return true
	}
	return false
}

var coreSafe = set("repositoryformatversion", "filemode", "bare", "logallrefupdates", "ignorecase",
	"precomposeunicode", "symlinks", "autocrlf", "eol", "safecrlf", "quotepath", "sparsecheckout",
	"sparsecheckoutcone", "untrackedcache", "splitindex", "commitgraph", "compression",
	"loosecompression", "abbrev", "checkstat", "trustctime", "whitespace", "longpaths", "protecthfs",
	"protectntfs", "excludesfile", "preloadindex", "multipackindex", "bigfilethreshold",
	"warnambiguousrefs", "filesreflocktimeout", "packedrefstimeout", "deltabasecachelimit")

var remoteSafe = set("url", "pushurl", "fetch", "push", "tagopt", "prune", "prunetags", "mirror",
	"promisor", "partialclonefilter", "skipdefaultupdate", "skipfetchall")

var mergeSafe = set("ff", "conflictstyle", "log", "stat", "renames", "autostash", "renormalize",
	"directoryrenames", "verifysignatures")

var diffSafe = set("algorithm", "renames", "colormoved", "colormovedws", "mnemonicprefix", "noprefix",
	"renamelimit", "submodule", "indentheuristic", "statgraphwidth", "context", "interhunkcontext",
	"relative", "ignoresubmodules", "wserrorhighlight", "suppressblankempty", "dirstat")

// The entries `git lfs install --local` writes.
var lfsFilter = map[string]string{"clean": "git-lfs clean -- %f", "smudge": "git-lfs smudge -- %f",
	"process": "git-lfs filter-process", "required": "true"}

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}
