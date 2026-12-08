package main

import (
	"msbx/internal/agentsmd"
	"msbx/internal/policy"
	"msbx/internal/wsreg"
)

// Workload identity (DESIGN.md §21). Filled in by later phases.

func (e *vmEnv) agentsInfo(spec policy.Spec) agentsmd.Info {
	name := ""
	if e.ent != nil {
		name = e.ent.Name
	}
	return agentsmd.Info{Workspace: e.ws, Name: name, Spec: spec, Cooldown: cooldownText(e.cfg)}
}

// workspaceDoctor: per-workspace warnings of later phases (trust, identity).
func workspaceDoctor(e *wsreg.Entry) []string { return trustDoctor(e) }

func hostIDOrNone() string { return "- (msbx identity init)" }

func identitySummary(e *vmEnv) []string { return []string{"none enabled"} }
