package main

import (
	"encoding/json"
	"os"
	"strings"

	"msbx/internal/proto"
)

// Workspace identity in the guest (informational, nothing secret): env vars
// (buildEnv), /etc/msbx/whoami.json for msbxctl whoami, and a prompt prefix
// [msbx:<name>] plus the terminal title for interactive bash.

const whoamiFile = "/etc/msbx/whoami.json"

func identityEnv(cfg *proto.GuestConfig) []string {
	if cfg.Name == "" {
		return nil
	}
	return append([]string{"MSBX_NAME=" + cfg.Name, "MSBX_WORKSPACE_ID=" + cfg.WorkspaceID, "MSBX_VM_ID=" + cfg.VMID}, cfg.IdentityEnv...)
}

// promptScript is sourced by interactive bash (profile.d for login shells,
// bash.bashrc for the others). PROMPT_COMMAND re-adds the prefix when a
// ~/.bashrc resets PS1.
const promptScript = `# written by msbx: workspace name in the prompt and the terminal title
if [ -n "$BASH_VERSION" ] && [ -n "$PS1" ] && [ -n "$MSBX_NAME" ]; then
  __msbx_prompt() {
    case "$PS1" in "[msbx:"*) ;; *) PS1="[msbx:${MSBX_NAME}] $PS1" ;; esac
    case "$TERM" in xterm*|screen*|tmux*|alacritty*|foot*|wezterm*|rxvt*) printf '\033]0;%s\007' "$MSBX_NAME" ;; esac
  }
  case ";${PROMPT_COMMAND};" in *";__msbx_prompt;"*) ;; *) PROMPT_COMMAND="__msbx_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;; esac
fi
`

func writeIdentityFiles(cfg *proto.GuestConfig) {
	if cfg.Name == "" {
		return
	}
	_ = os.MkdirAll("/etc/msbx", 0o755)
	b, _ := json.MarshalIndent(map[string]string{"name": cfg.Name, "workspace_id": cfg.WorkspaceID, "vm_id": cfg.VMID}, "", "  ")
	if err := os.WriteFile(whoamiFile, append(b, '\n'), 0o644); err != nil {
		logf("whoami: %v", err)
	}
	if err := os.WriteFile("/etc/msbx/prompt.sh", []byte(promptScript), 0o644); err != nil {
		logf("prompt: %v", err)
		return
	}
	if _, err := os.Stat("/etc/profile.d"); err == nil {
		_ = os.WriteFile("/etc/profile.d/msbx-prompt.sh", []byte(". /etc/msbx/prompt.sh\n"), 0o644)
	}
	const line = "[ -r /etc/msbx/prompt.sh ] && . /etc/msbx/prompt.sh # msbx\n"
	if b, err := os.ReadFile("/etc/bash.bashrc"); err == nil && !strings.Contains(string(b), "/etc/msbx/prompt.sh") {
		_ = os.WriteFile("/etc/bash.bashrc", append(b, []byte("\n"+line)...), 0o644)
	} else if os.IsNotExist(err) {
		_ = os.WriteFile("/etc/bash.bashrc", []byte(line), 0o644)
	}
}
