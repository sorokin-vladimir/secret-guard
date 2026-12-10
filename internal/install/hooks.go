package install

import (
	"fmt"
	"strings"

	"github.com/sorokin-vladimir/secret-guard/internal/ojson"
)

// ourHook marks a hook command as secret-guard's, so a later install
// replaces it instead of adding a second one.
const ourHook = "secret-guard hook"

const (
	claudeCommand = "secret-guard hook --host claude"
	// Claude Code tools that read or write files or run commands.
	claudePreMatcher = "Bash|PowerShell|Read|Grep|Glob|Edit|MultiEdit|Write|NotebookEdit"
)

// codexCommand fails closed: Codex lets a call through when a hook command is
// missing, so the wrapper itself refuses when secret-guard is not installed.
const codexCommand = `sh -c 'command -v secret-guard >/dev/null 2>&1 || { echo "secret-guard is not installed: https://github.com/sorokin-vladimir/secret-guard" >&2; exit 2; }; exec secret-guard hook --host codex'`

// addClaudeHooks puts the PreToolUse and PostToolUse hooks into settings.
func addClaudeHooks(settings *ojson.Object) {
	hooks := settings.Child("hooks")
	setGroup(hooks, "PreToolUse", claudePreMatcher, claudeCommand, true)
	setGroup(hooks, "PostToolUse", "*", claudeCommand, true)
}

// CodexHooks merges secret-guard's hooks into a Codex hooks.json. data may be empty.
func CodexHooks(data []byte) ([]byte, bool, error) {
	obj := ojson.NewObject()
	if len(strings.TrimSpace(string(data))) > 0 {
		v, err := ojson.Parse(data)
		if err != nil {
			return nil, false, fmt.Errorf("hooks file is not valid JSON: %w", err)
		}
		obj = v.(*ojson.Object)
	}
	hooks := obj.Child("hooks")
	setGroup(hooks, "PreToolUse", "^(Bash|apply_patch)$", codexCommand, false)
	setGroup(hooks, "PostToolUse", ".*", codexCommand, false)
	out, err := ojson.Encode(obj)
	if err != nil {
		return nil, false, err
	}
	return out, string(out) != string(data), nil
}

// setGroup replaces secret-guard's matcher group for an event, or appends it,
// and leaves every other group as it is.
func setGroup(hooks *ojson.Object, event, matcher, command string, failClosed bool) {
	handler := ojson.NewObject()
	handler.Set("type", "command")
	handler.Set("command", command)
	if failClosed {
		handler.Set("onFailure", "block")
	}
	group := ojson.NewObject()
	group.Set("matcher", matcher)
	group.Set("hooks", []any{handler})

	var groups []any
	if v, ok := hooks.Get(event); ok {
		groups, _ = v.([]any)
	}
	var out []any
	placed := false
	for _, g := range groups {
		if isOurs(g) {
			if !placed {
				out = append(out, group)
				placed = true
			}
			continue
		}
		out = append(out, g)
	}
	if !placed {
		out = append(out, group)
	}
	hooks.Set(event, out)
}

// HasHooks reports whether a settings or hooks file carries secret-guard's
// PreToolUse and PostToolUse hooks.
func HasHooks(data []byte) bool {
	v, err := ojson.Parse(data)
	if err != nil {
		return false
	}
	hooks, _ := v.(*ojson.Object).Get("hooks")
	obj, ok := hooks.(*ojson.Object)
	if !ok {
		return false
	}
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		groups, _ := obj.Get(event)
		list, _ := groups.([]any)
		found := false
		for _, g := range list {
			found = found || isOurs(g)
		}
		if !found {
			return false
		}
	}
	return true
}

func isOurs(group any) bool {
	g, ok := group.(*ojson.Object)
	if !ok {
		return false
	}
	v, _ := g.Get("hooks")
	handlers, _ := v.([]any)
	for _, h := range handlers {
		if ho, ok := h.(*ojson.Object); ok {
			if cmd, _ := ho.Get("command"); cmd != nil {
				if s, ok := cmd.(string); ok && strings.Contains(s, ourHook) {
					return true
				}
			}
		}
	}
	return false
}
