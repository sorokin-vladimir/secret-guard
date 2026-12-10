// Package native turns secret-guard rules into the hosts' own read bans:
// Claude Code permission rules and sandbox settings, and a Codex permission
// profile. Neither host can carve an exception out of a deny glob, so a glob
// that covers an allowed file in the project is expanded into the protected
// files that exist now.
package native

import (
	"io/fs"
	"path/filepath"

	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

// Entry is one path of a Codex permission profile, relative to the workspace root.
type Entry struct {
	Path   string
	Access string
}

// Claude is what goes into Claude Code settings.
type Claude struct {
	Deny      []string // permissions.deny
	Ask       []string // permissions.ask
	DenyWrite []string // sandbox.filesystem.denyWrite
}

// Expansion records a glob replaced by the files it covered at build time.
type Expansion struct {
	Pattern string
	Files   []string
}

// Plan is the native form of a rule set for one project.
type Plan struct {
	Claude          Claude
	Codex           []Entry
	Expanded        []Expansion
	SkippedForCodex []string
}

// claudeAsk are tools that can show a secret no Read rule or hook filters.
// The VS Code extension reads the integrated terminal, so a `cat .env` typed
// there would reach the agent; with ask, the person sees the text first.
var claudeAsk = []string{"mcp__claude-vscode__getTerminalCommands"}

// Files the agent must not change, so it cannot switch the protection off.
var (
	claudeGuardEdits = []string{
		"Edit(/.sorokin-skills.toml)",
		"Edit(/.claude/settings.json)",
		"Edit(/.claude/settings.local.json)",
		"Edit(~/.claude/settings.json)",
		"Edit(~/.config/sorokin-skills/**)",
	}
	claudeGuardWrites = []string{"./.sorokin-skills.toml", "~/.config/sorokin-skills"}
	codexGuardReads   = []Entry{{".codex", "read"}, {".git/hooks", "read"}, {".sorokin-skills.toml", "read"}}
)

// skipDirs are not walked when a glob is expanded.
var skipDirs = map[string]bool{".git": true, "node_modules": true}

// Build translates the protect rules of set for the project at set.Root().
func Build(set *rules.Set) (Plan, error) {
	files, err := Files(set.Root())
	if err != nil {
		return Plan{}, err
	}
	var plan Plan
	for _, rule := range set.Protected() {
		kind := rules.KindOf(rule.Pattern)
		if kind == rules.Basename || kind == rules.Anchored {
			if covered, overlaps := coverage(set, rule, files); overlaps {
				plan.Expanded = append(plan.Expanded, Expansion{rule.Pattern, covered})
				for _, rel := range covered {
					plan.addClaude("/" + rel)
					plan.Codex = append(plan.Codex, Entry{rel, "deny"})
				}
				continue
			}
		}
		switch kind {
		case rules.Basename:
			plan.addClaude("**/" + rule.Pattern)
			plan.Codex = append(plan.Codex, Entry{rule.Pattern, "deny"}, Entry{"**/" + rule.Pattern, "deny"})
		case rules.Anchored:
			plan.addClaude("/" + rule.Pattern)
			plan.Codex = append(plan.Codex, Entry{rule.Pattern, "deny"})
		case rules.Home:
			plan.addClaude(rule.Pattern)
			plan.SkippedForCodex = append(plan.SkippedForCodex, rule.Pattern)
		case rules.Absolute:
			plan.addClaude("/" + rule.Pattern)
			plan.SkippedForCodex = append(plan.SkippedForCodex, rule.Pattern)
		}
	}
	plan.Claude.Deny = append(plan.Claude.Deny, claudeGuardEdits...)
	plan.Claude.Ask = append(plan.Claude.Ask, claudeAsk...)
	plan.Claude.DenyWrite = append(plan.Claude.DenyWrite, claudeGuardWrites...)
	plan.Codex = append(plan.Codex, codexGuardReads...)
	return plan, nil
}

func (p *Plan) addClaude(path string) {
	p.Claude.Deny = append(p.Claude.Deny, "Read("+path+")", "Edit("+path+")")
}

// coverage lists the project files rule protects, and whether it also covers
// an allowed file: then the glob cannot go to the host as it is.
func coverage(set *rules.Set, rule rules.Rule, files []string) ([]string, bool) {
	var covered []string
	overlaps := false
	for _, rel := range files {
		abs := filepath.Join(set.Root(), rel)
		if !set.MatchesRule(rule, abs) {
			continue
		}
		if set.Allowed(abs) {
			overlaps = true
			continue
		}
		covered = append(covered, rel)
	}
	return covered, overlaps
}

// Files lists the files under root, slash-separated and relative.
func Files(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}
