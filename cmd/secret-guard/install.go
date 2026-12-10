package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sorokin-vladimir/secret-guard/internal/install"
	"github.com/sorokin-vladimir/secret-guard/internal/native"
)

// target is one file install writes and how to merge into it.
type target struct {
	rel   string
	merge func([]byte) ([]byte, bool, error)
}

// installCmd writes the host's read bans and hooks for the current project.
func installCmd(args []string, e env) (string, error) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	host := fs.String("host", "", "claude or codex")
	strict := fs.Bool("strict", false, "also turn the sandbox on, which changes how the agent works")
	dryRun := fs.Bool("dry-run", false, "show what would be written, write nothing")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if *host != "claude" && *host != "codex" {
		return "", errors.New("install needs --host claude or --host codex")
	}
	level := install.Default
	if *strict {
		level = install.Strict
	}

	set, err := loadSet(e)
	if err != nil {
		return "", err
	}
	plan, err := native.Build(set)
	if err != nil {
		return "", err
	}
	root := set.Root()
	var report strings.Builder
	var targets []target
	var userConfig []byte

	switch *host {
	case "claude":
		targets = append(targets, target{filepath.Join(".claude", "settings.json"),
			func(data []byte) ([]byte, bool, error) { return install.Claude(data, plan, level) }})
	case "codex":
		userConfig, _ = os.ReadFile(filepath.Join(e.codexHome, "config.toml"))
		if level == install.Default && !install.Sandboxed(userConfig) {
			report.WriteString("Codex runs without a sandbox for you, so the read ban is skipped and your mode stays as it is; hooks still protect. Use --strict to switch this project to the sandbox\n")
		} else {
			targets = append(targets, target{filepath.Join(".codex", "config.toml"),
				func(data []byte) ([]byte, bool, error) { return install.Codex(data, plan) }})
		}
		targets = append(targets, target{filepath.Join(".codex", "hooks.json"), install.CodexHooks})
	}

	for _, t := range targets {
		if err := apply(root, t, *dryRun, &report); err != nil {
			return "", err
		}
	}
	for _, x := range plan.Expanded {
		fmt.Fprintf(&report, "%q covers an allowed file, so it went in as the files it protects now (%s); run install again when such files are added\n",
			x.Pattern, strings.Join(x.Files, ", "))
	}
	if *host == "codex" {
		reportCodex(&report, plan, root, userConfig)
	}
	return report.String(), nil
}

func apply(root string, t target, dryRun bool, report *strings.Builder) error {
	path := filepath.Join(root, t.rel)
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out, changed, err := t.merge(current)
	if err != nil {
		return fmt.Errorf("%s: %w", t.rel, err)
	}
	shown := filepath.ToSlash(t.rel)
	switch {
	case !changed:
		fmt.Fprintf(report, "%s is up to date\n", shown)
	case dryRun:
		fmt.Fprintf(report, "would write %s:\n\n%s\n", shown, out)
	default:
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(report, "wrote %s\n", shown)
	}
	return nil
}

// reportCodex adds what the Codex profile leaves out and what Codex needs
// before it uses the project's settings.
func reportCodex(report *strings.Builder, plan native.Plan, root string, userConfig []byte) {
	if len(plan.SkippedForCodex) > 0 {
		fmt.Fprintf(report, "left out of the project profile, which is committed and must not hold absolute paths: %s\n",
			strings.Join(plan.SkippedForCodex, ", "))
	}
	roots := []string{root}
	if real, err := filepath.EvalSymlinks(root); err == nil && real != root {
		roots = append(roots, real)
	}
	if !install.Trusted(userConfig, roots...) {
		report.WriteString("this project is not trusted in Codex: until it is, Codex ignores the project's .codex/config.toml and hooks, and only your global settings apply\n")
	}
	report.WriteString("Codex asks you to review new or changed hooks before they run: open /hooks in Codex and trust the secret-guard hooks\n")
}
