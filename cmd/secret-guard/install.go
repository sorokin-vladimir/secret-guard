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

// installCmd writes the host's native read bans for the current project.
func installCmd(args []string, e env) (string, error) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	host := fs.String("host", "", "claude or codex")
	dryRun := fs.Bool("dry-run", false, "show what would be written, write nothing")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if *host != "claude" && *host != "codex" {
		return "", errors.New("install needs --host claude or --host codex")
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

	var (
		rel    string
		merge  func([]byte, native.Plan) ([]byte, bool, error)
		report strings.Builder
	)
	if *host == "claude" {
		rel = filepath.Join(".claude", "settings.json")
		merge = install.Claude
	} else {
		rel = filepath.Join(".codex", "config.toml")
		merge = install.Codex
	}
	path := filepath.Join(root, rel)
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	out, changed, err := merge(current, plan)
	if err != nil {
		return "", fmt.Errorf("%s: %w", rel, err)
	}

	switch {
	case !changed:
		fmt.Fprintf(&report, "%s is up to date\n", filepath.ToSlash(rel))
	case *dryRun:
		fmt.Fprintf(&report, "would write %s:\n\n%s\n", filepath.ToSlash(rel), out)
	default:
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			return "", err
		}
		fmt.Fprintf(&report, "wrote %s\n", filepath.ToSlash(rel))
	}

	for _, x := range plan.Expanded {
		fmt.Fprintf(&report, "%q covers an allowed file, so it went in as the files it protects now (%s); run install again when such files are added\n",
			x.Pattern, strings.Join(x.Files, ", "))
	}
	if *host == "codex" {
		if len(plan.SkippedForCodex) > 0 {
			fmt.Fprintf(&report, "left out of the project profile, which is committed and must not hold absolute paths: %s\n",
				strings.Join(plan.SkippedForCodex, ", "))
		}
		userConfig, _ := os.ReadFile(filepath.Join(e.codexHome, "config.toml"))
		roots := []string{root}
		if real, err := filepath.EvalSymlinks(root); err == nil && real != root {
			roots = append(roots, real)
		}
		if !install.Trusted(userConfig, roots...) {
			report.WriteString("this project is not trusted in Codex: until it is, Codex ignores the project's .codex/config.toml and only your global settings apply\n")
		}
	}
	return report.String(), nil
}
