// Package rules decides whether a path is protected.
//
// Pattern forms, close to .gitignore:
//   - no slash ("*.pem", ".env*"): matches the file name at any depth, anywhere;
//   - with a slash ("secrets/**"): anchored to the project root;
//   - "~/" prefix: anchored to the home directory;
//   - leading "/": an absolute path.
//
// An allow rule wins over a protect rule. A symlink is judged by its own path
// and by the path it points to, so a link to a protected file is protected.
package rules

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// Rule is one pattern and where it came from (default, global, project).
type Rule struct {
	Pattern string
	Source  string
}

// Set holds the protect and allow rules for one project.
type Set struct {
	roots   []string
	homes   []string
	protect []Rule
	allow   []Rule
}

// New builds a set for the project at root, with home as the home directory.
func New(root, home string, protect, allow []Rule) *Set {
	return &Set{
		roots:   variants(root),
		homes:   variants(home),
		protect: append([]Rule(nil), protect...),
		allow:   append([]Rule(nil), allow...),
	}
}

// With returns the set extended by protect and allow patterns from one source.
func (s *Set) With(protect, allow []string, source string) *Set {
	out := *s
	out.protect = append(append([]Rule(nil), s.protect...), toRules(protect, source)...)
	out.allow = append(append([]Rule(nil), s.allow...), toRules(allow, source)...)
	return &out
}

// Root is the project root the set was built for.
func (s *Set) Root() string { return s.roots[0] }

// MatchFrom resolves p against base when it is relative, then calls Match.
func (s *Set) MatchFrom(base, p string) (Rule, bool) {
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	return s.Match(p)
}

// Match reports the rule that protects the absolute path p, if any.
func (s *Set) Match(p string) (Rule, bool) {
	for _, candidate := range variants(p) {
		if s.allowed(candidate) {
			continue
		}
		if rule, ok := s.find(s.protect, candidate); ok {
			return rule, true
		}
	}
	return Rule{}, false
}

func (s *Set) allowed(p string) bool {
	_, ok := s.find(s.allow, p)
	return ok
}

// Kind is the form of a pattern, which decides what it is anchored to.
type Kind int

// Pattern forms.
const (
	Basename Kind = iota // no slash: the file name at any depth
	Anchored             // with a slash: relative to the project root
	Home                 // "~/" prefix
	Absolute             // leading "/"
)

// KindOf tells the form of a pattern.
func KindOf(pattern string) Kind {
	switch {
	case strings.HasPrefix(pattern, "~/"):
		return Home
	case strings.HasPrefix(pattern, "/") || hasDrive(pattern):
		return Absolute
	case strings.Contains(pattern, "/"):
		return Anchored
	default:
		return Basename
	}
}

// hasDrive reports a Windows drive prefix such as "C:/" or `C:\`.
func hasDrive(p string) bool {
	return len(p) >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\') &&
		(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z')
}

// Protected lists the protect rules in order.
func (s *Set) Protected() []Rule { return append([]Rule(nil), s.protect...) }

// Allowed reports whether an allow rule covers p or the file p links to.
func (s *Set) Allowed(p string) bool {
	for _, candidate := range variants(p) {
		if s.allowed(candidate) {
			return true
		}
	}
	return false
}

// MatchesRule reports whether rule alone covers the absolute path p.
func (s *Set) MatchesRule(rule Rule, p string) bool {
	for _, candidate := range variants(p) {
		if s.matches(rule.Pattern, candidate) {
			return true
		}
	}
	return false
}

func (s *Set) find(rules []Rule, p string) (Rule, bool) {
	for _, rule := range rules {
		if s.matches(rule.Pattern, p) {
			return rule, true
		}
	}
	return Rule{}, false
}

func (s *Set) matches(pattern, p string) bool {
	slashed := filepath.ToSlash(p)
	switch KindOf(pattern) {
	case Home:
		for _, home := range s.homes {
			if match(path.Join(filepath.ToSlash(home), pattern[2:]), slashed) {
				return true
			}
		}
		return false
	case Absolute:
		return match(strings.ReplaceAll(pattern, `\`, "/"), slashed)
	case Basename:
		return match(pattern, path.Base(slashed))
	default:
		for _, root := range s.roots {
			rel, err := filepath.Rel(root, p)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				continue
			}
			if match(pattern, filepath.ToSlash(rel)) {
				return true
			}
		}
		return false
	}
}

func match(pattern, name string) bool {
	ok, err := doublestar.Match(pattern, name)
	return err == nil && ok
}

// variants is the cleaned path plus its symlink-resolved form when that differs.
func variants(p string) []string {
	clean := filepath.Clean(p)
	out := []string{clean}
	if real, err := filepath.EvalSymlinks(clean); err == nil && real != clean {
		out = append(out, real)
	} else if err != nil {
		// The file may not exist yet; resolve its directory so /var and
		// /private/var style aliases still line up.
		if dir, derr := filepath.EvalSymlinks(filepath.Dir(clean)); derr == nil {
			if alt := filepath.Join(dir, filepath.Base(clean)); alt != clean {
				out = append(out, alt)
			}
		}
	}
	return out
}

func toRules(patterns []string, source string) []Rule {
	out := make([]Rule, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, Rule{Pattern: p, Source: source})
	}
	return out
}
