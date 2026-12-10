// Package keys reads secrets files. Parse lists key names and whether each has
// a value, for showing to an agent; Values returns the values themselves, for
// masking them in tool output, and must never feed anything shown. Errors
// never quote the file's content.
package keys

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// Key is one key name and whether it holds a non-empty value.
type Key struct {
	Name string
	Set  bool
}

// Format is a secrets file format.
type Format int

// Supported formats.
const (
	Dotenv Format = iota
	JSON
	TOML
	INI
)

// entry is one key with its values: one for most formats, several for a JSON
// or TOML array of strings.
type entry struct {
	name   string
	values []string
}

func (e entry) set() bool {
	for _, v := range e.values {
		if v != "" {
			return true
		}
	}
	return false
}

// FormatOf picks the format from the file name. Unknown names read as dotenv.
func FormatOf(name string) Format {
	base := filepath.Base(name)
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return Dotenv
	}
	switch strings.ToLower(filepath.Ext(base)) {
	case ".json":
		return JSON
	case ".toml":
		return TOML
	case ".ini", ".cfg", ".conf":
		return INI
	}
	return Dotenv
}

// Parse lists the keys of data, read in the format FormatOf(name) picks.
func Parse(name string, data []byte) ([]Key, error) {
	entries, err := parse(name, data)
	if err != nil {
		return nil, err
	}
	out := make([]Key, 0, len(entries))
	for _, e := range entries {
		out = append(out, Key{e.name, e.set()})
	}
	return out, nil
}

// Values maps each key with a value to its non-empty values. Only for masking.
func Values(name string, data []byte) (map[string][]string, error) {
	entries, err := parse(name, data)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, e := range entries {
		for _, v := range e.values {
			if v != "" {
				out[e.name] = append(out[e.name], v)
			}
		}
	}
	return out, nil
}

func parse(name string, data []byte) ([]entry, error) {
	switch FormatOf(name) {
	case JSON:
		return parseJSON(data)
	case TOML:
		return parseTOML(data)
	case INI:
		return parseINI(data), nil
	default:
		return parseDotenv(data), nil
	}
}

// Render prints one key per line, names aligned, "set" or "empty" beside each.
func Render(keys []Key) string {
	width := 0
	for _, k := range keys {
		width = max(width, len(k.Name))
	}
	var b strings.Builder
	for _, k := range keys {
		state := "empty"
		if k.Set {
			state = "set"
		}
		fmt.Fprintf(&b, "%-*s  %s\n", width, k.Name, state)
	}
	return b.String()
}

var dotenvLine = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$`)

func parseDotenv(data []byte) []entry {
	var out []entry
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		m := dotenvLine.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		value := strings.TrimSpace(m[2])
		// A double-quoted value may span lines: collect up to its closing quote.
		if strings.HasPrefix(value, `"`) && !closesQuote(value[1:]) {
			lines := []string{value[1:]}
			for scanner.Scan() {
				line := scanner.Text()
				if i := closingQuote(line); i >= 0 {
					lines = append(lines, line[:i])
					break
				}
				lines = append(lines, line)
			}
			out = append(out, entry{m[1], []string{strings.Join(lines, "\n")}})
			continue
		}
		out = append(out, entry{m[1], []string{unquote(value)}})
	}
	return out
}

func closesQuote(s string) bool { return closingQuote(s) >= 0 }

func closingQuote(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func unquote(v string) string {
	if i := strings.Index(v, " #"); i >= 0 && !strings.HasPrefix(v, `"`) && !strings.HasPrefix(v, "'") {
		v = strings.TrimSpace(v[:i])
	}
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

var errSyntax = errors.New("not valid")

func parseJSON(data []byte) ([]entry, error) {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("JSON is %w", errSyntax)
	}
	return flatten(v), nil
}

func parseTOML(data []byte) ([]entry, error) {
	var v map[string]any
	if err := toml.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("TOML is %w", errSyntax)
	}
	return flatten(v), nil
}

// flatten walks nested maps into dotted names, sorted. Arrays count as one key.
func flatten(v any) []entry {
	var out []entry
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		m, ok := v.(map[string]any)
		if !ok {
			out = append(out, entry{prefix, leafValues(v)})
			return
		}
		for k, child := range m {
			name := k
			if prefix != "" {
				name = prefix + "." + k
			}
			walk(name, child)
		}
	}
	walk("", v)
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func leafValues(v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, item := range x {
			out = append(out, leafValues(item)...)
		}
		return out
	default:
		return []string{fmt.Sprint(x)}
	}
}

func parseINI(data []byte) []entry {
	var out []entry
	section := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		if section != "" {
			name = section + "." + name
		}
		out = append(out, entry{name, []string{unquote(strings.TrimSpace(line[i+1:]))}})
	}
	return out
}
