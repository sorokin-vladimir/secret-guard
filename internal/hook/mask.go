package hook

import (
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sorokin-vladimir/secret-guard/internal/keys"
	"github.com/sorokin-vladimir/secret-guard/internal/native"
	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

// Secret is a value from a protected file and the key it belongs to.
type Secret struct {
	Name  string
	Value string
}

const (
	// minSecret is the shortest value worth masking: shorter ones (true, 5432)
	// are not secrets, and masking them would garble ordinary output.
	minSecret = 6
	// maxSecretFile skips files too large to be a secrets file.
	maxSecretFile = 1 << 20
)

// Secrets collects the values of the protected files in the project, longest
// first so a value is never partly masked by a shorter one inside it.
func Secrets(set *rules.Set) ([]Secret, error) {
	files, err := native.Files(set.Root())
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Secret
	add := func(name, value string) {
		if len(value) >= minSecret && !seen[value] {
			seen[value] = true
			out = append(out, Secret{name, value})
		}
	}
	for _, rel := range files {
		abs := filepath.Join(set.Root(), rel)
		if _, ok := set.Match(abs); !ok {
			continue
		}
		info, err := os.Stat(abs)
		if err != nil || info.Size() > maxSecretFile {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		values, err := keys.Values(rel, data)
		if err != nil {
			continue
		}
		for name, list := range values {
			for _, v := range list {
				add(name, v)
				if u, err := url.Parse(v); err == nil && u.User != nil {
					if pw, ok := u.User.Password(); ok {
						add(name, pw)
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i].Value) > len(out[j].Value) })
	return out, nil
}

// Mask replaces every secret value in s with [REDACTED:NAME].
func Mask(s string, secrets []Secret) (string, bool) {
	changed := false
	for _, sec := range secrets {
		if strings.Contains(s, sec.Value) {
			s = strings.ReplaceAll(s, sec.Value, "[REDACTED:"+sec.Name+"]")
			changed = true
		}
	}
	return s, changed
}

// MaskValue masks every string inside a decoded JSON value.
func MaskValue(v any, secrets []Secret) (any, bool) {
	switch x := v.(type) {
	case string:
		return Mask(x, secrets)
	case []any:
		changed := false
		out := make([]any, len(x))
		for i, item := range x {
			var c bool
			out[i], c = MaskValue(item, secrets)
			changed = changed || c
		}
		return out, changed
	case map[string]any:
		changed := false
		out := make(map[string]any, len(x))
		for k, item := range x {
			var c bool
			out[k], c = MaskValue(item, secrets)
			changed = changed || c
		}
		return out, changed
	default:
		return v, false
	}
}
