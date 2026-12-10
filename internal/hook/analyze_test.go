package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sorokin-vladimir/secret-guard/internal/rules"
)

func context(t *testing.T) Context {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	for _, f := range []string{".env", ".env.example", "README.md", "src/app.py"} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Without symlink support (Windows without developer mode) the link cases
	// read a missing file and still fail closed on the ln -s .env argument.
	_ = os.Symlink(filepath.Join(root, ".env"), filepath.Join(root, "link.txt"))
	return Context{
		Cwd:  root,
		Home: home,
		Set:  rules.New(root, home, rules.DefaultProtect(), rules.DefaultAllow()),
	}
}

func TestCommandsThatLeakAreDenied(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		// direct reads
		`cat .env`,
		`head -1 .env`,
		`base64 .env`,
		`cp .env /tmp/x`,
		`cat src/../.env`,
		`cat link.txt`,
		`cat < .env`,
		`while read l; do echo "$l"; done < .env`,
		`cat .en*`,
		`FOO=1 cat .env`,
		`timeout 5 cat .env`,
		`git show HEAD:.env`,
		`git log -p -- .env`,
		`find . -name .env -exec cat {} \;`,
		`grep --file=.env x`,
		`cat ~/.aws/credentials`,
		// nested shells
		`bash -c "cat .env"`,
		`sh -c 'cat .env'`,
		`zsh -c "head .env"`,
		`eval "cat .env"`,
		`cat $(echo .env)`,
		`echo .env | xargs cat`,
		`source .env`,
		`. ./.env`,
		`ln -s .env l.txt && cat l.txt`,
		// Windows executables
		`bash.exe -c "cat .env"`,
		`env.exe`,
		`"C:/Program Files/Git/bin/bash.exe" -c "cat .env"`,
		// interpreters
		`python3 -c "print(open('.env').read())"`,
		`python3 -c "print(open(\".env\").read())"`,
		`node -e "console.log(require(\"fs\").readFileSync(\".env\",\"utf8\"))"`,
		`cat \.env`,
		`python -c 'import os; print(os.environ["GITHUB_TOKEN"])'`,
		`node -e "console.log(require('fs').readFileSync('.env','utf8'))"`,
		`node -e 'console.log(process.env.API_KEY)'`,
		`ruby -e 'puts File.read(".env")'`,
		`perl -ne print .env`,
		// environment
		`env`,
		`env | grep -i token`,
		`printenv`,
		`printenv GITHUB_TOKEN`,
		`export -p`,
		`declare -p`,
		`set`,
		`echo $API_TOKEN`,
		`printf '%s\n' "$DB_PASSWORD"`,
		`echo "${AWS_SECRET_ACCESS_KEY}"`,
		// secret managers
		`op read op://vault/item/field`,
		`gh auth token`,
		`security find-generic-password -s svc -w`,
		`kubectl get secret db -o yaml`,
		`aws secretsmanager get-secret-value --secret-id x`,
		`gcloud secrets versions access latest --secret=x`,
		`vault kv get secret/app`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("should deny: %s", cmd)
		}
	}
}

func TestOrdinaryCommandsPass(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		`ls -la`,
		`ls .env`,
		`test -f .env && echo present`,
		`cat README.md`,
		`cat .env.example`,
		`npm test`,
		`go test ./...`,
		`echo "fill in .env before running"`,
		`git status`,
		`git diff`,
		`grep -r TODO src`,
		`env FOO=1 npm test`,
		`printenv HOME`,
		`echo $HOME`,
		`curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user`,
		`python3 src/app.py`,
		`cat > .env.example <<EOF
API_TOKEN=
EOF`,
		`rm -f .env`,
		`secret-guard check .env`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("should pass: %s (reason: %s)", cmd, d.Reason)
		}
	}
}

func TestDenialExplainsAndSuggestsKeys(t *testing.T) {
	d := Command(`cat .env`, context(t))
	if !d.Deny || d.Reason == "" {
		t.Fatalf("got %+v", d)
	}
	for _, want := range []string{".env", "secret-guard keys"} {
		if !strings.Contains(d.Reason, want) {
			t.Errorf("reason %q lacks %q", d.Reason, want)
		}
	}
}

func TestUnparsableCommandFallsBackToWords(t *testing.T) {
	c := context(t)
	if d := Command(`cat .env && (unbalanced`, c); !d.Deny {
		t.Error("a parse error must not let a plain read through")
	}
	if d := Command(`echo (unbalanced`, c); d.Deny {
		t.Errorf("an unparsable harmless command passes: %s", d.Reason)
	}
}
