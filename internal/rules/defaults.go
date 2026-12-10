package rules

// DefaultSource marks rules that ship with secret-guard.
const DefaultSource = "default"

var defaultProtect = []string{
	// dotenv files
	".env",
	".env.*",
	"*.env",
	// keys and certificates
	"*.pem",
	"*.key",
	"*.p12",
	"*.pfx",
	"id_rsa",
	"id_dsa",
	"id_ecdsa",
	"id_ed25519",
	// credential files in a project
	".netrc",
	".pgpass",
	".git-credentials",
	"secrets/**",
	// credential files in the home directory
	"~/.ssh/**",
	"~/.gnupg/**",
	"~/.aws/credentials",
	"~/.docker/config.json",
	"~/.kube/config",
	"~/.config/gh/hosts.yml",
	"~/.npmrc",
	"~/.pypirc",
}

var defaultAllow = []string{
	".env.example",
	".env.sample",
	".env.template",
	".env.dist",
	"*.pub",
	"~/.ssh/known_hosts",
	"~/.ssh/config",
}

// DefaultProtect is the built-in list of protected patterns.
func DefaultProtect() []Rule { return toRules(defaultProtect, DefaultSource) }

// DefaultAllow is the built-in list of exceptions to DefaultProtect.
func DefaultAllow() []Rule { return toRules(defaultAllow, DefaultSource) }
