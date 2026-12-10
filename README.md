# secret-guard

[Русская версия](README.ru.md)

Keeps secret values out of AI coding agents' context. Claude Code and Codex first.

> Status: in development, not released yet.

## How it works

One config lists the protected files (`.env`, keys, credentials). From it, secret-guard sets up four layers:

1. **The host's own read ban.** In Claude Code: `permissions.deny` rules plus the sandbox. In Codex: a permission profile with `deny` paths. The operating system refuses the read, so `cat`, `python -c`, symlinks and nested shells all fail alike.
2. **Hooks** for what the read ban does not cover: environment dumps (`env`, `printenv`), secret managers, and hosts or platforms without a sandbox.
3. **Output masking.** When a command prints a value from a protected file, the agent sees `[REDACTED:KEY_NAME]` instead.
4. **`secret-guard doctor`** checks that the protection is in place and actually blocks reads.

Agents can still learn which keys exist: `secret-guard keys .env` prints names without values.

## Keep secrets out of the agent's environment

secret-guard protects files. An exported variable is a different matter: every process started from your shell inherits it, the agent included, and `env` prints it. An `export GITHUB_TOKEN=...` in `~/.zshenv` or `~/.zshrc` is readable by any agent you start from that shell.

Keep such secrets in the macOS Keychain and hand them only to the program that needs them.

**1. Store the secret in the Keychain.** The command asks for the value, so it stays out of your shell history:

```sh
security add-generic-password -s wtf-github -a "$USER" -w
```

`-s` is the name you will look the secret up by. To replace an existing value, add `-U`.

**2. Read it at launch, for that program only.** Put a wrapper function in `~/.zshrc`:

```sh
wtf() {
  WTF_GITHUB_TOKEN="$(security find-generic-password -s wtf-github -w)" \
  wtfutil "$@"
}
```

The variable exists only in the `wtfutil` process. Your shell, Claude Code, Codex and the commands they run never see it.

**3. Remove the old `export`** from `~/.zshenv`, `~/.zshrc` or wherever it was, and open a new terminal.

Check that it is gone: `env | grep -c WTF_GITHUB_TOKEN` prints `0`.

Several secrets for one program go in the same wrapper, one `NAME="$(security find-generic-password -s ... -w)"` line each.

## License

[MIT](LICENSE)
