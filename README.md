# agy-switcher (Linux / Go)

Pure-local CLI account switcher for Google Antigravity (`agy` CLI & Desktop) on Linux, ported in Go with reference to [ParsifalC/agy-switcher](https://github.com/ParsifalC/agy-switcher).

- **Zero network calls**: No proxy, no account pool, no token redistribution.
- **Dual-store sync**: Losslessly snapshots and restores Linux Secret Service (`gemini` / `antigravity`, gracefully degrading when locked or unavailable on headless SSH) and Linux OAuth token files (`~/.gemini/antigravity-cli/antigravity-oauth-token`, `~/.gemini/antigravity/antigravity-oauth-token`, `~/.gemini/jetski-standalone-oauth-token`).
- **Non-revoking onboarding (`add`)**: Clears only local credentials without triggering server-side sign-out, then polls until the new login stabilizes and auto-saves it.
- **Transactional rollback**: Detects blocking `agy` / `antigravity` / `language_server` processes via `/proc`, acquires an exclusive `flock`, writes a durable recovery journal before mutating credentials, verifies readback, and rolls back automatically on failure (or manually via `recover`).
- **Cross-device encrypted export/import**: Wire-compatible with `ParsifalC/agy-switcher` (macOS & Windows) using PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM.

## Build & Install

```bash
GOPATH=/home/fog_hua/tools/gopath \
GOMODCACHE=/home/fog_hua/tools/gopath/pkg/mod \
/home/fog_hua/tools/go/bin/go build -trimpath -ldflags="-s -w" -o agy-switcher ./cmd/agy-switcher

# Optional: install to ~/.local/bin
install -m 755 agy-switcher ~/.local/bin/agy-switcher
```

## Run Tests

```bash
GOPATH=/home/fog_hua/tools/gopath \
GOMODCACHE=/home/fog_hua/tools/gopath/pkg/mod \
/home/fog_hua/tools/go/bin/go test -v -race ./...
```

## Commands

| Command | Description |
| --- | --- |
| `agy-switcher` / `list` | List saved accounts, active account, and recovery status |
| `agy-switcher save [name]` | Save or refresh the currently signed-in account |
| `agy-switcher add [name]` | Non-revoking flow: save current -> clear local login -> wait & auto-save new login |
| `agy-switcher switch <name\|index\|uuid>` | Wait for `agy`/Antigravity to stop, restore target credentials |
| `agy-switcher rename <name\|index\|uuid> <new-name>` | Rename a saved account |
| `agy-switcher remove <name\|index\|uuid>` | Remove a saved account from the vault without signing out (alias: `rm`) |
| `agy-switcher export [--force] <file> [account...]` | Export all or selected accounts to a passphrase-encrypted `.agy` file |
| `agy-switcher import [--replace] <file>` | Import accounts from an encrypted `.agy` file |
| `agy-switcher back` | Restore the previous account before the last switch (alias: `undo`) |
| `agy-switcher recover` | Recover from an interrupted switch transaction |

## Storage & Environment Variables

- **Local vault**: `${AGY_SWITCHER_DATA_DIR}` or `${XDG_DATA_HOME:-~/.local/share}/agy-switcher/vault-v1.json` (directory `0700`, file `0600`, atomic write + `fsync`).
- **Operation lock**: `operation.lock` (`flock`) inside the same data directory.
- **Optional Desktop relaunch**: Set `AGY_DESKTOP_PATH` if you want `agy-switcher` to stop/relaunch a Linux Desktop binary automatically.
