# Contributing

Thanks for taking the time to contribute.

## Ways to Contribute
- Report bugs or suggest improvements via issues.
- Submit pull requests for fixes or new features.
- Improve documentation and examples.

## Development Setup
- Go 1.24+. Python is not required.
- Build: `./build.sh` or `go build -o ct ./cmd/ct`
- Test: `go test ./...`

## Pull Request Guidelines
- Keep changes focused and scoped.
- Include tests or manual verification notes when applicable.
- Run `go test ./...` when touching Go code.
- Keep CLI behavior backward compatible where possible.

## Code Style
- Run `gofmt` on changed Go files.
- Keep command output stable for both human-readable text and `--json`.

## Adding a New Command

**CLI only**: add the command definition to `internal/cli/cli.go` and the run function to `internal/cli/native.go`. Use `emitPayload` to handle the `--json` switch.

**CLI + TUI/GUI**: also add the command to `engine.Commands()` and the `Execute` switch in `internal/engine/engine.go`.

**New intelligence/recon source**: create a new package under `internal/` and follow the `Search` / `SearchWith` / `Format` pattern used by all existing domain packages. `SearchWith` accepts an injectable HTTP client so tests can use a local `httptest.Server` without network calls.

**New GUI API endpoint**: add `mux.HandleFunc` in `internal/gui/server.go` and wrap it with `protect()`. Never skip the middleware — it enforces loopback-only cross-site request rejection.

**New optional external tool for `osint --suite`**: add an entry to the `catalog` slice in `internal/suite/suite.go`. Build the command as a `[]string` passed to `exec.Command` — not a shell string.

## Storage

Two separate SQLite databases (both use `modernc.org/sqlite` — no CGo required):
- `internal/storage` — flat result records for all non-LAN commands.
- `internal/graph` — relational LAN scan graph (hosts, services, pages, links).

If you change a schema, update the `schema` const in the relevant `store.go` and update the corresponding model struct.

## Security

- Never invoke external commands via a shell string. Always use `exec.Command` with a `[]string`.
- New GUI endpoints must be wrapped with `protect()`.
- Do not add code that binds the GUI to non-loopback addresses.
- If you believe you have found a security issue, please report it privately and do not open a public issue.

## Release Builds

`build.sh` produces a development build. Release builds inject version metadata via ldflags:

```bash
go build -ldflags "\
  -X github.com/ronikoz/atlas-recon/internal/version.Version=X.Y.Z \
  -X github.com/ronikoz/atlas-recon/internal/version.Commit=$(git rev-parse --short HEAD) \
  -X github.com/ronikoz/atlas-recon/internal/version.Date=$(date -u +%Y-%m-%d)" \
  -o ct ./cmd/ct
```
