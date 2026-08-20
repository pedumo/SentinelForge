# TROUBLESHOOTING

## "no program named 'X'" / target refused
Create the program first:
```bash
hunt target add --program X --root X
```

## "active testing denied ... no --allow-active flag"
Active stages (`ports`, `scan`) need `--allow-active`:
```bash
hunt scan --program X --allow-active
```

## "active testing denied ... program active_testing_authorized is not set"
Authorize active testing for the program:
```bash
hunt target add --program X --authorize
```

## "active testing denied ... target is unknown"
The target is not covered by an include scope rule. Add scope:
```bash
hunt scope add --program X --type domain X
hunt scope show --program X
```

## A stage reports "disabled"
The required tool is not installed (or not found on PATH). Install it, or set
`tools.path_prefix` / `HUNT_TOOL_PREFIX`, then run `hunt verify` again.

## A stage fails with a tool error (e.g. unexpected option)
The tool's command-line flags may differ in your version. Run:
```bash
hunt <stage> --dry-run
```
to see the exact argv, and adjust the builder in `tools/adapters.py`. This is the
expected workflow while flag verification against your exact tool versions is
still in progress (UNVERIFIED flags).

## `ImportError: No module named 'http.server'` / stdlib shadowing
This only happens if you copied the project into your own code that imports the
stdlib `http`/`logging` packages. The internal packages were renamed to
`httpintel/` and `logs/` to avoid this; make sure you don't have an old `http/`
or `logging/` directory lingering in the tree.

## Database is locked
Multiple processes writing concurrently is expected to serialize via SQLite's
busy_timeout. If you see `database is locked` errors, close other `hunt`
processes (e.g. a still-running pipeline) before running another command.

## A finding has severity "unknown"
Legacy/migrated findings and findings with unrecognized severities are normalized
to `unknown`. This is expected and safe.

## My report shows no evidence
Evidence is only captured if the scanner produced it and it was stored. The
report explicitly states when no evidence is on file rather than inventing any.

## Restore a migrated legacy DB
Migration never touches the original. A timestamped backup is created next to the
legacy file (`hunt_history.backup_YYYYMMDD_HHMMSS.db`).
