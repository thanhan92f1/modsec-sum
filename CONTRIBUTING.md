# Contributing

Thanks for helping improve modsec-sum.

## Reporting problems

Audit log formats vary between ModSecurity versions and connectors, so parser
bug reports are most useful with a sample record. **Remove real data first**:
replace client addresses with documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), host names with
`example.com`, and drop cookies, tokens and request bodies.

## Changes

1. Keep the tool dependency-free (standard library only) unless there is a
   strong reason.
2. Add or update tests. New log variants need a synthetic fixture in
   `internal/auditlog/testdata` and a test that pins the parsed fields.
3. Run the checks before opening a pull request:

   ```sh
   gofmt -l .
   go vet ./...
   go test -race ./...
   golangci-lint run
   ```

4. Note user-visible changes under `## [Unreleased]` in `CHANGELOG.md`.

By contributing you agree that your contribution is licensed under the
Apache License 2.0.
