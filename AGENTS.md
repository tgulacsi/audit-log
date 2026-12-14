# AGENTS.md

Tamper-proof audit log: a TCP server that receives URL-query-encoded audit
records, appends them to a length-framed, hash-chained log file signed with
ed25519 or ML-DSA, and can dump/verify such files.

## Commands

```sh
go build ./...
go test ./...
go vet ./...
```

Run the server (listens on `127.0.0.1:8901` by default):

```sh
go run . -addr 127.0.0.1:8901 -key audit.key -log audit.log.gz -stamping-period 60s -v
# -sig selects the signing algorithm: ed25519 (default), mldsa44, mldsa65, mldsa87
# optional syslog forwarding: -syslog local | [tcp:|udp:]host[:port]  (defaults :6514 tcp / :514 udp)
```

Dump and verify a log file:

```sh
go run . dump audit.log.gz   # "dump" is a positional flag.Arg, not a subcommand
```

Dumping verifies the signatures, so `-key`/`-sig` must match the key that wrote
the log. The key file is also used to derive the public key.

Note: `go mod tidy` currently wants changes (`go list -m all` reports go.mod
needs updating) because the tests import `github.com/UNO-SOFT/zlog/v2` while
go.mod only requires `github.com/UNO-SOFT/zlog v0.7.7` (v2 resolves as a
subdir of that module). Don't tidy casually; builds and tests pass as-is.

## Layout

- `audit.go` — `package main`: flag parsing, TCP accept loop, per-connection
  handler, optional syslog forwarder, signal handling.
- `auditlog/keys.go` — `SigningKey`/`VerifyingKey` interfaces plus ed25519 and
  ML-DSA wrappers; algorithm names, key parsing/generation, key sizes.
- `auditlog/write.go` — `authenticatingWriter`: framing, hashing, periodic
  stamping/signing. This is where the tamper-evidence mechanism lives. The
  original ed25519 constructors remain; algorithm-selectable callers use the
  `NewAuthenticating*WriterWithKey` variants (and `DumpWithKey` in `read.go`).
- `auditlog/read.go` — `framedReader` / `authenticatedReader` / `Dump`:
  parsing and verification.
- `auditlog/doc.go` — `Preamble` constant (the first framed record of every
  log file; changing it breaks compatibility with existing logs).

## Wire/file format (non-obvious)

Every record is framed: 5 zero-padded ASCII decimal length digits, `:`, then
the payload (a single JSON object, newline-terminated by the encoder).
The hash chain covers the framed payloads in order. A log file contains, in
order:

1. `Preamble` text record.
2. `{"publicKey":..., "stampingPeriod":...}` — must be the second record.
   `publicKey` and `stampingPeriod` come first; ML-DSA logs also carry
   `"algorithm":"mldsa44"` (etc.). An **absent `algorithm` means ed25519**,
   so old logs verify unchanged and new ed25519 logs stay byte-identical in
   this record.
3. Interleaved records, dispatched by their first 3 bytes in
   `authenticatedReader.Parse`:
   - `{"m` — `WrappedMessage` (audit entry)
   - `{"t` — `TimeStamp` (emitted at each stamping period)
   - `{"s` — `WrappedStamp` (hash of everything so far + signature)

Tamper evidence: stamps chain the running SHA-512 hash and are signed; the
reader checks the stamped hash matches its own running hash and that
consecutive timestamps differ by less than 1.5x the stamping period
(otherwise `ErrMissingTime`), so truncation from the end or gap insertion is
detectable without the private key.

## TCP protocol

Each client line is parsed with `url.ParseQuery`; the server stamps it with
`time.Now()` and the connection's `RemoteAddr()`, writes a message record,
optionally forwards the raw line to syslog, then replies `+OK` (or
`-ERROR <msg>`). Connections are long-lived scanners; blank lines are
ignored. `SIGHUP` triggers the same shutdown path as SIGINT/SIGTERM.

## Conventions & gotchas

- Key file formats: ed25519 is the raw 64-byte private key; ML-DSA (all three
  parameter sets) is the 32-byte seed (`mldsa.PrivateKey.Bytes()`). If `-key`
  does not exist, the server generates a key for `-sig` and writes it with
  `renameio` (mode 0400). Other read errors are returned. If the file exists
  but has the wrong length, the server **fails instead of overwriting it**
  (this protects old logs when switching algorithms); remove the file or pass
  the matching `-sig`.
- `crypto/mldsa` entered the standard library in Go 1.27 (the module's
  declared floor). Under the FIPS 140-3 Go module v1.0.0 it is unavailable
  and its functions return errors, which the wrappers propagate.
- Log file name ending in `.gz` switches to gzip compression transparently
  (`gzipWriteSyncer` flushes on stamp); `Dump` auto-detects gzip via a
  TeeReader probe, so plain and gz files both work everywhere.
- `authenticatingWriter.Close()` writes a final zero-time stamp (signature
  only, no `{"t` record) and returns the first stamping/signing error. It is
  idempotent, rejects later writes with `ErrClosed`, and returns
  `ErrCloseTimeout` if finalization exceeds 6s. Writers opened by
  `NewAuthenticatingFileWriter*` also close their file here (a final stamp
  only flushes gzip, so without the close the trailer is missing and `Dump`
  ends with `unexpected EOF`); a writer passed to
  `NewAuthenticatingWriterWithKey` stays owned by the caller and is not
  closed.
- The initial stamp is synchronous, so constructor errors are immediate.
  Later stamping errors are stored under the writer mutex and surfaced by
  `WriteMessage`, `Err`, and `Close`; the library does not call `log.Fatal`.
- `ErrSigMismatch` has the message `"hash mismatch"` (copy-paste, kept for
  compatibility) — don't "fix" the string without checking grep expectations.
- The hash function is swappable via the package-level `var newHash` in
  `read.go` (defaults to SHA-512); tests or forks could override it.
- Both `audit_test.go` (package `main_test`) and `auditlog/audit_test.go`
  (package `auditlog_test`) are table-driven round-trip tests over all four
  algorithms: write, close, then dump and verify (output goes to `io.Discard`).
  The initial and final stamps make these independent of ticker timing. The
  `auditlog` test also covers
  legacy APIs and pre-change plain/gzip fixtures in `auditlog/testdata/`,
  format/mismatch errors, signing failures, and key parsing. `key_test.go`
  covers key-file creation, reload, and refusal to overwrite invalid files.
- Files end with a `// vim: set fileencoding=utf-8 noet:` modeline; tabs for
  indentation, matching `gofmt`.
- go.mod declares `go 1.27` but also `toolchain go1.21.0`; stdlib usage
  includes `log/slog` (Go 1.21+).