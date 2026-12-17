# upkisync: design notes

Working notes. Facts were checked on 2026-12-17.

## 1. Why

Go 1.28 (expected February 2027) checks server certificates in `crypto/tls` clients against a local
[UPKI revocation cache](https://c2sp.org/upki-revocation) (golang/go#82402).

Go only reads the cache:

> Go doesn't download updates, execute or link to Rust code, or read the CLI's `config.toml`.
> (proposal, "Cache handling")

> Future proposals could add native pure-Go cache fetching and updates.
> (proposal, "Future work")

Today the only producer is the Rust CLI [`rustls/upki`](https://github.com/rustls/upki) (`upki fetch`),
installed as a system service (Ubuntu packages it with a systemd timer).
A Go program in a distroless container, or a daemon like Traefik, has no such service:
the check silently does nothing because no `index.bin` is found.

`upkisync` is a pure-Go producer: a library a program embeds to fill and refresh a cache directory,
then passes this directory to `tls.Config.UPKIRevocation.Directory`.

Not in scope: checking certificates (`crypto/tls` in Go 1.28, or [`cpu/go-upki`](https://github.com/cpu/go-upki) before),
building filters from CRLs (the mirror does it).

## 2. The reader contract (Go master, `src/crypto/internal/upki`)

- The cache is "present" when `<dir>/index.bin` opens. A directory without `index.bin` is the same as no cache.
- Every check opens `index.bin` again: an update is used by the next handshake, without restart.
- A filter that disappears during a check (`ENOENT`) makes the reader reopen `index.bin`, at most 2 times.
- A truncated or invalid `index.bin`, or a filter that cannot be read or parsed, **fails the handshake**,
  whatever the policy. A bad producer breaks every TLS connection of the program.
- No staleness check, no authentication: the producer must verify the data and keep it fresh.
- Default directories (first `index.bin` found wins):

  | OS | User cache | System cache |
  |---|---|---|
  | darwin | `$HOME/Library/Caches/dev.rustls.upki/revocation` | `/Library/Caches/dev.rustls.upki/revocation` |
  | windows | `%LocalAppData%\rustls\upki\cache\revocation` | `%ProgramData%\rustls\upki\cache\revocation` |
  | linux and other unix | `$XDG_CACHE_HOME/upki/revocation`, else `$HOME/.cache/upki/revocation` | `/var/cache/upki/revocation` |

## 3. The producer contract

From the spec ("Cache atomicity"):

1. Replace each file atomically: temporary file in the same directory, then rename.
2. Write a filter before an `index.bin` that references it becomes visible.
3. Remove a filter only after an `index.bin` that no longer references it is visible.

From `rustls/upki` (the de facto remote protocol, not in the spec):

- Remote: `https://upki.rustls.dev/revocation/manifest.json`, files at `<base><filename>`.
- Manifest: `generated_at` (UNIX seconds), `comment`, `files[]` of `{filename, size, hash}` (hex SHA-256).
  The order of `files` is the filter index order in `index.bin`.
- `index.bin` is not downloaded: it is built locally from the coverage ("universe") of each filter.
- Filename rule (stricter than the spec): 1 to 32 bytes, first character alphanumeric,
  then alphanumeric, `.`, `_`, `-`, no `..`.
- Integrity: HTTPS, then size and SHA-256 of each file against the manifest. No signature.
- Conditional GET with `If-Modified-Since`. The mirror rebuilds every 6 hours; the systemd timer runs every 2 hours.
- Write order: filters, `index.bin`, `manifest.json`, then delete the files not in the manifest.
- No locking between concurrent fetchers.

Live mirror on 2026-12-17: 1 full filter (7.1 MB) and 29 deltas (about 180 KB each), 12.5 MB in total.

## 4. API

Small, stable, like `justinas/alice`:

```go
type Syncer struct {
	Dir        string       // required: the cache directory given to tls.Config.UPKIRevocation.Directory
	Source     string       // base URL; default https://upki.rustls.dev/revocation/
	HTTPClient *http.Client // default: a client with a timeout
}

// Sync updates Dir once.
func (s *Syncer) Sync(ctx context.Context) (*Result, error)

type Result struct {
	GeneratedAt time.Time // when the mirror generated the data: the caller decides what is too old
	Changed     bool      // false when the manifest was not modified
	Downloaded  []string
	Removed     []string
}

// DefaultDir returns the user cache directory used by Go when Directory is empty.
func DefaultDir() (string, error)
```

The refresh loop stays in the caller (Traefik already has its own scheduling);
a `Run(ctx, interval)` helper can come later if users ask.

## 5. Decisions

- **Same layout as `rustls/upki`**: `index.bin`, filters, `manifest.json` in one directory.
  Both tools can read a cache written by the other.
- **Validate each filter before publishing it**: a filter that `crypto/tls` cannot parse breaks the handshake.
  Parse with `github.com/cpu/go-upki/crlite` (BSD-3-Clause, by the author of the Go proposal).
- **Read the coverage ourselves**: `crlite.RevocationFilter` does not expose the coverage intervals.
  The coverage is the first field after the version: a few lines with `cryptobyte`.
  Possible upstream change: an exported coverage iterator in `go-upki` (issue first).
- **Check our own `index.bin`** after writing it, by opening it with `go-upki` before the rename.
- **Lock**: an exclusive file lock in the directory (`.upkisync.lock`), so two processes do not mix the steps.
  `rustls/upki` has none; a concurrent `upki fetch` is not protected.
- **No staleness policy**: report `GeneratedAt`, let the caller log or alert.
- **Bound downloads**: never read more than the manifest size of a file, and cap the manifest size.

## 6. Open questions

- `go-upki` has no tag yet: depend on a pseudo-version for now.
- Windows: rename over an open file. Go opens with shared-delete access, so it should work: to test.
- Testing against the real reader: `gotip` (Go 1.28 is not released, no beta yet) with an explicit `Directory`.
