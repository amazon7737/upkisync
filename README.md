# upkisync

[![Go Reference](https://pkg.go.dev/badge/github.com/amazon7737/upkisync.svg)](https://pkg.go.dev/github.com/amazon7737/upkisync)
[![CI](https://github.com/amazon7737/upkisync/actions/workflows/ci.yml/badge.svg)](https://github.com/amazon7737/upkisync/actions/workflows/ci.yml)

Go 1.28 checks TLS server certificates against a local [UPKI revocation cache](https://c2sp.org/upki-revocation),
but Go does not download this cache: a system service such as [`rustls/upki`](https://github.com/rustls/upki) must fill it.

`upkisync` fills and refreshes the cache in pure Go, for programs that run without this service:
containers, daemons, CLIs.

## Library

```console
go get github.com/amazon7737/upkisync
```

```go
s := &upkisync.Syncer{Dir: dir}

// Call it periodically, for example every 2 hours.
result, err := s.Sync(ctx)

// Go 1.28
cfg := &tls.Config{
	UPKIRevocation: tls.UPKIRevocationConfig{Directory: dir},
}
```

`Sync` downloads the changed filters, checks them, writes `index.bin`, then removes the old filters.
When it fails, the previous cache stays usable.

`result.GeneratedAt` is when the mirror generated the data.
Nothing checks the age of the data: a stale cache can miss recent revocations, so log or alert when it is too old.

Without `Directory`, Go looks at the user cache directory, then at the system cache directory.
`upkisync.DefaultDir()` returns the user cache directory.

## Command

```console
go install github.com/amazon7737/upkisync/cmd/upkisync@latest

upkisync                     # once, in the user cache directory
upkisync -dir /var/cache/upki/revocation -interval 2h
```

## How it works

- The data comes from the `rustls/upki` mirror (`https://upki.rustls.dev/revocation/`) of the Mozilla CRLite filters:
  one full filter and the deltas since, about 13 MB.
- Each file is checked against the SHA-256 hash and the size of the manifest, then parsed as a clubcard v4 filter
  before it is written: `crypto/tls` fails the handshake on a filter it cannot read.
- The files are written as the [specification](https://c2sp.org/upki-revocation) requires:
  each file is renamed into place, the filters before the `index.bin` that references them,
  and an old filter is removed only after the new `index.bin` is in place.
- A lock file in the directory prevents two `upkisync` processes from writing at the same time.
- The directory layout is the one of `rustls/upki`: both tools can read a cache written by the other.

## Status

Experimental: Go 1.28 is not released yet, and the API can change before v1.
