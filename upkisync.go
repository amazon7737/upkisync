// Package upkisync fills and refreshes a UPKI revocation cache directory.
//
// Go 1.28 crypto/tls clients check server certificates against this cache
// (see tls.Config.UPKIRevocation), but Go does not download it.
// A program without a system upki service can call [Syncer.Sync] periodically
// and pass the same directory to tls.Config.UPKIRevocation.Directory.
//
// The directory layout follows the C2SP upki-revocation v1.0.0 specification
// and the rustls/upki fetcher: filters, index.bin, and manifest.json.
package upkisync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cpu/go-upki/crlite"
	"github.com/gofrs/flock"
)

// DefaultSource is the rustls/upki mirror of the Mozilla CRLite filters.
const DefaultSource = "https://upki.rustls.dev/revocation/"

const lockFilename = ".upkisync.lock"

// Syncer updates a UPKI revocation cache directory.
type Syncer struct {
	// Dir is the cache directory. It is created if needed.
	Dir string

	// Source is the base URL of the mirror: it serves manifest.json and the filters.
	// If empty, DefaultSource is used.
	Source string

	// HTTPClient is used for the downloads.
	// If nil, a client with a 1-minute timeout is used.
	HTTPClient *http.Client

	// UserAgent is sent with each request. If empty, "upkisync" is used.
	UserAgent string
}

// Result describes a [Syncer.Sync] run.
type Result struct {
	// GeneratedAt is when the mirror generated the data.
	// A stale cache can miss recent revocations: the caller decides what is too old.
	GeneratedAt time.Time

	// Changed reports whether the cache was modified.
	Changed bool

	// Downloaded lists the filters downloaded during this run.
	Downloaded []string

	// Removed lists the filters removed during this run.
	Removed []string
}

// Sync updates the cache once.
//
// The files are written in the order required by the specification:
// the filters, then index.bin, then manifest.json, then the old filters are removed.
// A reader never sees an index.bin that references a missing filter.
// When Sync fails, the previous cache stays usable.
func (s *Syncer) Sync(ctx context.Context) (*Result, error) {
	if s.Dir == "" {
		return nil, errors.New("upkisync: empty directory")
	}

	err := os.MkdirAll(s.Dir, 0o755)
	if err != nil {
		return nil, fmt.Errorf("upkisync: create directory: %w", err)
	}

	lock := flock.New(filepath.Join(s.Dir, lockFilename))

	locked, err := lock.TryLockContext(ctx, 100*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("upkisync: lock directory: %w", err)
	}

	if !locked {
		return nil, errors.New("upkisync: lock directory: not acquired")
	}

	defer func() { _ = lock.Unlock() }()

	return s.sync(ctx)
}

func (s *Syncer) sync(ctx context.Context) (*Result, error) {
	local, since := s.localState()

	data, lastModified, notModified, err := s.fetchManifest(ctx, since)
	if err != nil {
		return nil, err
	}

	if notModified {
		return &Result{GeneratedAt: local.generatedTime()}, nil
	}

	m, err := parseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("upkisync: %w", err)
	}

	result := &Result{GeneratedAt: m.generatedTime()}

	covs := make([]coverage, len(m.Files))
	names := make([]string, len(m.Files))

	for i, f := range m.Files {
		filter, downloaded, err := s.ensureFilter(ctx, f)
		if err != nil {
			return nil, fmt.Errorf("upkisync: %s: %w", f.Filename, err)
		}

		cov, err := readCoverage(filter)
		if err != nil {
			return nil, fmt.Errorf("upkisync: %s: %w", f.Filename, err)
		}

		covs[i] = cov
		names[i] = f.Filename

		if downloaded {
			result.Downloaded = append(result.Downloaded, f.Filename)
		}
	}

	index, err := encodeIndex(names, covs)
	if err != nil {
		return nil, fmt.Errorf("upkisync: build index: %w", err)
	}

	indexChanged, err := writeIfChanged(s.Dir, indexFilename, index)
	if err != nil {
		return nil, fmt.Errorf("upkisync: write index: %w", err)
	}

	err = writeAtomic(s.Dir, manifestFilename, data)
	if err != nil {
		return nil, fmt.Errorf("upkisync: write manifest: %w", err)
	}

	// The next If-Modified-Since is the server time of this manifest, not the local write time.
	if !lastModified.IsZero() {
		err = os.Chtimes(filepath.Join(s.Dir, manifestFilename), lastModified, lastModified)
		if err != nil {
			return nil, fmt.Errorf("upkisync: write manifest: %w", err)
		}
	}

	result.Removed, err = removeOldFilters(s.Dir, m.names())
	if err != nil {
		return nil, fmt.Errorf("upkisync: remove old filters: %w", err)
	}

	result.Changed = indexChanged || len(result.Downloaded) > 0 || len(result.Removed) > 0

	return result, nil
}

// localState returns the local manifest and its modification time,
// only when the local cache is complete: index.bin and every filter of the manifest exist.
// Otherwise, the manifest must be downloaded again, even if it did not change.
func (s *Syncer) localState() (*manifest, time.Time) {
	path := filepath.Join(s.Dir, manifestFilename)

	info, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}
	}

	m, err := parseManifest(data)
	if err != nil {
		return nil, time.Time{}
	}

	if !fileExists(filepath.Join(s.Dir, indexFilename)) {
		return nil, time.Time{}
	}

	for _, f := range m.Files {
		if !fileExists(filepath.Join(s.Dir, f.Filename)) {
			return nil, time.Time{}
		}
	}

	return m, info.ModTime()
}

// fetchManifest downloads manifest.json.
// It returns notModified when the server has no newer manifest than since.
func (s *Syncer) fetchManifest(ctx context.Context, since time.Time) (data []byte, lastModified time.Time, notModified bool, err error) {
	req, err := s.newRequest(ctx, manifestFilename)
	if err != nil {
		return nil, time.Time{}, false, err
	}

	if !since.IsZero() {
		req.Header.Set("If-Modified-Since", since.UTC().Format(http.TimeFormat))
	}

	resp, err := s.client().Do(req)
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("upkisync: download manifest: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		return nil, time.Time{}, true, nil
	default:
		return nil, time.Time{}, false, fmt.Errorf("upkisync: download manifest: %s", resp.Status)
	}

	data, err = io.ReadAll(io.LimitReader(resp.Body, maxManifestSize+1))
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("upkisync: download manifest: %w", err)
	}

	if len(data) > maxManifestSize {
		return nil, time.Time{}, false, errors.New("upkisync: download manifest: too large")
	}

	// An invalid or missing Last-Modified only disables the conditional request.
	lastModified, _ = http.ParseTime(resp.Header.Get("Last-Modified"))

	return data, lastModified, false, nil
}

// ensureFilter returns the content of a filter, downloading it when the local file is missing or different.
func (s *Syncer) ensureFilter(ctx context.Context, f manifestFile) (data []byte, downloaded bool, err error) {
	path := filepath.Join(s.Dir, f.Filename)

	local, err := os.ReadFile(path)
	if err == nil && matches(local, f) {
		return local, false, nil
	}

	data, err = s.download(ctx, f)
	if err != nil {
		return nil, false, err
	}

	// crypto/tls fails the handshake on a filter it cannot parse:
	// never publish one.
	_, err = crlite.FromBytes(data)
	if err != nil {
		return nil, false, fmt.Errorf("invalid filter: %w", err)
	}

	err = writeAtomic(s.Dir, f.Filename, data)
	if err != nil {
		return nil, false, err
	}

	return data, true, nil
}

func (s *Syncer) download(ctx context.Context, f manifestFile) ([]byte, error) {
	req, err := s.newRequest(ctx, f.Filename)
	if err != nil {
		return nil, err
	}

	resp, err := s.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: %s", resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, f.Size+1))
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}

	if !matches(data, f) {
		return nil, errors.New("download: size or SHA-256 does not match the manifest")
	}

	return data, nil
}

func (s *Syncer) newRequest(ctx context.Context, name string) (*http.Request, error) {
	source := s.Source
	if source == "" {
		source = DefaultSource
	}

	if !strings.HasSuffix(source, "/") {
		source += "/"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source+name, nil)
	if err != nil {
		return nil, fmt.Errorf("upkisync: %w", err)
	}

	ua := s.UserAgent
	if ua == "" {
		ua = "upkisync"
	}

	req.Header.Set("User-Agent", ua)

	return req, nil
}

func (s *Syncer) client() *http.Client {
	if s.HTTPClient != nil {
		return s.HTTPClient
	}

	return &http.Client{Timeout: time.Minute}
}

func matches(data []byte, f manifestFile) bool {
	if int64(len(data)) != f.Size {
		return false
	}

	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:]) == strings.ToLower(f.Hash)
}

// writeIfChanged writes the file atomically unless it already has this content.
func writeIfChanged(dir, name string, data []byte) (bool, error) {
	current, err := os.ReadFile(filepath.Join(dir, name))
	if err == nil && bytes.Equal(current, data) {
		return false, nil
	}

	return true, writeAtomic(dir, name, data)
}

// writeAtomic writes a temporary file in dir, syncs it, then renames it to name.
func writeAtomic(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}

	defer func() { _ = os.Remove(tmp.Name()) }()

	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}

	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		return err
	}

	err = os.Chmod(tmp.Name(), 0o644)
	if err != nil {
		return err
	}

	err = os.Rename(tmp.Name(), filepath.Join(dir, name))
	if err != nil {
		return err
	}

	return syncDir(dir)
}

// removeOldFilters removes the filters that are not in keep.
// Like rustls/upki, it only removes files with a filter extension: other files are left as is.
func removeOldFilters(dir string, keep map[string]struct{}) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	var removed []string

	for _, e := range entries {
		name := e.Name()

		if !e.Type().IsRegular() || !isFilterFile(name) {
			continue
		}

		if _, ok := keep[name]; ok {
			continue
		}

		err := os.Remove(filepath.Join(dir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}

		removed = append(removed, name)
	}

	return removed, nil
}

func isFilterFile(name string) bool {
	ext := filepath.Ext(name)
	return ext == ".filter" || ext == ".delta"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
