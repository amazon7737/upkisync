package upkisync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cpu/go-upki/upki"
)

const fixture = "20260624-1-default.filter.delta"

// mirror is a test mirror: it serves a manifest and files, with If-Modified-Since support.
type mirror struct {
	mu       sync.Mutex
	files    map[string][]byte
	manifest []byte
	modified time.Time
	requests map[string]int
}

func newMirror(t *testing.T) (*mirror, *httptest.Server) {
	t.Helper()

	m := &mirror{files: map[string][]byte{}, requests: map[string]int{}}

	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()

		name := filepath.Base(req.URL.Path)
		m.requests[name]++

		if name == manifestFilename {
			http.ServeContent(rw, req, name, m.modified, bytesReader(m.manifest))
			return
		}

		data, ok := m.files[name]
		if !ok {
			http.NotFound(rw, req)
			return
		}

		_, _ = rw.Write(data)
	}))
	t.Cleanup(srv.Close)

	return m, srv
}

// publish replaces the mirror content.
// listed are the manifest entries; served are the bytes served for each name.
func (m *mirror) publish(t *testing.T, generatedAt uint64, listed map[string][]byte, order []string, served map[string][]byte) {
	t.Helper()

	man := manifest{GeneratedAt: generatedAt, Comment: "test"}
	for _, name := range order {
		sum := sha256.Sum256(listed[name])
		man.Files = append(man.Files, manifestFile{Filename: name, Size: int64(len(listed[name])), Hash: hex.EncodeToString(sum[:])})
	}

	data, err := json.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.manifest = data
	m.files = served
	m.modified = time.Unix(1_800_000_000+int64(generatedAt), 0)
}

func (m *mirror) count(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.requests[name]
}

func readFixture(t *testing.T) []byte {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// assertReadable checks that a UPKI reader accepts the cache.
func assertReadable(t *testing.T, dir string) {
	t.Helper()

	checker, err := upki.NewCheckerWith(upki.DirOpener{Dir: dir}, upki.DirOpener{Dir: dir})
	if err != nil {
		t.Fatalf("the cache is not readable: %v", err)
	}

	_ = checker.Close()
}

func TestSync(t *testing.T) {
	filter := readFixture(t)
	m, srv := newMirror(t)

	files := map[string][]byte{fixture: filter}
	m.publish(t, 1, files, []string{fixture}, files)

	dir := t.TempDir()
	s := &Syncer{Dir: dir, Source: srv.URL}

	got, err := s.Sync(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if !got.Changed || len(got.Downloaded) != 1 || got.Downloaded[0] != fixture {
		t.Errorf("first run: got %+v", got)
	}

	if !got.GeneratedAt.Equal(time.Unix(1, 0)) {
		t.Errorf("GeneratedAt: got %v", got.GeneratedAt)
	}

	assertReadable(t, dir)

	// The manifest did not change: nothing is downloaded.
	got, err = s.Sync(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if got.Changed || len(got.Downloaded) != 0 {
		t.Errorf("second run: got %+v", got)
	}

	if n := m.count(fixture); n != 1 {
		t.Errorf("the filter was downloaded %d times, want 1", n)
	}
}

func TestSync_hashMismatch(t *testing.T) {
	filter := readFixture(t)
	m, srv := newMirror(t)

	dir := t.TempDir()
	s := &Syncer{Dir: dir, Source: srv.URL}

	files := map[string][]byte{fixture: filter}
	m.publish(t, 1, files, []string{fixture}, files)

	_, err := s.Sync(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	index, err := os.ReadFile(filepath.Join(dir, indexFilename))
	if err != nil {
		t.Fatal(err)
	}

	// The mirror lists a new filter but serves other bytes.
	corrupted := append([]byte{}, filter...)
	corrupted[len(corrupted)-1] ^= 0xff

	listed := map[string][]byte{fixture: filter, "new.filter.delta": filter}
	served := map[string][]byte{fixture: filter, "new.filter.delta": corrupted}
	m.publish(t, 2, listed, []string{fixture, "new.filter.delta"}, served)

	_, err = s.Sync(t.Context())
	if err == nil {
		t.Fatal("expected an error")
	}

	if _, err := os.Stat(filepath.Join(dir, "new.filter.delta")); !os.IsNotExist(err) {
		t.Errorf("the corrupted filter was written: %v", err)
	}

	after, err := os.ReadFile(filepath.Join(dir, indexFilename))
	if err != nil {
		t.Fatal(err)
	}

	if string(after) != string(index) {
		t.Error("index.bin changed after a failed run")
	}

	assertReadable(t, dir)
}

func TestSync_invalidFilter(t *testing.T) {
	m, srv := newMirror(t)

	// The hash matches, but this is not a clubcard filter.
	files := map[string][]byte{"bad.filter": []byte("not a filter")}
	m.publish(t, 1, files, []string{"bad.filter"}, files)

	dir := t.TempDir()

	_, err := (&Syncer{Dir: dir, Source: srv.URL}).Sync(t.Context())
	if err == nil {
		t.Fatal("expected an error")
	}

	for _, name := range []string{"bad.filter", indexFilename} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s was written: %v", name, err)
		}
	}
}

func TestSync_removeOldFilters(t *testing.T) {
	filter := readFixture(t)
	m, srv := newMirror(t)

	dir := t.TempDir()
	s := &Syncer{Dir: dir, Source: srv.URL}

	files := map[string][]byte{"old.filter": filter, fixture: filter}
	m.publish(t, 1, files, []string{"old.filter", fixture}, files)

	_, err := s.Sync(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	// Not a filter: must be kept.
	err = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("keep"), 0o644)
	if err != nil {
		t.Fatal(err)
	}

	files = map[string][]byte{fixture: filter}
	m.publish(t, 2, files, []string{fixture}, files)

	got, err := s.Sync(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if len(got.Removed) != 1 || got.Removed[0] != "old.filter" {
		t.Errorf("Removed: got %v", got.Removed)
	}

	if _, err := os.Stat(filepath.Join(dir, "old.filter")); !os.IsNotExist(err) {
		t.Errorf("old.filter was not removed: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Errorf("notes.txt was removed: %v", err)
	}

	assertReadable(t, dir)
}

func TestSync_incompleteCache(t *testing.T) {
	filter := readFixture(t)
	m, srv := newMirror(t)

	files := map[string][]byte{fixture: filter}
	m.publish(t, 1, files, []string{fixture}, files)

	dir := t.TempDir()
	s := &Syncer{Dir: dir, Source: srv.URL}

	_, err := s.Sync(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	err = os.Remove(filepath.Join(dir, fixture))
	if err != nil {
		t.Fatal(err)
	}

	// The manifest did not change, but a filter is missing: it must be downloaded again.
	got, err := s.Sync(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if len(got.Downloaded) != 1 {
		t.Errorf("Downloaded: got %v", got.Downloaded)
	}

	assertReadable(t, dir)
}

func TestSync_canceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := (&Syncer{Dir: t.TempDir(), Source: "http://127.0.0.1:1/"}).Sync(ctx)
	if err == nil {
		t.Fatal("expected an error")
	}
}
