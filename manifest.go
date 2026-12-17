package upkisync

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	manifestFilename = "manifest.json"

	// maxManifestSize bounds the manifest download.
	// The mirror manifest is about 4 KB for 30 files.
	maxManifestSize = 1 << 20

	// maxFilenames is the maximum number of filenames in index.bin (u16).
	maxFilenames = 1<<16 - 1

	// maxFilenameLen is the size of a filename slot in index.bin.
	maxFilenameLen = 32
)

// manifest is the list of files published by the mirror.
// The format is the one of rustls/upki.
type manifest struct {
	GeneratedAt uint64         `json:"generated_at"`
	Comment     string         `json:"comment"`
	Files       []manifestFile `json:"files"`
}

type manifestFile struct {
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
	Hash     string `json:"hash"`
}

func parseManifest(data []byte) (*manifest, error) {
	var m manifest
	err := json.Unmarshal(data, &m)
	if err != nil {
		return nil, fmt.Errorf("decode manifest: %w", err)
	}

	err = m.validate()
	if err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}

	return &m, nil
}

func (m *manifest) validate() error {
	if len(m.Files) == 0 {
		return errors.New("no files")
	}

	if len(m.Files) > maxFilenames {
		return fmt.Errorf("too many files: %d", len(m.Files))
	}

	seen := make(map[string]struct{}, len(m.Files))

	for _, f := range m.Files {
		err := validateFilename(f.Filename)
		if err != nil {
			return err
		}

		if _, ok := seen[f.Filename]; ok {
			return fmt.Errorf("duplicate filename %q", f.Filename)
		}

		seen[f.Filename] = struct{}{}

		if f.Size <= 0 {
			return fmt.Errorf("%s: invalid size %d", f.Filename, f.Size)
		}

		h, err := hex.DecodeString(f.Hash)
		if err != nil || len(h) != 32 {
			return fmt.Errorf("%s: invalid SHA-256 hash %q", f.Filename, f.Hash)
		}
	}

	return nil
}

func (m *manifest) generatedTime() time.Time {
	return time.Unix(int64(m.GeneratedAt), 0).UTC()
}

func (m *manifest) names() map[string]struct{} {
	names := make(map[string]struct{}, len(m.Files))
	for _, f := range m.Files {
		names[f.Filename] = struct{}{}
	}

	return names
}

// validateFilename applies the rustls/upki manifest rule, which is stricter than the C2SP spec:
// 1 to 32 bytes, an alphanumeric first character, then alphanumeric characters, '.', '_', or '-', and no "..".
// The name is joined to the cache directory only after this check.
func validateFilename(name string) error {
	if name == "" || len(name) > maxFilenameLen {
		return fmt.Errorf("invalid filename %q: length must be between 1 and %d", name, maxFilenameLen)
	}

	for i := range len(name) {
		c := name[i]

		switch {
		case isAlphanumeric(c):
		case i > 0 && (c == '_' || c == '-'):
		case i > 0 && c == '.' && name[i-1] != '.':
		default:
			return fmt.Errorf("invalid filename %q", name)
		}
	}

	return nil
}

func isAlphanumeric(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}
