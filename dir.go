package upkisync

import (
	"os"
	"path/filepath"
	"runtime"
)

// DefaultDir returns the user cache directory that Go 1.28 crypto/tls looks at first
// when tls.Config.UPKIRevocation.Directory is empty.
// It is the directory used by rustls/upki for the current user.
func DefaultDir() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}

	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(cache, "dev.rustls.upki", "revocation"), nil
	case "windows":
		return filepath.Join(cache, "rustls", "upki", "cache", "revocation"), nil
	default:
		return filepath.Join(cache, "upki", "revocation"), nil
	}
}
