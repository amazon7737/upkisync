//go:build !windows

package upkisync

import "os"

// syncDir makes a rename durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}

	err = d.Sync()

	if closeErr := d.Close(); err == nil {
		err = closeErr
	}

	return err
}
