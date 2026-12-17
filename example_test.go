package upkisync_test

import (
	"context"
	"log"
	"time"

	"github.com/amazon7737/upkisync"
)

// Refresh the cache in the background, and give the same directory to the TLS clients:
//
//	cfg := &tls.Config{UPKIRevocation: tls.UPKIRevocationConfig{Directory: dir}} // Go 1.28
func Example() {
	dir := "/var/cache/myapp/upki"

	s := &upkisync.Syncer{Dir: dir}

	go func() {
		ticker := time.NewTicker(2 * time.Hour)
		defer ticker.Stop()

		for {
			result, err := s.Sync(context.Background())
			if err != nil {
				// The previous cache stays usable.
				log.Printf("UPKI revocation cache: %v", err)
			} else if time.Since(result.GeneratedAt) > 24*time.Hour {
				log.Printf("UPKI revocation cache: data generated at %s", result.GeneratedAt)
			}

			<-ticker.C
		}
	}()
}
