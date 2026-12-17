// Command upkisync fills and refreshes a UPKI revocation cache directory.
//
// It is the same job as "upki fetch" from rustls/upki, for systems without it:
// a container sidecar, a cron job, or an init container.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/amazon7737/upkisync"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("upkisync: ")

	dir := flag.String("dir", "", "cache directory (default: the user cache directory read by Go crypto/tls)")
	source := flag.String("source", upkisync.DefaultSource, "base URL of the mirror")
	interval := flag.Duration("interval", 0, "run again after this duration (0: run once)")
	flag.Parse()

	if *dir == "" {
		d, err := upkisync.DefaultDir()
		if err != nil {
			log.Fatal(err)
		}

		*dir = d
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	s := &upkisync.Syncer{Dir: *dir, Source: *source}

	err := run(ctx, s, *interval)
	if err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, s *upkisync.Syncer, interval time.Duration) error {
	for {
		result, err := s.Sync(ctx)

		switch {
		case err != nil && interval == 0:
			return err
		case err != nil:
			log.Print(err)
		default:
			fmt.Printf("%s: generated at %s, %d downloaded, %d removed\n",
				s.Dir, result.GeneratedAt.Format(time.RFC3339), len(result.Downloaded), len(result.Removed))
		}

		if interval == 0 {
			return nil
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}
