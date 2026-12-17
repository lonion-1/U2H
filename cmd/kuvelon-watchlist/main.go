// kuvelon-watchlist: polite watcher for public bounty program pages.
// Config TOML is read from a RAM path fetched from the private vault.
// Stdout is aggregate-only with host masked as ***; detailed records go
// only to -out-records (a RAM file the workflow encrypts before upload).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/lonion-1/U2H/internal/watchlist"
)

func fail() {
	fmt.Fprintln(os.Stderr, "***")
	os.Exit(1)
}

func main() {
	config := flag.String("config", "", "watchlist TOML path (RAM)")
	dryRun := flag.Bool("dry-run", false, "validate only, zero network")
	outRecords := flag.String("out-records", "", "detailed JSONL out (RAM only, encrypted by caller)")
	silent := flag.Bool("silent", false, "")
	flag.Parse()
	if !*silent {
		fmt.Fprintln(os.Stderr, "Kuvelon Watchlist by EazyWhale\nSignature~ 🐳")
	}
	if *config == "" {
		fail()
	}
	data, err := os.ReadFile(*config)
	if err != nil {
		fail()
	}
	cfg, err := watchlist.Parse(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "*** config rejected:", err)
		os.Exit(2)
	}
	if *dryRun {
		enc, _ := json.Marshal(cfg.DryRun())
		fmt.Println(string(enc))
		return
	}
	agg, records := cfg.Run(context.Background())
	if *outRecords != "" {
		f, err := os.OpenFile(*outRecords, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			fail()
		}
		enc := json.NewEncoder(f)
		for _, rec := range records {
			if err := enc.Encode(rec); err != nil {
				f.Close()
				fail()
			}
		}
		if err := f.Close(); err != nil {
			fail()
		}
	}
	out, _ := json.Marshal(agg)
	fmt.Println(string(out))
}
