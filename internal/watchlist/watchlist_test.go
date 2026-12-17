package watchlist

import (
	"encoding/json"
	"strings"
	"testing"
)

const sample = `
[policy]
per_host_rps = 0.2
per_program_rps = 0.2
global_rps = 0.5
concurrency = 1
max_programs = 4
timeout_sec = 15

[[program]]
id = "a"
platform = "hackerone"
url = "https://hackerone.com/opportunities"

[[program]]
id = "b"
platform = "yeswehack"
url = "https://www.yeswehack.com/programs"
`

func TestParseAndDryRunMasked(t *testing.T) {
	cfg, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(cfg.DryRun())
	if strings.Contains(string(out), "hackerone") || strings.Contains(string(out), "yeswehack") {
		t.Fatalf("aggregate leaks host: %s", out)
	}
	if !strings.Contains(string(out), "***") {
		t.Fatalf("aggregate not masked: %s", out)
	}
}

func TestRejectsRandomHostAndHighRate(t *testing.T) {
	bad := strings.Replace(sample, "https://hackerone.com/opportunities", "https://example.com/opportunities", 1)
	if _, err := Parse([]byte(bad)); err == nil {
		t.Fatal("random host accepted")
	}
	hot := strings.Replace(sample, "per_host_rps = 0.2", "per_host_rps = 0.21", 1)
	if _, err := Parse([]byte(hot)); err == nil {
		t.Fatal("per-host rate above 0.2 accepted")
	}
	par := strings.Replace(sample, "concurrency = 1", "concurrency = 2", 1)
	if _, err := Parse([]byte(par)); err == nil {
		t.Fatal("concurrency >1 accepted")
	}
	bare := strings.Replace(sample, "https://hackerone.com/opportunities", "https://hackerone.com/", 1)
	if _, err := Parse([]byte(bare)); err == nil {
		t.Fatal("bare host accepted")
	}
}

func TestRobotsLongestMatch(t *testing.T) {
	r := parseRobots("User-agent: *\nDisallow: /programs\nAllow: /programs/public\n")
	if r.allowed("/programs") || !r.allowed("/programs/public/x") || !r.allowed("/other") {
		t.Fatal("robots longest-match wrong")
	}
}
