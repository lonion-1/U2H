// Package watchlist implements a polite, fail-closed watcher for public
// bug-bounty program pages only (HackerOne/Bugcrowd/Intigriti/YesWeHack).
// The watchlist TOML lives in the private kuvelon-vault; this package never
// prints hosts or URLs. Stdout aggregates are masked ("***" discipline):
// detailed per-entry records are returned to the caller, which encrypts
// them before they leave RAM.
package watchlist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Hard caps. TOML can only lower these, never raise them.
const (
	MaxPerHostRPS    = 0.2 // task cap: <=0.2 rps per host, concurrency 1
	MaxPerProgramRPS = 0.5
	MaxGlobalRPS     = 1.0
	MaxPrograms      = 8
	maxBodyBytes     = 256 << 10
	maxRedirects     = 3
)

// platformDomains is the closed allowlist: public program pages of known
// bounty platforms only, never arbitrary hosts.
var platformDomains = map[string]string{
	"hackerone": "hackerone.com",
	"bugcrowd":  "bugcrowd.com",
	"intigriti": "intigriti.com",
	"yeswehack": "yeswehack.com",
}

type Policy struct {
	PerHostRPS    float64
	PerProgramRPS float64
	GlobalRPS     float64
	Concurrency   int
	MaxPrograms   int
	TimeoutSec    int
}

type Program struct {
	ID       string
	Platform string
	URL      string
	host     string
	path     string
}

type Config struct {
	Policy   Policy
	Programs []Program
}

// Parse parses the restricted watchlist TOML subset:
// [policy] numeric keys, then [[program]] tables with id/platform/url.
// Unknown keys, sections, or value shapes are rejected (fail-closed).
func Parse(data []byte) (*Config, error) {
	cfg := &Config{Policy: Policy{PerHostRPS: MaxPerHostRPS, PerProgramRPS: MaxPerProgramRPS, GlobalRPS: MaxGlobalRPS, Concurrency: 1, MaxPrograms: MaxPrograms, TimeoutSec: 15}}
	section := ""
	var cur *Program
	flush := func() {
		if cur != nil {
			cfg.Programs = append(cfg.Programs, *cur)
			cur = nil
		}
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "[policy]" {
			flush()
			section = "policy"
			continue
		}
		if line == "[[program]]" {
			flush()
			section = "program"
			cur = &Program{}
			continue
		}
		if strings.HasPrefix(line, "[") {
			return nil, errors.New("unknown section")
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("bad line")
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch section {
		case "policy":
			if err := setPolicy(&cfg.Policy, k, v); err != nil {
				return nil, err
			}
		case "program":
			s, err := strconv.Unquote(v)
			if err != nil {
				return nil, errors.New("program values must be quoted strings")
			}
			switch k {
			case "id":
				cur.ID = s
			case "platform":
				cur.Platform = s
			case "url":
				cur.URL = s
			default:
				return nil, errors.New("unknown program key")
			}
		default:
			return nil, errors.New("key outside section")
		}
	}
	flush()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func setPolicy(p *Policy, k, v string) error {
	f, ferr := strconv.ParseFloat(v, 64)
	switch k {
	case "per_host_rps":
		p.PerHostRPS = f
	case "per_program_rps":
		p.PerProgramRPS = f
	case "global_rps":
		p.GlobalRPS = f
	case "concurrency":
		p.Concurrency = int(f)
	case "max_programs":
		p.MaxPrograms = int(f)
	case "timeout_sec":
		p.TimeoutSec = int(f)
	default:
		return errors.New("unknown policy key")
	}
	if ferr != nil {
		return errors.New("policy value must be numeric")
	}
	return nil
}

func (c *Config) Validate() error {
	p := c.Policy
	if p.PerHostRPS <= 0 || p.PerHostRPS > MaxPerHostRPS {
		return fmt.Errorf("per_host_rps exceeds hard cap %.2f", MaxPerHostRPS)
	}
	if p.PerProgramRPS <= 0 || p.PerProgramRPS > MaxPerProgramRPS {
		return errors.New("per_program_rps exceeds hard cap")
	}
	if p.GlobalRPS <= 0 || p.GlobalRPS > MaxGlobalRPS {
		return errors.New("global_rps exceeds hard cap")
	}
	if p.Concurrency != 1 {
		return errors.New("concurrency must be 1")
	}
	if p.MaxPrograms < 1 || p.MaxPrograms > MaxPrograms {
		return errors.New("max_programs out of range")
	}
	if p.TimeoutSec < 1 || p.TimeoutSec > 30 {
		return errors.New("timeout_sec out of range")
	}
	if len(c.Programs) == 0 || len(c.Programs) > p.MaxPrograms {
		return errors.New("program count out of range")
	}
	seen := map[string]bool{}
	for i := range c.Programs {
		pr := &c.Programs[i]
		dom, ok := platformDomains[pr.Platform]
		if !ok || pr.ID == "" || seen[pr.ID] {
			return errors.New("unknown platform or duplicate/empty id")
		}
		seen[pr.ID] = true
		u, err := url.Parse(pr.URL)
		if err != nil || u.Scheme != "https" || u.User != nil {
			return errors.New("url must be https without userinfo")
		}
		host := strings.ToLower(u.Hostname())
		if host != dom && !strings.HasSuffix(host, "."+dom) {
			return errors.New("host outside platform allowlist")
		}
		if port := u.Port(); port != "" && port != "443" {
			return errors.New("non-standard port rejected")
		}
		if u.Path == "" || u.Path == "/" {
			return errors.New("program page path required, bare host rejected")
		}
		pr.host, pr.path = host, u.Path
	}
	return nil
}

// limiter is a pacing limiter: one slot per key per interval.
type limiter struct {
	mu       sync.Mutex
	next     map[string]time.Time
	interval time.Duration
}

func newLimiter(rps float64) *limiter {
	return &limiter{next: map[string]time.Time{}, interval: time.Duration(float64(time.Second) / rps)}
}

func (l *limiter) wait(ctx context.Context, key string) error {
	l.mu.Lock()
	now := time.Now()
	t := l.next[key]
	if t.Before(now) {
		t = now
	}
	l.next[key] = t.Add(l.interval)
	l.mu.Unlock()
	d := time.Until(t)
	if d <= 0 {
		return nil
	}
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// robots rules with longest-match Allow/Disallow for * and our UA.
type robotsRules struct{ allow, disallow []string }

func parseRobots(body string) robotsRules {
	var r robotsRules
	applies := false
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "user-agent":
			applies = v == "*" || strings.EqualFold(v, "KuvelonWatchlist")
		case "disallow":
			if applies && v != "" {
				r.disallow = append(r.disallow, v)
			}
		case "allow":
			if applies && v != "" {
				r.allow = append(r.allow, v)
			}
		}
	}
	return r
}

func (r robotsRules) allowed(path string) bool {
	best, ok := -1, true
	for _, d := range r.disallow {
		if strings.HasPrefix(path, d) && len(d) > best {
			best, ok = len(d), false
		}
	}
	for _, a := range r.allow {
		if strings.HasPrefix(path, a) && len(a) > best {
			best, ok = len(a), true
		}
	}
	return ok
}

type Record struct {
	ProgramID       string `json:"program_id"`
	Platform        string `json:"platform"`
	Host            string `json:"host"`
	Path            string `json:"path"`
	HTTPStatus      int    `json:"http_status"`
	RobotsBlocked   bool   `json:"robots_blocked"`
	SecurityPresent bool   `json:"security_txt_present"`
	Bytes           int    `json:"bytes"`
	BodySHA256      string `json:"body_sha256,omitempty"`
	ErrorClass      string `json:"error_class,omitempty"`
}

// Aggregate is the only stdout/log output: counts only, host masked.
type Aggregate struct {
	Mode             string         `json:"mode"`
	Host             string         `json:"host"`
	Programs         int            `json:"programs"`
	Hosts            int            `json:"hosts"`
	PerHostRPS       float64        `json:"per_host_rps"`
	PerProgramRPS    float64        `json:"per_program_rps"`
	GlobalRPS        float64        `json:"global_rps"`
	Concurrency      int            `json:"concurrency"`
	Requests         int            `json:"requests,omitempty"`
	StatusClass      map[string]int `json:"status_class,omitempty"`
	RobotsFetches    int            `json:"robots_fetches,omitempty"`
	RobotsBlocked    int            `json:"robots_blocked,omitempty"`
	SecurityFetches  int            `json:"security_fetches,omitempty"`
	SecurityPresent  int            `json:"security_present,omitempty"`
	BytesTotal       int            `json:"bytes_total,omitempty"`
	Errors           int            `json:"errors,omitempty"`
	DurationMS       int64          `json:"duration_ms,omitempty"`
	EffectiveRPS     float64        `json:"effective_rps,omitempty"`
	PerProgramCounts map[string]int `json:"per_program_counts,omitempty"`
}

func (c *Config) aggregate(mode string) Aggregate {
	hosts := map[string]bool{}
	for _, p := range c.Programs {
		hosts[p.host] = true
	}
	return Aggregate{Mode: mode, Host: "***", Programs: len(c.Programs), Hosts: len(hosts),
		PerHostRPS: c.Policy.PerHostRPS, PerProgramRPS: c.Policy.PerProgramRPS,
		GlobalRPS: c.Policy.GlobalRPS, Concurrency: c.Policy.Concurrency}
}

// DryRun validates and reports aggregate only; zero network.
func (c *Config) DryRun() Aggregate { return c.aggregate("dry-run") }

type runner struct {
	cfg      *Config
	client   *http.Client
	hostLim  *limiter
	progLim  *limiter
	globLim  *limiter
	robots   map[string]*robotsRules // per-run cache, one fetch per host
	security map[string]bool         // per-run cache, one fetch per host
	agg      Aggregate
}

func (r *runner) pace(ctx context.Context, host, prog string) error {
	if err := r.hostLim.wait(ctx, host); err != nil {
		return err
	}
	if err := r.progLim.wait(ctx, prog); err != nil {
		return err
	}
	return r.globLim.wait(ctx, "global")
}

func (r *runner) get(ctx context.Context, rawurl, host, prog string) (int, []byte, error) {
	if err := r.pace(ctx, host, prog); err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "KuvelonWatchlist/1.0")
	req.Header.Set("Accept", "text/html,text/plain;q=0.8")
	r.agg.Requests++
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	return resp.StatusCode, body, err
}

func (r *runner) robotsFor(ctx context.Context, host, prog string) *robotsRules {
	if rules, ok := r.robots[host]; ok {
		return rules
	}
	r.agg.RobotsFetches++
	status, body, err := r.get(ctx, "https://"+host+"/robots.txt", host, prog)
	var rules *robotsRules
	if err == nil && status == http.StatusOK {
		parsed := parseRobots(string(body))
		rules = &parsed
	} else if err == nil && status == http.StatusNotFound {
		parsed := robotsRules{} // no robots.txt: allowed
		rules = &parsed
	}
	// Any other outcome (403/429/5xx/network): fail-closed, nil = blocked.
	r.robots[host] = rules
	return rules
}

func (r *runner) securityFor(ctx context.Context, host, prog string, rules *robotsRules) bool {
	if present, ok := r.security[host]; ok {
		return present
	}
	present := false
	if rules != nil && rules.allowed("/.well-known/security.txt") {
		r.agg.SecurityFetches++
		status, body, err := r.get(ctx, "https://"+host+"/.well-known/security.txt", host, prog)
		present = err == nil && status == http.StatusOK && len(body) > 0
	}
	r.security[host] = present
	return present
}

// Run executes sequentially (concurrency 1) with three-layer pacing.
func (c *Config) Run(ctx context.Context) (Aggregate, []Record) {
	start := time.Now()
	r := &runner{cfg: c, hostLim: newLimiter(c.Policy.PerHostRPS),
		progLim: newLimiter(c.Policy.PerProgramRPS), globLim: newLimiter(c.Policy.GlobalRPS),
		robots: map[string]*robotsRules{}, security: map[string]bool{}, agg: c.aggregate("live")}
	r.agg.StatusClass = map[string]int{}
	r.agg.PerProgramCounts = map[string]int{}
	r.client = &http.Client{
		Timeout: time.Duration(c.Policy.TimeoutSec) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("redirect cap")
			}
			if !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) || req.URL.Scheme != "https" {
				return errors.New("cross-host redirect rejected")
			}
			return nil
		},
	}
	var records []Record
	ids := []string{}
	for i, pr := range c.Programs {
		opaque := fmt.Sprintf("p%d", i+1)
		ids = append(ids, opaque)
		rec := Record{ProgramID: pr.ID, Platform: pr.Platform, Host: pr.host, Path: pr.path}
		rules := r.robotsFor(ctx, pr.host, pr.ID)
		rec.SecurityPresent = r.securityFor(ctx, pr.host, pr.ID, rules)
		if rec.SecurityPresent {
			r.agg.SecurityPresent++
		}
		if rules == nil || !rules.allowed(pr.path) {
			rec.RobotsBlocked = true
			r.agg.RobotsBlocked++
			records = append(records, rec)
			r.agg.PerProgramCounts[opaque] = 0
			continue
		}
		status, body, err := r.get(ctx, pr.URL, pr.host, pr.ID)
		rec.HTTPStatus = status
		rec.Bytes = len(body)
		r.agg.BytesTotal += len(body)
		if err != nil {
			rec.ErrorClass = "fetch_error"
			r.agg.Errors++
		} else {
			sum := sha256.Sum256(body)
			rec.BodySHA256 = hex.EncodeToString(sum[:])
			r.agg.StatusClass[fmt.Sprintf("%dxx", status/100)]++
		}
		r.agg.PerProgramCounts[opaque] = 1
		records = append(records, rec)
	}
	sort.Strings(ids)
	r.agg.DurationMS = time.Since(start).Milliseconds()
	if r.agg.DurationMS > 0 {
		r.agg.EffectiveRPS = float64(r.agg.Requests) / (float64(r.agg.DurationMS) / 1000)
	}
	return r.agg, records
}
