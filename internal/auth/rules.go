package auth

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"golang.org/x/sync/singleflight"
)

var errRulesNotLoaded = errors.New("rules not loaded")

// rule is an API access rule (auth_api_permission): the same for all accounts, judged only by the session's device type and whether the login is completed;
// APIs with requireJWT=false are exempt from JWT (called before login); a request without a JWT is verified with the fixed key.
// When the last segment of path_pattern is *, it is a prefix rule (same as caddy's /x/*, matching any path below /x/); when method is *, any method matches.
type rule struct {
	pattern      string
	segs         []string // for a prefix rule, without the trailing *
	literals     int
	wildcard     bool
	platforms    []string // empty = no restriction
	allowPending bool
	requireJWT   bool
}

// ruleStore groups exact rules by "method + number of segments", with more literal segments first within a group; prefix rules are grouped by method, with more prefix segments first.
type ruleStore struct {
	load func(ctx context.Context) ([]ruleRow, error)

	mu     sync.RWMutex
	groups map[string][]rule
	prefix map[string][]rule
	loaded bool
	sf     singleflight.Group

	// skipped holds the rows already reported as unusable, so that each is logged once and not on every refresh.
	skippedMu sync.Mutex
	skipped   map[string]bool
}

// rulesLoadLog limits the error for a failed synchronous load of the rules (tried by requests until a load works).
var rulesLoadLog = log.NewLimiter(authFailureLogEvery)

// warnSkipped logs an unusable rule row once (misconfiguration of the auth tables: the gateway runs without it).
func (s *ruleStore) warnSkipped(row ruleRow, reason string) {
	key := row.Method + " " + row.PathPattern + " " + reason
	s.skippedMu.Lock()
	if s.skipped == nil {
		s.skipped = map[string]bool{}
	}
	seen := s.skipped[key]
	s.skipped[key] = true
	s.skippedMu.Unlock()
	if !seen {
		log.Warnf("[AUTH][RULES] skip %s %s: %s", row.Method, row.PathPattern, reason)
	}
}

func newRuleStore(load func(ctx context.Context) ([]ruleRow, error)) *ruleStore {
	return &ruleStore{load: load}
}

// anyMethod: when the method column has this value, any method matches.
const anyMethod = "*"

func groupKey(method string, n int) string {
	return strings.ToUpper(method) + "#" + strconv.Itoa(n)
}

func splitPath(p string) []string {
	return strings.Split(strings.Trim(p, "/"), "/")
}

func isParamSeg(s string) bool {
	return len(s) >= 2 && s[0] == '{' && s[len(s)-1] == '}'
}

// refresh reloads everything; on failure the existing rules are kept. An empty rule table is a valid state (everything is allowed).
func (s *ruleStore) refresh(ctx context.Context) error {
	rows, err := s.load(ctx)
	if err != nil {
		return err
	}
	groups := map[string][]rule{}
	prefix := map[string][]rule{}
	for _, row := range rows {
		var platforms []string
		if row.Platforms != "" {
			if err := json.Unmarshal([]byte(row.Platforms), &platforms); err != nil {
				s.warnSkipped(row, "invalid platforms: "+err.Error())
				continue
			}
		}
		segs := splitPath(row.PathPattern)
		r := rule{pattern: row.PathPattern, platforms: platforms, allowPending: row.AllowPending, requireJWT: row.RequireJWT}
		if segs[len(segs)-1] == "*" {
			r.wildcard = true
			segs = segs[:len(segs)-1]
		}
		if slices.Contains(segs, "*") {
			s.warnSkipped(row, "* is only allowed as the last segment")
			continue
		}
		r.segs = segs
		for _, seg := range segs {
			if !isParamSeg(seg) {
				r.literals++
			}
		}
		if r.wildcard {
			key := strings.ToUpper(row.Method)
			prefix[key] = append(prefix[key], r)
			continue
		}
		key := groupKey(row.Method, len(segs))
		groups[key] = append(groups[key], r)
	}
	for _, list := range groups {
		sort.SliceStable(list, func(i, j int) bool { return list[i].literals > list[j].literals })
	}
	for _, list := range prefix {
		sort.SliceStable(list, func(i, j int) bool {
			if len(list[i].segs) != len(list[j].segs) {
				return len(list[i].segs) > len(list[j].segs)
			}
			return list[i].literals > list[j].literals
		})
	}
	s.mu.Lock()
	s.groups = groups
	s.prefix = prefix
	s.loaded = true
	s.mu.Unlock()
	return nil
}

// match returns the matched rule, or nil when nothing matches. If rules were never loaded successfully, it loads them synchronously once first and returns errRulesNotLoaded on failure.
// Order: exact rules (specific method, then *) -> prefix rules (specific method, then *).
func (s *ruleStore) match(method, path string) (*rule, error) {
	if !s.isLoaded() {
		_, _, _ = s.sf.Do("load", func() (any, error) {
			ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			defer cancel()
			if err := s.refresh(ctx); err != nil {
				if ok, n := rulesLoadLog.Allow(); ok {
					log.Errorf("[AUTH][RULES] initial load failed (%d more since the last line): %s", n, log.SafeErr(err))
				}
			}
			return nil, nil
		})
		if !s.isLoaded() {
			return nil, errRulesNotLoaded
		}
	}
	segs := splitPath(path)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range []string{method, anyMethod} {
		list := s.groups[groupKey(m, len(segs))]
		for i := range list {
			if list[i].matches(segs) {
				return &list[i], nil
			}
		}
	}
	for _, m := range []string{strings.ToUpper(method), anyMethod} {
		list := s.prefix[m]
		for i := range list {
			// At least one more segment is required below the prefix
			if len(segs) > len(list[i].segs) && list[i].matches(segs) {
				return &list[i], nil
			}
		}
	}
	return nil, nil
}

func (s *ruleStore) isLoaded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loaded
}

func (r *rule) matches(segs []string) bool {
	for i, seg := range r.segs {
		if isParamSeg(seg) {
			if segs[i] == "" {
				return false
			}
			continue
		}
		if seg != segs[i] {
			return false
		}
	}
	return true
}

func (r *rule) allowsPlatform(platform string) bool {
	if len(r.platforms) == 0 {
		return true
	}
	for _, p := range r.platforms {
		if p == platform {
			return true
		}
	}
	return false
}
