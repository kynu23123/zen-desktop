package forkbackend

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

type Rule struct {
	ID         string `json:"id,omitempty"`
	Action     string `json:"action"`
	Domain     string `json:"domain"`
	App        string `json:"app,omitempty"`
	Subdomains bool   `json:"subdomains,omitempty"`
}

type Decision struct {
	Action    string `json:"action"`
	Reason    string `json:"reason"`
	RuleID    string `json:"rule_id,omitempty"`
	Temporary bool   `json:"temporary,omitempty"`
}

func NewRule(action, domain, app string, subdomains bool) (Rule, error) {
	domain, err := Domain(domain)
	if err != nil {
		return Rule{}, err
	}
	if action != "allow" && action != "block" {
		return Rule{}, errors.New("action must be allow or block")
	}
	app = strings.ToLower(app)
	if app != "" && !appID(app) {
		return Rule{}, errors.New("invalid app ID; use a short executable name or an ID from a trusted fixture")
	}
	return Rule{Action: action, Domain: domain, App: app, Subdomains: subdomains}, nil
}

func (s *State) AddRule(r Rule) (Rule, error) {
	if len(s.Rules) >= maxRules {
		return Rule{}, errors.New("rule limit reached; roll back an existing rule")
	}
	r.ID = randomID()
	s.Rules = append(s.Rules, r)
	return r, nil
}

func (s *State) Rollback(id string) error {
	for i, r := range s.Rules {
		if r.ID == id {
			s.Rules = append(s.Rules[:i], s.Rules[i+1:]...)
			return nil
		}
	}
	for i, r := range s.Repairs {
		if r.ID == id && r.Approved {
			s.Repairs = append(s.Repairs[:i], s.Repairs[i+1:]...)
			return nil
		}
	}
	return errors.New("active rule or repair not found")
}

// Decide prefers app-specific rules, then the closest domain, exact matches, and the newest rule.
func (s State) Decide(domain, app string, now time.Time) Decision {
	result := s.baseDecision(domain, app)
	if result.Action != "block" {
		return result
	}
	for _, r := range s.Repairs {
		if r.Approved && now.Before(r.Expires) && r.Domain == domain && r.App == app && r.BlockRuleID == result.RuleID {
			return Decision{Action: "allow", Reason: "approved temporary repair for this exact destination", RuleID: r.ID, Temporary: true}
		}
	}
	return result
}

func (s State) baseDecision(domain, app string) Decision {
	best := -1
	result := Decision{Action: "allow", Reason: "no matching rule"}
	for _, r := range s.Rules {
		if r.App != "" && r.App != app {
			continue
		}
		if domain != r.Domain && (!r.Subdomains || !strings.HasSuffix(domain, "."+r.Domain)) {
			continue
		}
		rank := 2 * len(r.Domain)
		if !r.Subdomains {
			rank++
		}
		if r.App != "" {
			rank += 1024
		}
		if rank >= best {
			best = rank
			result = Decision{Action: r.Action, Reason: "matched local rule", RuleID: r.ID}
		}
	}
	return result
}

func Domain(value string) (string, error) {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	if len(value) == 0 || len(value) > 253 {
		return "", errors.New("invalid DNS domain length")
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid DNS label")
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' && ch != '_' {
				return "", errors.New("domain must use ASCII DNS labels")
			}
		}
	}
	return value, nil
}

func appID(app string) bool {
	if len(app) == 0 || len(app) > 100 {
		return false
	}
	for _, c := range app {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

type Repair struct {
	ID          string    `json:"id"`
	Domain      string    `json:"domain"`
	App         string    `json:"app,omitempty"`
	BlockRuleID string    `json:"block_rule_id"`
	Expires     time.Time `json:"expires"`
	Approved    bool      `json:"approved"`
	Reason      string    `json:"reason"`
}

func (s *State) ScanRepair(domain, app string, now time.Time) (Repair, error) {
	domain, err := Domain(domain)
	if err != nil {
		return Repair{}, err
	}
	app = strings.ToLower(app)
	if app != "" && !appID(app) {
		return Repair{}, errors.New("invalid app ID")
	}
	rule := s.Decide(domain, app, now)
	if rule.Action != "block" {
		return Repair{}, errors.New("destination has no active block")
	}
	for _, e := range s.Events {
		if (e.Source != "dns" && e.Source != "proxy") || e.Domain != domain || e.App != app || e.Outcome != "blocked" || e.RuleID != rule.RuleID ||
			e.At.Before(now.Add(-5*time.Minute)) || e.At.After(now) {
			continue
		}
		for _, pending := range s.Repairs {
			if !pending.Approved && now.Before(pending.Expires) && pending.Domain == domain && pending.App == app && pending.BlockRuleID == rule.RuleID {
				return pending, nil
			}
		}
		if len(s.Repairs) >= 64 {
			return Repair{}, errors.New("repair queue is full")
		}
		r := Repair{ID: randomID(), Domain: domain, App: app, BlockRuleID: rule.RuleID, Expires: now.Add(5 * time.Minute),
			Reason: "recent local block matches the reported destination; correlation does not establish cause"}
		s.Repairs = append(s.Repairs, r)
		return r, nil
	}
	return Repair{}, errors.New("no matching block observed in the last five minutes")
}

// ScanRecentRepairs proposes repairs only for observed user navigation blocked by an active local proxy rule.
func (s *State) ScanRecentRepairs(now time.Time) []Repair {
	result := make([]Repair, 0, 5)
	seen := make(map[[2]string]bool)
	for i := len(s.Events) - 1; i >= 0 && len(result) < 5; i-- {
		e := s.Events[i]
		if e.Source != "proxy" || e.Outcome != "blocked" || !e.UserNavigation || e.RuleID == "" ||
			e.At.Before(now.Add(-5*time.Minute)) || e.At.After(now) ||
			s.Decide(e.Domain, e.App, now).RuleID != e.RuleID {
			continue
		}
		key := [2]string{e.Domain, e.App}
		if seen[key] {
			continue
		}
		seen[key] = true
		if repair, err := s.ScanRepair(e.Domain, e.App, now); err == nil {
			result = append(result, repair)
		}
	}
	return result
}

func (s *State) ApproveRepair(id string, now time.Time) (Repair, error) {
	for i, r := range s.Repairs {
		if r.ID != id || r.Approved || !now.Before(r.Expires) {
			continue
		}
		decision := s.Decide(r.Domain, r.App, now)
		if decision.Action != "block" || decision.RuleID != r.BlockRuleID {
			return Repair{}, errors.New("rule changed since repair scan")
		}
		r.Approved = true
		r.Expires = now.Add(10 * time.Minute)
		s.Repairs[i] = r
		return r, nil
	}
	return Repair{}, fmt.Errorf("pending repair not found or expired")
}
