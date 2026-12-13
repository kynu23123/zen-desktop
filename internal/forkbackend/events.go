package forkbackend

import (
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Event struct {
	At             time.Time       `json:"at"`
	Source         string          `json:"source"`
	App            string          `json:"app,omitempty"`
	Domain         string          `json:"domain,omitempty"`
	Outcome        string          `json:"outcome"`
	RuleID         string          `json:"rule_id,omitempty"`
	UserNavigation bool            `json:"user_navigation,omitempty"`
	DNSAnswers     []netip.Addr    `json:"dns_answers,omitempty"`
	Peer           *netip.AddrPort `json:"actual_peer,omitempty"`
	ActualBytes    *uint64         `json:"actual_bytes,omitempty"`
}

type Tracker struct {
	Domain       string `json:"domain"`
	Organization string `json:"organization"`
	Category     string `json:"category"`
	Source       string `json:"source"`
}

type Score struct {
	App                 string    `json:"app"`
	Score               *int      `json:"score"`
	Confidence          string    `json:"confidence"`
	ObservedDomains     int       `json:"observed_domains"`
	KnownTrackerDomains int       `json:"known_tracker_domains"`
	UnclassifiedDomains int       `json:"unclassified_domains"`
	Reasons             []Tracker `json:"reasons"`
}

func Scores(events []Event, catalog []Tracker) ([]Score, error) {
	if len(events) > 10000 || len(catalog) > 10000 {
		return nil, errors.New("analytics input exceeds row limit")
	}
	catalogByDomain := make(map[string]Tracker, len(catalog))
	for _, tracker := range catalog {
		domain, err := Domain(tracker.Domain)
		if err != nil || tracker.Category == "" || tracker.Source == "" || tracker.Organization == "" {
			return nil, errors.New("invalid tracker metadata; domain, organization, category and source are required")
		}
		tracker.Domain = domain
		if _, exists := catalogByDomain[domain]; exists {
			return nil, errors.New("duplicate tracker domain")
		}
		catalogByDomain[domain] = tracker
	}
	observed := make(map[string]map[string]bool)
	for _, e := range events {
		if e.Domain == "" {
			continue
		}
		domain, err := Domain(e.Domain)
		if err != nil || (e.App != "" && !appID(e.App)) {
			return nil, errors.New("invalid domain or app in observed metadata")
		}
		if observed[e.App] == nil {
			observed[e.App] = make(map[string]bool)
		}
		observed[e.App][domain] = true
	}
	result := make([]Score, 0, len(observed))
	for app, domains := range observed {
		score := Score{App: app, ObservedDomains: len(domains), Confidence: "insufficient", Reasons: []Tracker{}}
		for domain := range domains {
			for candidate := domain; candidate != ""; {
				if tracker, found := catalogByDomain[candidate]; found {
					score.Reasons = append(score.Reasons, tracker)
					break
				}
				_, rest, found := strings.Cut(candidate, ".")
				if !found {
					break
				}
				candidate = rest
			}
		}
		sort.Slice(score.Reasons, func(i, j int) bool { return score.Reasons[i].Domain < score.Reasons[j].Domain })
		score.KnownTrackerDomains = len(score.Reasons)
		score.UnclassifiedDomains = score.ObservedDomains - score.KnownTrackerDomains
		if app != "" && score.KnownTrackerDomains > 0 {
			n := 100 - score.KnownTrackerDomains*10
			if n < 0 {
				n = 0
			}
			score.Score = &n
			score.Confidence = "limited: observed tracker evidence only"
		}
		result = append(result, score)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].App < result[j].App })
	return result, nil
}

type BandwidthRow struct {
	App                    string  `json:"app,omitempty"`
	Domain                 string  `json:"domain"`
	ActualBytes            *uint64 `json:"actual_bytes"`
	MeasuredExchanges      int     `json:"measured_exchanges"`
	BlockedQueries         int     `json:"blocked_queries"`
	ProxyResponseBodyBytes *uint64 `json:"proxy_response_body_bytes"`
	ProxyMeasuredResponses int     `json:"proxy_measured_responses"`
	BlockedProxyRequests   int     `json:"blocked_proxy_requests"`
	EstimatedBlockedBytes  *uint64 `json:"estimated_blocked_bytes"`
}

func Bandwidth(events []Event) []BandwidthRow {
	type key struct{ app, domain string }
	totals := make(map[key]BandwidthRow)
	for _, e := range events {
		k := key{e.App, e.Domain}
		row := totals[k]
		row.App, row.Domain = e.App, e.Domain
		if e.Outcome == "blocked" {
			switch e.Source {
			case "dns":
				row.BlockedQueries++
			case "proxy":
				row.BlockedProxyRequests++
			}
		}
		if e.Source == "proxy" && e.Outcome == "forwarded" && e.ActualBytes != nil {
			if row.ProxyResponseBodyBytes == nil {
				row.ProxyResponseBodyBytes = new(uint64)
			}
			*row.ProxyResponseBodyBytes += *e.ActualBytes
			row.ProxyMeasuredResponses++
		}
		if e.ActualBytes != nil && e.Source == "dns" && e.Outcome == "forwarded" {
			if row.ActualBytes == nil {
				row.ActualBytes = new(uint64)
			}
			*row.ActualBytes += *e.ActualBytes
			row.MeasuredExchanges++
		}
		totals[k] = row
	}
	rows := make([]BandwidthRow, 0, len(totals))
	for _, row := range totals {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].App != rows[j].App {
			return rows[i].App < rows[j].App
		}
		return rows[i].Domain < rows[j].Domain
	})
	return rows
}

func Explain(domain, app string, decision Decision) string {
	label := domain
	if app != "" {
		label += " for " + app
	}
	if decision.RuleID == "" {
		return label + ": " + decision.Action + " because " + decision.Reason + "."
	}
	return label + ": " + decision.Action + " because " + decision.Reason + " (" + strconv.Quote(decision.RuleID) + ")."
}
