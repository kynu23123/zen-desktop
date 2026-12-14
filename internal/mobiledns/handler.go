// Package mobiledns serves encrypted DNS for the iOS client and VPN gateways.
package mobiledns

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxQuery = 4096
	dnsType  = "application/dns-message"
)

type Config struct {
	Version   int                `json:"version"`
	Ads       []forkbackend.Rule `json:"ads"`
	Trackers  []forkbackend.Rule `json:"trackers"`
	Overrides []forkbackend.Rule `json:"overrides"`
}

type Resolver interface {
	Query(context.Context, dnsmessage.Question) (*dnsmessage.Message, error)
}

type Handler struct {
	token    string
	profiles map[string]forkbackend.State
	upstream Resolver
	inflight chan struct{}
}

func NewHandler(token string, config Config, upstream Resolver) (*Handler, error) {
	if upstream == nil {
		return nil, errors.New("DNS upstream is required")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(decoded) < 24 || len(decoded) > 64 {
		return nil, errors.New("access token must encode 24–64 random bytes as unpadded base64url")
	}
	if config.Version != 1 {
		return nil, errors.New("DNS policy version must be 1")
	}
	if len(config.Ads)+len(config.Trackers)+len(config.Overrides) > 5000 {
		return nil, errors.New("DNS policy exceeds 5,000 rules")
	}
	config.Ads = slices.Clone(config.Ads)
	config.Trackers = slices.Clone(config.Trackers)
	config.Overrides = slices.Clone(config.Overrides)
	for name, rules := range map[string][]forkbackend.Rule{"ads": config.Ads, "trackers": config.Trackers, "overrides": config.Overrides} {
		for i, rule := range rules {
			if rule.App != "" || rule.ID != "" {
				return nil, fmt.Errorf("%s rule %d: DNS accepts domain rules without app IDs or rule IDs", name, i+1)
			}
			validated, err := forkbackend.NewRule(rule.Action, rule.Domain, "", rule.Subdomains)
			if err != nil {
				return nil, fmt.Errorf("%s rule %d: %w", name, i+1, err)
			}
			rules[i] = validated
		}
	}
	combine := func(groups ...[]forkbackend.Rule) forkbackend.State {
		var state forkbackend.State
		for _, group := range groups {
			state.Rules = append(state.Rules, group...)
		}
		return state
	}
	return &Handler{
		token: token, upstream: upstream, inflight: make(chan struct{}, 64),
		profiles: map[string]forkbackend.State{
			"ads":              combine(config.Ads, config.Overrides),
			"trackers":         combine(config.Trackers, config.Overrides),
			"ads-and-trackers": combine(config.Ads, config.Trackers, config.Overrides),
		},
	}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/dns-query/")
	token, profile, validPath := strings.Cut(path, "/")
	policy, profileExists := h.profiles[profile]
	if !ok || !validPath || !profileExists || subtle.ConstantTimeCompare([]byte(token), []byte(h.token)) != 1 {
		http.NotFound(w, r)
		return
	}
	select {
	case h.inflight <- struct{}{}:
		defer func() { <-h.inflight }()
	default:
		http.Error(w, "resolver busy", http.StatusServiceUnavailable)
		return
	}
	raw, status := readRequest(w, r)
	if status != http.StatusOK {
		http.Error(w, http.StatusText(status), status)
		return
	}
	var query dnsmessage.Message
	if query.Unpack(raw) != nil || query.Response || query.OpCode != 0 || len(query.Questions) != 1 ||
		len(query.Answers) != 0 || len(query.Authorities) != 0 || query.Questions[0].Class != dnsmessage.ClassINET {
		http.Error(w, "invalid DNS question", http.StatusBadRequest)
		return
	}
	answer := h.answer(r.Context(), policy, query)
	wire, err := answer.Pack()
	if err != nil || len(wire) > 65535 {
		http.Error(w, "invalid DNS response", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", dnsType)
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write(wire)
}

func (h *Handler) answer(ctx context.Context, policy forkbackend.State, query dnsmessage.Message) *dnsmessage.Message {
	q := query.Questions[0]
	reply := &dnsmessage.Message{Header: dnsmessage.Header{
		ID: query.ID, Response: true, RecursionDesired: query.RecursionDesired, RecursionAvailable: true,
	}, Questions: query.Questions}
	domain, err := forkbackend.Domain(q.Name.String())
	if err != nil {
		reply.RCode = dnsmessage.RCodeRefused
		return reply
	}
	if policy.Decide(domain, "", time.Now()).Action == "block" {
		reply.RCode = dnsmessage.RCodeNameError
		return reply
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Pass a question, not the client's wire message or EDNS options, to Zen's DoH client.
	answer, err := h.upstream.Query(ctx, q)
	if err != nil || answer == nil {
		reply.RCode = dnsmessage.RCodeServerFailure
		return reply
	}
	answer.ID = query.ID
	answer.RecursionDesired = query.RecursionDesired
	answer.AuthenticData = false
	return answer
}

func readRequest(w http.ResponseWriter, r *http.Request) ([]byte, int) {
	switch r.Method {
	case http.MethodGet:
		if len(r.URL.RawQuery) > base64.RawURLEncoding.EncodedLen(maxQuery)+4 {
			return nil, http.StatusRequestURITooLong
		}
		params, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(params) != 1 || len(params["dns"]) != 1 {
			return nil, http.StatusBadRequest
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(params.Get("dns"))
		if err != nil || len(raw) > maxQuery {
			return nil, http.StatusBadRequest
		}
		return raw, http.StatusOK
	case http.MethodPost:
		if r.URL.RawQuery != "" {
			return nil, http.StatusBadRequest
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != dnsType {
			return nil, http.StatusUnsupportedMediaType
		}
		body := http.MaxBytesReader(w, r.Body, maxQuery)
		raw, err := io.ReadAll(body)
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, http.StatusRequestEntityTooLarge
		}
		if err != nil {
			return nil, http.StatusBadRequest
		}
		return raw, http.StatusOK
	default:
		w.Header().Set("Allow", "GET, POST")
		return nil, http.StatusMethodNotAllowed
	}
}
