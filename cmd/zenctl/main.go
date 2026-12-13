package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
)

const help = `zenctl [-state DIRECTORY] COMMAND [options]
Commands:
  status | dashboard | security check  [-dns 127.0.0.1:53] [-proxy 127.0.0.1:8079] [-ca public-ca.pem]
  config get | config set              [-retention-hours 0..168]
  profile get | profile lists | profile rules-get
  profile set                          -key KEY (-value VALUE | -file JSON) [-approve]
  profile list-add                     -url HTTPS_URL -name NAME [-trusted -approve]
  profile list-enable | list-disable | list-remove  -url URL
  profile rules-set                    -file FILE -approve
  cert status | cert install -approve | cert remove -approve
  cert storage                         -value disk|hardware -approve
  dns serve                            -upstream IP:PORT [-listen 127.0.0.1:53]
  proxy serve                          -allow-https-interception (-ca-out FILE | -use-zen-ca)
                                       [-cache-only] [-profile JSON | -isolated] [-port PORT]
                                       [-list FILE] [-easylist] [-easyprivacy] [-exclude DOMAIN]
                                       [-youtube-prerolls] [-record-metadata] [-windows-system-proxy]
  proxy system-status | proxy system-restore -approve
  connections list | connections watch [-history] [-hosting prefixes.json] [-interval 2s]
  privacy scores                       [-catalog trackers.json] [-events sanitized.json]
  rules list
  rules preview                        -domain DOMAIN [-app ID] [-action block|allow] [-subdomains] [-events sanitized.json]
  rules apply                          -domain DOMAIN [-app ID] -action block|allow [-subdomains] -approve
  rules rollback                       -id ID -approve
  repair scan                          [-domain DOMAIN [-app ID]]
  repair list
  repair apply                         -id ID -approve
  telemetry preview
  telemetry apply | telemetry restore  -approve TOKEN
  companion serve                      -origin chrome-extension://ID [-listen 127.0.0.1:8765] [-cosmetic selectors.json]
  bandwidth
  assistant explain                    -domain DOMAIN [-app ID] [-local-runtime PATH -local-model PATH -approve]
Profile keys: proxy.port, proxy.pac-port, proxy.ignored-hosts, routing, dns.server,
dns.custom-url, dns.system-domains, locale, backend.youtube-prerolls, backend.record-metadata.
JSON is written to stdout. Watch and serve use newline-delimited JSON.
Exit codes: 0 success, 1 operation failed, 2 invalid usage.
`

type usageError string

func (e usageError) Error() string { return string(e) }

type cli struct {
	state       forkbackend.Store
	customState bool
	out         io.Writer
}

func main() {
	// Upstream development logs can include URLs. The CLI emits its own JSON status.
	log.SetOutput(io.Discard)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := flag.NewFlagSet("zenctl", flag.ContinueOnError)
	root.SetOutput(io.Discard)
	path := root.String("state", "", "state directory")
	err := root.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, help)
		return 0
	}
	if err != nil {
		return report(stderr, usageError(err.Error()))
	}
	args = root.Args()
	if len(args) == 0 || args[0] == "help" {
		fmt.Fprint(stdout, help)
		return 0
	}
	custom := *path != ""
	store := forkbackend.Store{Dir: *path}
	if !custom {
		var err error
		store, err = forkbackend.DefaultStore()
		if err != nil {
			return report(stderr, err)
		}
	}
	c := cli{state: store, customState: custom, out: stdout}
	err = c.dispatch(ctx, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, help)
		return 0
	}
	if err != nil {
		return report(stderr, err)
	}
	return 0
}

func (c cli) dispatch(ctx context.Context, args []string) error {
	now := time.Now().UTC()
	group := args[0]
	args = args[1:]
	var action string
	switch group {
	case "status", "dashboard", "bandwidth":
	default:
		if len(args) == 0 {
			return usageError("missing subcommand")
		}
		action, args = args[0], args[1:]
	}
	switch group {
	case "profile":
		return c.profile(action, args)
	case "cert":
		return c.certificate(action, args)
	}
	switch group + " " + action {
	case "status ", "dashboard ", "security check":
		return c.dashboard(ctx, args, now)
	case "config get", "config set":
		return c.config(args, action, now)
	case "dns serve":
		return c.dns(ctx, args)
	case "proxy serve":
		return c.proxy(ctx, args)
	case "proxy system-status", "proxy system-restore":
		return c.systemProxy(action, args)
	case "connections list", "connections watch":
		return c.connections(ctx, args, action)
	case "privacy scores":
		return c.scores(args, now)
	case "rules list", "rules preview", "rules apply", "rules rollback", "repair scan", "repair list", "repair apply", "assistant explain":
		return c.rules(ctx, args, group, action, now)
	case "telemetry preview", "telemetry apply", "telemetry restore":
		return c.telemetry(args, action, now)
	case "companion serve":
		return c.companion(ctx, args)
	case "bandwidth ":
		if len(args) != 0 {
			return usageError("bandwidth takes no options")
		}
		state, err := c.state.Read(now)
		if err != nil {
			return err
		}
		return c.emit(map[string]any{"scope": "actual_bytes covers completed DNS TCP messages with framing; proxy_response_body_bytes counts bytes written to the proxy client without headers or TLS overhead; avoided bytes are unknown", "rows": forkbackend.Bandwidth(state.Events)})
	default:
		return usageError("unknown command; run zenctl help")
	}
}

func (c cli) emit(value any) error { return json.NewEncoder(c.out).Encode(value) }

func (c cli) ready(kind string) func(net.Addr) error {
	return func(address net.Addr) error {
		return c.emit(map[string]any{"status": "listening", "service": kind, "address": address.String(), "exposure": "IPv4 loopback"})
	}
}

func (c cli) config(args []string, action string, now time.Time) error {
	flags := options()
	retention := flags.String("retention-hours", "", "hours, 0 disables storage")
	if err := parse(flags, args); err != nil {
		return err
	}
	if action == "get" {
		if *retention != "" {
			return usageError("config get takes no options")
		}
		state, err := c.state.Read(now)
		if err != nil {
			return err
		}
		return c.emit(state.Config)
	}
	hours, err := strconv.Atoi(*retention)
	if err != nil || hours < 0 || hours > 168 {
		return usageError("retention-hours must be an integer from 0 to 168")
	}
	config := forkbackend.Config{RetentionHours: hours}
	if err := c.state.Update(now, func(s *forkbackend.State) error { s.Config = config; return nil }); err != nil {
		return err
	}
	return c.emit(config)
}

func (c cli) dns(ctx context.Context, args []string) error {
	flags := options()
	listen := flags.String("listen", "127.0.0.1:53", "loopback IP and port")
	upstream := flags.String("upstream", "", "upstream DNS IP and port")
	if err := parse(flags, args); err != nil {
		return err
	}
	addr, err := address(*listen)
	if err != nil {
		return err
	}
	forward, err := address(*upstream)
	if err != nil {
		return err
	}
	if _, err := c.state.Read(time.Now().UTC()); err != nil {
		return err
	}
	return c.state.ServeDNS(ctx, addr, forward, c.ready("dns"))
}

func (c cli) companion(ctx context.Context, args []string) error {
	flags := options()
	listen := flags.String("listen", "127.0.0.1:8765", "loopback IP and port")
	origin := flags.String("origin", "", "allowed Chromium extension origin")
	cosmetic := flags.String("cosmetic", "", "local JSON file with cosmetic rules")
	if err := parse(flags, args); err != nil {
		return err
	}
	addr, err := address(*listen)
	if err != nil {
		return err
	}
	var rules []forkbackend.CosmeticRule
	if err := readOptional(*cosmetic, &rules); err != nil {
		return err
	}
	if _, err := c.state.Read(time.Now().UTC()); err != nil {
		return err
	}
	return c.state.ServeCompanion(ctx, addr, *origin, os.Getenv("ZENCTL_COMPANION_TOKEN"), rules, c.ready("companion"))
}

func (c cli) telemetry(args []string, action string, now time.Time) error {
	flags := options()
	approval := flags.String("approve", "", "approval token from preview")
	if err := parse(flags, args); err != nil {
		return err
	}
	policy := forkbackend.LocalPolicy()
	if action == "preview" {
		if *approval != "" {
			return usageError("telemetry preview takes no approval option")
		}
		change, err := forkbackend.PreviewTelemetry(policy)
		if err != nil {
			return err
		}
		state, err := c.state.Read(now)
		if err != nil {
			return err
		}
		return c.emit(map[string]any{"setting": forkbackend.TelemetrySetting, "effect": forkbackend.TelemetryEffect,
			"preview": change, "pending_restore": state.Telemetry})
	}
	if *approval == "" {
		return usageError("pass -approve with the token from telemetry preview")
	}
	if c.customState {
		return usageError("telemetry mutations require the default per-user state directory")
	}
	var err error
	if action == "apply" {
		err = c.state.ApplyTelemetry(now, policy, *approval)
	} else {
		err = c.state.RestoreTelemetry(now, policy, *approval)
	}
	if err != nil {
		return err
	}
	return c.emit(map[string]string{"operation": action, "status": "ok", "setting": forkbackend.TelemetrySetting})
}

func options() *flag.FlagSet {
	flags := flag.NewFlagSet("zenctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func parse(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError(err.Error())
	}
	if flags.NArg() != 0 {
		return usageError("unexpected positional arguments; run zenctl help")
	}
	return nil
}

func address(value string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(value)
	if err != nil {
		return addr, usageError("expected a literal IP:PORT address")
	}
	return addr, nil
}

func readOptional(path string, dst any) error {
	if path == "" {
		return nil
	}
	return forkbackend.ReadJSON(path, 2<<20, dst)
}

func report(w io.Writer, err error) int {
	code := 1
	var usage usageError
	if errors.As(err, &usage) {
		code = 2
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "error": strings.TrimSpace(err.Error())})
	return code
}
