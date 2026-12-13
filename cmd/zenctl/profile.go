package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/irbis-sh/zen-desktop/internal/config"
	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
)

func (c cli) profile(action string, args []string) error {
	flags := options()
	var key, value, file, address, name string
	var trusted, approved bool
	switch action {
	case "get", "lists", "rules-get":
	case "set":
		flags.StringVar(&key, "key", "", "setting to edit")
		flags.StringVar(&value, "value", "", "setting value")
		flags.StringVar(&file, "file", "", "JSON value file for routing or domain lists")
		flags.BoolVar(&approved, "approve", false, "approve a privacy-related change")
	case "list-add", "list-enable", "list-disable", "list-remove":
		flags.StringVar(&address, "url", "", "filter list URL")
		if action == "list-add" {
			flags.StringVar(&name, "name", "", "display name")
			flags.BoolVar(&trusted, "trusted", false, "enable privileged Zen filter rules for this list")
			flags.BoolVar(&approved, "approve", false, "approve trusting this list")
		}
	case "rules-set":
		flags.StringVar(&file, "file", "", "trusted Zen rules file, one rule per line")
		flags.BoolVar(&approved, "approve", false, "approve replacing trusted Zen rules")
	default:
		return usageError("unknown profile command; run zenctl help")
	}
	if err := parse(flags, args); err != nil {
		return err
	}
	switch action {
	case "set":
		hasValue := false
		flags.Visit(func(f *flag.Flag) { hasValue = hasValue || f.Name == "value" })
		if key == "" || (hasValue == (file != "")) {
			return usageError("profile set requires -key and exactly one of -value or -file")
		}
	case "rules-set":
		if file == "" || !approved {
			return usageError("profile rules-set requires -file and -approve")
		}
	case "list-add":
		u, err := url.Parse(address)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.TrimSpace(name) == "" {
			return usageError("profile list-add requires an HTTPS list URL without credentials or fragments and a -name")
		}
		if trusted && !approved {
			return usageError("adding a trusted list requires -approve")
		}
	case "list-enable", "list-disable", "list-remove":
		if address == "" {
			return usageError("specify the list's exact -url from profile lists")
		}
	}
	cfg, err := config.New()
	if err != nil {
		return err
	}
	switch action {
	case "get":
		dns := cfg.GetDNS()
		return c.emit(map[string]any{
			"proxy_port": cfg.GetPort(), "pac_port": cfg.GetPACPort(), "ignored_hosts": cfg.GetIgnoredHosts(),
			"routing": cfg.GetRouting(), "locale": cfg.GetLocale(), "backend": cfg.GetBackend(),
			"dns_server": dns.Server, "dns_system_domains": dns.SystemDomains, "custom_doh_configured": dns.CustomURL != "",
			"updates": "fork_auto_updates_disabled",
		})
	case "lists":
		return c.emit(cfg.GetFilterLists())
	case "rules-get":
		return c.emit(cfg.GetRules())
	case "set":
		err = setProfile(cfg, key, value, file, approved)
	case "list-add":
		err = cfg.AddFilterList(config.FilterList{URL: address, Name: strings.TrimSpace(name), Enabled: true, Trusted: trusted, Type: config.FilterListTypeCustom})
	case "list-enable", "list-disable":
		err = cfg.ToggleFilterList(address, action == "list-enable")
	case "list-remove":
		err = cfg.RemoveFilterList(address)
	case "rules-set":
		var rules []string
		rules, err = nativeRuleFile(file)
		if err == nil {
			err = cfg.SetRules(rules)
		}
	}
	if err != nil {
		return err
	}
	return c.emit(map[string]any{"updated": true, "restart_protection_to_reload": true})
}

func setProfile(cfg *config.Config, key, value, file string, approved bool) error {
	switch key {
	case "routing", "proxy.ignored-hosts", "dns.system-domains":
		if file == "" {
			return usageError("this setting requires a JSON -file")
		}
	default:
		if file != "" {
			return usageError("this setting requires -value")
		}
	}
	switch key {
	case "proxy.port", "proxy.pac-port":
		port, err := strconv.Atoi(value)
		if err != nil || port < 0 || port > 65535 {
			return usageError("port must be between 0 and 65535")
		}
		if key == "proxy.port" {
			return cfg.SetPort(port)
		}
		return cfg.SetPACPort(port)
	case "proxy.ignored-hosts", "dns.system-domains":
		var domains []string
		if err := readOptional(file, &domains); err != nil {
			return err
		}
		for i, value := range domains {
			domain, err := forkbackend.Domain(strings.TrimLeft(strings.TrimSpace(value), "*."))
			if err != nil {
				return fmt.Errorf("invalid domain at index %d: %w", i, err)
			}
			domains[i] = domain
		}
		if key == "proxy.ignored-hosts" {
			return cfg.SetIgnoredHosts(domains)
		}
		return cfg.SetDNSSystemDomains(domains)
	case "routing":
		var routing config.RoutingConfig
		if err := readOptional(file, &routing); err != nil {
			return err
		}
		if routing.Mode != config.RoutingModeAllowlist && routing.Mode != config.RoutingModeBlocklist {
			return usageError("routing mode must be allowlist or blocklist")
		}
		return cfg.SetRouting(routing)
	case "dns.server":
		return cfg.SetDNSServer(config.DNSServer(value))
	case "dns.custom-url":
		return cfg.SetDNSCustomURL(value)
	case "locale":
		return cfg.SetLocale(value)
	case "backend.youtube-prerolls", "backend.record-metadata":
		on, err := strconv.ParseBool(value)
		if err != nil {
			return usageError("use true or false")
		}
		if on && !approved {
			return usageError("enabling this option requires -approve")
		}
		b := cfg.GetBackend()
		if key == "backend.youtube-prerolls" {
			b.YouTubePrerolls = on
		} else {
			b.RecordProxyMetadata = on
		}
		return cfg.SetBackend(b)
	default:
		return usageError("unknown profile key; run zenctl help")
	}
}

func nativeRuleFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, usageError("native rules file exceeds 4 MiB")
	}
	var rules []string
	scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
	for scanner.Scan() {
		rules = append(rules, scanner.Text())
	}
	return rules, scanner.Err()
}
