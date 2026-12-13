package main

import (
	"context"

	"github.com/irbis-sh/zen-desktop/internal/headlessproxy"
)

func (c cli) proxy(ctx context.Context, args []string) error {
	flags := options()
	port := flags.Uint("port", 8079, "IPv4 loopback port")
	certificate := flags.String("ca-out", "", "new public certificate file")
	consent := flags.Bool("allow-https-interception", false, "consent to local HTTPS inspection for this session")
	easyList := flags.Bool("easylist", false, "fetch EasyList text from its publisher over HTTPS")
	easyPrivacy := flags.Bool("easyprivacy", false, "fetch EasyPrivacy tracker rules over HTTPS")
	metadata := flags.Bool("record-metadata", false, "record bounded proxy metadata when retention is enabled")
	youtube := flags.Bool("youtube-prerolls", false, "enable the bundled YouTube pre-roll filter")
	var lists, exclusions []string
	flags.Func("list", "local filter text file (repeatable)", func(value string) error {
		if value == "" {
			return usageError("empty filter list path")
		}
		lists = append(lists, value)
		return nil
	})
	flags.Func("exclude", "additional hostname and its subdomains to leave uninspected (repeatable)", func(value string) error {
		exclusions = append(exclusions, value)
		return nil
	})
	if err := parse(flags, args); err != nil {
		return err
	}
	if !*consent || *certificate == "" || (!*easyList && !*easyPrivacy && !*youtube && len(lists) == 0) || *port > 65535 {
		return usageError("proxy serve requires -allow-https-interception, a new -ca-out path, and at least one filter or feature option")
	}

	return headlessproxy.Serve(ctx, headlessproxy.Options{Port: uint16(*port), PublicCAPath: *certificate, Lists: lists,
		EasyList: *easyList, EasyPrivacy: *easyPrivacy, YouTubePrerolls: *youtube, StateStore: &c.state, RecordMetadata: *metadata, AdditionalExclusions: exclusions, Consent: *consent}, func(status headlessproxy.Status) error {
		return c.emit(status)
	})
}
