package main

import (
	"context"
	"path/filepath"

	"github.com/irbis-sh/zen-desktop/internal/certstore"
	"github.com/irbis-sh/zen-desktop/internal/config"
	"github.com/irbis-sh/zen-desktop/internal/constants"
	"github.com/irbis-sh/zen-desktop/internal/headlessproxy"
	"github.com/irbis-sh/zen-desktop/internal/sysproxy"
)

func (c cli) proxy(ctx context.Context, args []string) error {
	flags := options()
	port := flags.Int("port", -1, "override the Zen profile proxy port")
	isolated := flags.Bool("isolated", false, "use only explicitly supplied lists in an independent session")
	profilePath := flags.String("profile", "", "read a separate Zen profile JSON file")
	cacheOnly := flags.Bool("cache-only", false, "use cached copies of remote filter lists")
	certificate := flags.String("ca-out", "", "new public certificate file")
	useZenCA := flags.Bool("use-zen-ca", false, "use the installed Zen profile CA")
	system := flags.Bool("windows-system-proxy", false, "temporarily enable the current Windows user's PAC setting")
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
	if !*consent || (*certificate != "") == *useZenCA || *port < -1 || *port > 65535 {
		return usageError("proxy serve requires -allow-https-interception and exactly one of -ca-out FILE or -use-zen-ca")
	}
	if (*isolated || *useZenCA) && *profilePath != "" || *isolated && *useZenCA {
		return usageError("-use-zen-ca requires the default native profile; -isolated and -profile cannot be combined")
	}
	if *system && !*useZenCA {
		return usageError("-windows-system-proxy requires -use-zen-ca")
	}
	if !*isolated && *profilePath == "" {
		lock, err := config.LockProxySession()
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	var cfg *config.Config
	cache := filepath.Join(c.state.Dir, "zen-list-cache")
	value := 8079
	if !*isolated {
		if *profilePath != "" {
			cfg = &config.Config{}
			if err := readOptional(*profilePath, cfg); err != nil {
				return err
			}
		} else {
			var err error
			cfg, err = config.New()
			if err != nil {
				return err
			}
			cache, err = config.GetCacheDir()
			if err != nil {
				return err
			}
		}
		value = cfg.GetPort()
		backend := cfg.GetBackend()
		*youtube = *youtube || backend.YouTubePrerolls
		*metadata = *metadata || backend.RecordProxyMetadata
	}
	if *port != -1 {
		value = *port
	}
	if value < 0 || value > 65535 {
		return usageError("the Zen proxy port must be between 0 and 65535")
	}
	var ca *certstore.CA
	var systemPAC *sysproxy.Manager
	if *useZenCA {
		store, err := certstore.NewDiskCertStore(cfg, config.DataDir, constants.OrgName)
		if err != nil {
			return err
		}
		defer store.Close()
		if err := store.LoadInstalled(); err != nil {
			return err
		}
		loaded, err := store.GetCA()
		if err != nil {
			return err
		}
		ca = &loaded
	}
	if *system {
		systemPAC = sysproxy.NewWindowsSessionPAC(cfg.GetPACPort(), config.ConfigDir)
	}

	return headlessproxy.Serve(ctx, headlessproxy.Options{Port: uint16(value), PublicCAPath: *certificate, InstalledCA: ca, Lists: lists,
		EasyList: *easyList, EasyPrivacy: *easyPrivacy, YouTubePrerolls: *youtube, StateStore: &c.state,
		RecordMetadata: *metadata, AdditionalExclusions: exclusions, Consent: *consent, Profile: cfg, CachePath: cache, CacheOnly: *cacheOnly, SystemPAC: systemPAC}, func(status headlessproxy.Status) error {
		return c.emit(status)
	})
}

func (c cli) systemProxy(action string, args []string) error {
	flags := options()
	var approve bool
	if action == "system-restore" {
		flags.BoolVar(&approve, "approve", false, "approve restoring settings after a terminal proxy session")
	}
	if err := parse(flags, args); err != nil {
		return err
	}
	if action == "system-restore" {
		if !approve {
			return usageError("proxy system-restore requires -approve")
		}
		lock, err := config.LockProxySession()
		if err != nil {
			return err
		}
		defer lock.Close()
		if err := sysproxy.RestoreWindowsPAC(config.ConfigDir); err != nil {
			return err
		}
	}
	status, err := sysproxy.WindowsPACStatus(config.ConfigDir)
	if err != nil {
		return err
	}
	return c.emit(status)
}
