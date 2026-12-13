package main

import (
	"time"

	"github.com/irbis-sh/zen-desktop/internal/certstore"
	"github.com/irbis-sh/zen-desktop/internal/config"
	"github.com/irbis-sh/zen-desktop/internal/constants"
	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
	"github.com/irbis-sh/zen-desktop/internal/hwkey"
)

func (c cli) certificate(action string, args []string) error {
	flags := options()
	var approve bool
	var storage string
	switch action {
	case "status":
	case "install", "remove", "storage":
		flags.BoolVar(&approve, "approve", false, "approve a local trust or key storage change")
		if action == "storage" {
			flags.StringVar(&storage, "value", "", "disk or hardware")
		}
	default:
		return usageError("unknown cert command; run zenctl help")
	}
	if err := parse(flags, args); err != nil {
		return err
	}
	if action != "status" && !approve {
		return usageError("changing local CA settings requires -approve")
	}
	keyStorage := config.KeyStorageType(storage)
	if action == "storage" && keyStorage != config.KeyStorageDisk && keyStorage != config.KeyStorageHardware {
		return usageError("specify -value disk or -value hardware")
	}
	if action != "status" {
		lock, err := config.LockProxySession()
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	cfg, err := config.New()
	if err != nil {
		return err
	}
	ca, err := certstore.NewDiskCertStore(cfg, config.DataDir, constants.OrgName)
	if err != nil {
		return err
	}
	defer ca.Close()
	switch action {
	case "install":
		err = ca.Init()
	case "remove":
		err = ca.UninstallCA()
	case "storage":
		if cfg.GetCAInstalled() {
			return usageError("stop protection and remove the current CA before changing key storage")
		}
		if keyStorage == config.KeyStorageHardware {
			if err := hwkey.Available(); err != nil {
				return err
			}
		}
		if keyStorage != cfg.GetKeyStorage() {
			if err := ca.DiscardKey(); err != nil {
				return err
			}
			err = cfg.SetKeyStorage(keyStorage)
		}
	}
	if err != nil {
		return err
	}
	path := certstore.PublicCertificatePath(config.DataDir)
	return c.emit(map[string]any{
		"marked_installed": cfg.GetCAInstalled(), "key_storage": cfg.GetKeyStorage(),
		"public_certificate_path": path,
		"certificate":             forkbackend.CheckCertificate(path, time.Now()),
	})
}
