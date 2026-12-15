package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/irbis-sh/zen-desktop/internal/mobiledns"
)

func writeProfile(args []string) error {
	flags := flag.NewFlagSet("zendoh profile", flag.ContinueOnError)
	origin := flags.String("origin", "", "reachable HTTPS resolver origin")
	preset := flags.String("preset", "ads-and-trackers", "ads, trackers, or ads-and-trackers")
	addresses := flags.String("server-ips", "", "optional comma-separated resolver IP addresses")
	out := flags.String("out", "", "new .mobileconfig file to write")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *origin == "" || !strings.EqualFold(filepath.Ext(*out), ".mobileconfig") {
		return errors.New("profile requires -origin and a new -out file ending in .mobileconfig")
	}
	var servers []string
	if *addresses != "" {
		for _, addr := range strings.Split(*addresses, ",") {
			servers = append(servers, strings.TrimSpace(addr))
		}
	}
	var content bytes.Buffer
	if err := mobiledns.WriteAppleProfile(&content, *origin, os.Getenv("ZEN_DOH_ACCESS_TOKEN"), *preset, servers); err != nil {
		return err
	}
	file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create DNS profile: %w", err)
	}
	_, writeErr := content.WriteTo(file)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("write DNS profile: %w", errors.Join(err, os.Remove(*out)))
	}
	fmt.Printf("Wrote %s\n", *out)
	return nil
}
