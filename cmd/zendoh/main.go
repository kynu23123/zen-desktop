package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/dns/doh"
	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
	"github.com/irbis-sh/zen-desktop/internal/mobiledns"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	if len(os.Args) > 1 && os.Args[1] == "profile" {
		err = writeProfile(os.Args[2:])
	} else {
		err = run(ctx)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Run zendoh profile -help to generate an iPhone DNS profile.")
		flag.PrintDefaults()
	}
	listen := flag.String("listen", "127.0.0.1:8443", "TLS listener")
	policy := flag.String("policy", "", "versioned JSON domain policy")
	upstream := flag.String("upstream", "", "trusted upstream HTTPS DNS endpoint")
	cert := flag.String("tls-cert", "", "PEM certificate chain for the advertised DNS hostname")
	key := flag.String("tls-key", "", "PEM TLS private key")
	flag.Parse()
	if *policy == "" || *upstream == "" || *cert == "" || *key == "" || flag.NArg() != 0 {
		return errors.New("-policy, -upstream, -tls-cert and -tls-key are required")
	}
	upstreamURL, err := url.Parse(*upstream)
	if err != nil || upstreamURL.Scheme != "https" || upstreamURL.Hostname() == "" || upstreamURL.User != nil ||
		upstreamURL.RawQuery != "" || upstreamURL.Fragment != "" {
		return errors.New("upstream must be an HTTPS DNS URL without credentials, query or fragment")
	}
	var config mobiledns.Config
	if err := forkbackend.ReadJSON(*policy, 2<<20, &config); err != nil {
		return err
	}
	client := doh.NewClient(upstreamURL.String(), nil)
	defer client.Close()
	handler, err := mobiledns.NewHandler(os.Getenv("ZEN_DOH_ACCESS_TOKEN"), config, client)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr: *listen, Handler: handler, ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 8 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.ListenAndServeTLS(*cert, *key); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve encrypted DNS: %w", err)
	}
	return nil
}
