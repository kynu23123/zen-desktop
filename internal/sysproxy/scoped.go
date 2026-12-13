package sysproxy

import (
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"

	"github.com/irbis-sh/zen-desktop/internal/statefile"
)

type PACStatus struct {
	CurrentConfigured bool   `json:"current_pac_configured"`
	PACValuePresent   bool   `json:"pac_value_present"`
	ManualProxy       bool   `json:"manual_proxy_enabled"`
	RestorePending    bool   `json:"restore_pending"`
	ZenPAC            string `json:"zen_pac,omitempty"`
}

type scopedPAC struct {
	journal string
	read    func() (current string, present bool, manual bool, err error)
	write   func(string) error
}

func (p scopedPAC) status() (PACStatus, error) {
	cur, present, manual, err := p.read()
	if err != nil {
		return PACStatus{}, err
	}
	owned, err := p.pending()
	return PACStatus{CurrentConfigured: cur != "", PACValuePresent: present, ManualProxy: manual, RestorePending: owned != "", ZenPAC: owned}, err
}

func (p scopedPAC) pending() (string, error) {
	file, err := os.Open(p.journal)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, 256))
	if err != nil {
		return "", err
	}
	if !validOwnedPAC(string(b)) {
		return "", errors.New("invalid Zen PAC recovery file")
	}
	return string(b), nil
}

func validOwnedPAC(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Fragment != "" || u.Path != "/proxy.pac" {
		return false
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host != "127.0.0.1" {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return false
	}
	t, err := strconv.ParseUint(u.Query().Get("v"), 10, 64)
	return err == nil && u.RawQuery == "v="+strconv.FormatUint(t, 10)
}

func (p scopedPAC) set(pac string) error {
	if !validOwnedPAC(pac) {
		return errors.New("invalid Zen loopback PAC address")
	}
	state, err := p.status()
	if err != nil {
		return err
	}
	if state.RestorePending {
		return errors.New("restore the previous terminal PAC with zenctl proxy system-restore -approve")
	}
	if state.PACValuePresent || state.ManualProxy {
		return errors.New("Windows already has a PAC or manual proxy configured")
	}
	if err := statefile.Write(p.journal, []byte(pac)); err != nil {
		return err
	}
	return p.write(pac)
}

func (p scopedPAC) restore(expected string) error {
	owned, err := p.pending()
	if err != nil || owned == "" || (expected != "" && owned != expected) {
		return err
	}
	current, _, _, err := p.read()
	if err != nil {
		return err
	}
	if current == owned {
		if err := p.write(""); err != nil {
			return err
		}
	}
	return os.Remove(p.journal)
}
