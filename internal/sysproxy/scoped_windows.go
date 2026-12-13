package sysproxy

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func windowsPAC(dir string) scopedPAC {
	return scopedPAC{
		journal: filepath.Join(dir, "terminal-pac"),
		read: func() (string, bool, bool, error) {
			k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
			if err != nil {
				return "", false, false, err
			}
			defer k.Close()
			pac, _, pacErr := k.GetStringValue("AutoConfigURL")
			present := pacErr == nil
			on, _, manualErr := k.GetIntegerValue("ProxyEnable")
			if errors.Is(pacErr, registry.ErrNotExist) {
				pacErr = nil
			}
			if errors.Is(manualErr, registry.ErrNotExist) {
				manualErr = nil
			}
			return pac, present, on != 0, errors.Join(pacErr, manualErr)
		},
		write: func(value string) error {
			k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
			if err != nil {
				return err
			}
			defer k.Close()
			if value == "" {
				err = k.DeleteValue("AutoConfigURL")
				if errors.Is(err, registry.ErrNotExist) {
					err = nil
				}
			} else {
				err = k.SetStringValue("AutoConfigURL", value)
			}
			if err == nil {
				callInternetSetOption(internetOptionSettingsChanged)
				callInternetSetOption(internetOptionRefresh)
			}
			return err
		},
	}
}

// NewWindowsSessionPAC uses Zen's PAC server and changes only the current user's PAC URL.
// The caller must hold the profile session lock until Clear completes.
func NewWindowsSessionPAC(pacPort int, dir string) *Manager {
	m := NewManager(pacPort)
	m.strict = true
	p := windowsPAC(dir)
	var attempted string
	m.setSystemProxy = func(value string) error {
		attempted = value
		return p.set(value)
	}
	m.unsetSystemProxy = func() error {
		return p.restore(attempted)
	}
	return m
}

func WindowsPACStatus(dir string) (PACStatus, error) { return windowsPAC(dir).status() }

// RestoreWindowsPAC requires the profile session lock.
func RestoreWindowsPAC(dir string) error { return windowsPAC(dir).restore("") }
