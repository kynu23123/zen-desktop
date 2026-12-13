package forkbackend

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"
)

const policyPath = `Software\Policies\Microsoft\Windows\CloudContent`
const policyValue = "DisableTailoredExperiencesWithDiagnosticData"

type windowsPolicy struct{}

func LocalPolicy() Policy { return windowsPolicy{} }

func (windowsPolicy) Read() (PolicyValue, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, policyPath, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return PolicyValue{}, nil
	}
	if err != nil {
		return PolicyValue{}, fmt.Errorf("read Windows personalization policy: %w", err)
	}
	defer k.Close()
	v, t, err := k.GetIntegerValue(policyValue)
	if errors.Is(err, registry.ErrNotExist) {
		return PolicyValue{}, nil
	}
	if err != nil || t != registry.DWORD || v > 1 {
		return PolicyValue{}, errors.New("policy value is not a supported DWORD (0 or 1)")
	}
	return PolicyValue{Present: true, DWORD: uint32(v)}, nil
}

func (windowsPolicy) Write(v PolicyValue) error {
	if !v.Present {
		k, err := registry.OpenKey(registry.CURRENT_USER, policyPath, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("open Windows policy to restore: %w", err)
		}
		defer k.Close()
		err = k.DeleteValue(policyValue)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	if v.DWORD > 1 {
		return errors.New("unsupported DWORD for Windows personalization policy")
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, policyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Windows personalization policy to write: %w", err)
	}
	defer k.Close()
	return k.SetDWordValue(policyValue, v.DWORD)
}

func ProxyStatus() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "not_configured_in_current_user_registry"
	}
	if err != nil {
		return "unknown"
	}
	defer k.Close()
	url, _, pacErr := k.GetStringValue("AutoConfigURL")
	enabled, _, proxyErr := k.GetIntegerValue("ProxyEnable")
	switch {
	case pacErr == nil && url != "":
		return "current_user_pac_configured"
	case proxyErr == nil && enabled != 0:
		return "current_user_manual_proxy_enabled"
	case (pacErr == nil || errors.Is(pacErr, registry.ErrNotExist)) && (proxyErr == nil || errors.Is(proxyErr, registry.ErrNotExist)):
		return "no_explicit_current_user_proxy_detected"
	default:
		return "unknown"
	}
}
