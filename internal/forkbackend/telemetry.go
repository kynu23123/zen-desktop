package forkbackend

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

const TelemetrySetting = "tailored-experiences"
const TelemetryEffect = "prevent Windows from using diagnostic data to personalize tips and recommendations; diagnostic collection is unchanged"

type PolicyValue struct {
	Present bool   `json:"present"`
	DWORD   uint32 `json:"dword"`
}

type TelemetryChange struct {
	Approval string      `json:"approval"`
	Previous PolicyValue `json:"previous"`
	Desired  PolicyValue `json:"desired"`
}

type Policy interface {
	Read() (PolicyValue, error)
	Write(PolicyValue) error
}

func PreviewTelemetry(policy Policy) (TelemetryChange, error) {
	previous, err := policy.Read()
	if err != nil {
		return TelemetryChange{}, err
	}
	return TelemetryChange{Previous: previous, Desired: privatePolicyValue(), Approval: approval(previous)}, nil
}

func (s Store) ApplyTelemetry(now time.Time, policy Policy, token string) error {
	return s.transact(now, func(state *State, save func() error) (bool, error) {
		current, err := policy.Read()
		if err != nil {
			return false, err
		}
		desired := privatePolicyValue()
		change := state.Telemetry
		if change != nil {
			if change.Desired != desired || token == "" || token != change.Approval {
				return false, errors.New("previous change is awaiting restore")
			}
			if current == desired {
				return false, nil
			}
			if current != change.Previous {
				return false, errors.New("policy changed externally; refusing to overwrite it")
			}
		} else {
			if token == "" || token != approval(current) {
				return false, errors.New("approval does not match the current policy; run telemetry preview")
			}
			if current == desired {
				return false, nil
			}
			state.Telemetry = &TelemetryChange{Approval: token, Previous: current, Desired: desired}
			if err := save(); err != nil {
				return false, err
			}
		}
		return false, policy.Write(desired)
	})
}

func (s Store) RestoreTelemetry(now time.Time, policy Policy, token string) error {
	return s.transact(now, func(state *State, _ func() error) (bool, error) {
		change := state.Telemetry
		if change == nil || token == "" || token != change.Approval || change.Desired != privatePolicyValue() {
			return false, errors.New("no matching change to restore; inspect telemetry preview")
		}
		current, err := policy.Read()
		if err != nil {
			return false, err
		}
		if current != change.Previous {
			if current != change.Desired {
				return false, errors.New("policy changed externally; refusing to overwrite it")
			}
			if err := policy.Write(change.Previous); err != nil {
				return false, err
			}
		}
		state.Telemetry = nil
		return true, nil
	})
}

func privatePolicyValue() PolicyValue { return PolicyValue{Present: true, DWORD: 1} }

func approval(v PolicyValue) string {
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "v1/%s/%t/%d", TelemetrySetting, v.Present, v.DWORD)))
}
