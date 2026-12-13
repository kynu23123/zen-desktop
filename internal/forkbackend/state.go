// Package forkbackend implements the headless privacy service and its local state.
package forkbackend

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/statefile"
)

const (
	StateVersion = 1
	maxState     = 4 << 20
	maxEvents    = 1000
	maxRules     = 256
)

type Config struct {
	RetentionHours int `json:"retention_hours"`
}

type State struct {
	Version   int              `json:"version"`
	Config    Config           `json:"config"`
	Rules     []Rule           `json:"rules"`
	Events    []Event          `json:"events"`
	Repairs   []Repair         `json:"repairs"`
	Telemetry *TelemetryChange `json:"telemetry,omitempty"`
}

type Store struct{ Dir string }

func (s Store) Read(now time.Time) (State, error) {
	var state State
	err := s.transact(now, func(st *State, _ func() error) (bool, error) {
		state = *st
		return false, nil
	})
	return state, err
}

func (s Store) Update(now time.Time, edit func(*State) error) error {
	return s.transact(now, func(st *State, _ func() error) (bool, error) {
		err := edit(st)
		return err == nil, err
	})
}

func (s Store) transact(now time.Time, edit func(*State, func() error) (bool, error)) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	lock, err := os.OpenFile(filepath.Join(s.Dir, "state.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open state lock: %w", err)
	}
	defer lock.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		acquired, err := statefile.TryLock(lock)
		if err != nil {
			return fmt.Errorf("lock state: %w", err)
		}
		if acquired {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("state is busy; retry")
		}
		time.Sleep(20 * time.Millisecond)
	}
	path := filepath.Join(s.Dir, "state-v1.json")
	state := State{Version: StateVersion}
	if err := ReadJSON(path, maxState, &state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if state.Version != StateVersion || state.Config.RetentionHours < 0 || state.Config.RetentionHours > 168 {
		return errors.New("unsupported or invalid state; refusing to overwrite it")
	}
	pruned := state.prune(now)
	save := func() error { state.prune(now); return saveState(path, state) }
	updated, err := edit(&state, save)
	if err != nil {
		return err
	}
	if updated || pruned {
		return save()
	}
	return nil
}

func (state *State) prune(now time.Time) bool {
	before := len(state.Events)
	cutoff := now.Add(-time.Duration(state.Config.RetentionHours) * time.Hour)
	kept := state.Events[:0]
	for _, e := range state.Events {
		if state.Config.RetentionHours > 0 && e.At.After(cutoff) {
			kept = append(kept, e)
		}
	}
	if len(kept) > maxEvents {
		kept = kept[len(kept)-maxEvents:]
	}
	state.Events = kept
	repairsBefore := len(state.Repairs)
	repairs := state.Repairs[:0]
	for _, repair := range state.Repairs {
		if now.Before(repair.Expires) {
			repairs = append(repairs, repair)
		}
	}
	state.Repairs = repairs
	return before != len(kept) || repairsBefore != len(repairs)
}

func ReadJSON(path string, max int64, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open local JSON: %w", err)
	}
	defer f.Close()
	return DecodeJSON(f, max, v)
}

func DecodeJSON(r io.Reader, max int64, v any) error {
	in := &io.LimitedReader{R: r, N: max + 1}
	d := json.NewDecoder(in)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errors.New("invalid JSON or unexpected fields")
	}
	var extra json.RawMessage
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) || in.N == 0 {
		return errors.New("JSON exceeds size limit or contains trailing data")
	}
	return nil
}

func saveState(path string, state State) error {
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	if len(data) > maxState {
		return errors.New("state exceeds size limit")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return fmt.Errorf("stage state: %w", err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync state: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close state: %w", err)
	}
	if err := statefile.Replace(f.Name(), path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	return nil
}

func randomID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
