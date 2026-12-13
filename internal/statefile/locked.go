// Package statefile provides atomic, interprocess-safe writes for local Zen state.
package statefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func Lock(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		ok, err := TryLock(file)
		if err != nil {
			file.Close()
			return nil, err
		}
		if ok {
			return file, nil
		}
		if time.Now().After(deadline) {
			file.Close()
			return nil, errors.New("file is busy")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func Write(path string, data []byte) (err error) {
	file, err := os.CreateTemp(filepath.Dir(path), ".zen-write-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err != nil {
		return errors.Join(err, file.Close())
	}
	if err = file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = Replace(file.Name(), path); err != nil {
		return fmt.Errorf("replace state file: %w", err)
	}
	return nil
}
