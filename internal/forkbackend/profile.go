package forkbackend

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/irbis-sh/zen-desktop/internal/constants"
)

func DefaultStore() (Store, error) {
	var root string
	var err error
	if runtime.GOOS == "windows" {
		root, err = os.UserCacheDir()
	} else {
		root, err = os.UserConfigDir()
	}
	if err != nil {
		return Store{}, fmt.Errorf("locate user profile: %w", err)
	}
	return Store{Dir: filepath.Join(root, constants.ForkStateName, "Backend")}, nil
}
