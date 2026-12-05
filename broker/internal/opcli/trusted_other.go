//go:build !linux

package opcli

import (
	"errors"
	"os"
)

// OpenTrusted needs O_PATH directory walking, which only linux has; only the
// daemon calls it.
func OpenTrusted(path string) (*os.File, error) {
	return nil, errors.New("op_bin lookup needs linux")
}
