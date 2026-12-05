//go:build !linux

package peer

import (
	"errors"
	"net"

	"github.com/dszp/agent-gate/broker/internal/audit"
)

// FromConn is the daemon's side of peer identification; the daemon runs only
// on linux.
func FromConn(c *net.UnixConn, cwdLabel string) (audit.Caller, error) {
	return audit.Caller{}, errors.New("peer credentials need linux")
}
