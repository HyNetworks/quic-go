//go:build !darwin && !linux && !freebsd && !windows && !openbsd

package udp

import (
	"errors"
	"net"
)

func newConn(c net.PacketConn, supportsDF bool, _ bool) (*basicConn, error) {
	return &basicConn{PacketConn: c, supportsDF: supportsDF}, nil
}

func inspectReadBuffer(any) (int, error)  { return 0, errors.ErrUnsupported }
func inspectWriteBuffer(any) (int, error) { return 0, errors.ErrUnsupported }

const desiredBufferSize = 8 << 20 // 8 MiB
