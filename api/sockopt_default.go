//go:build !linux

package api

import (
	"errors"
	"syscall"
)

func applySocketMark(c syscall.RawConn, mark int) error {
	if mark != 0 {
		return errors.New("SO_MARK is only supported on Linux")
	}
	return nil
}
