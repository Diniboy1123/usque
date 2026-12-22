//go:build linux

package api

import (
	"fmt"
	"syscall"
)

func applySocketMark(c syscall.RawConn, mark int) error {
	if mark == 0 {
		return nil
	}
	var controlErr error
	err := c.Control(func(fd uintptr) {
		controlErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
	})
	if err != nil {
		return fmt.Errorf("raw conn control: %w", err)
	}
	if controlErr != nil {
		return fmt.Errorf("setsockopt SO_MARK: %w", controlErr)
	}
	return nil
}
