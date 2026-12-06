//go:build !windows

package masque

import (
	"errors"
	"syscall"
)

func isMessageTooLong(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}
