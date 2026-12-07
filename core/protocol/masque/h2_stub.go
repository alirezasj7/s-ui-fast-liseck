//go:build !badlinkname || !go1.27

package masque

import (
	"os"
	"strings"
)

func h2Available() bool {
	return strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1")
}
