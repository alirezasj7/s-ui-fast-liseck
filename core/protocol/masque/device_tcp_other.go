//go:build !linux

package masque

import "net"

func tuneDeviceTCP(net.Conn) {}
