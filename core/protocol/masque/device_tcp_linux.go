//go:build linux

package masque

import (
	"net"

	"golang.org/x/sys/unix"
)

// Prefer BBR for the outer TCP connection on lossy, long-RTT paths. Only
// touch the authenticated device socket. Leave operator-selected algorithms
// alone and keep the existing one if BBR is unavailable or not permitted.
func tuneDeviceTCP(conn net.Conn) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		cc, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
		if err == nil && (cc == "cubic" || cc == "reno") {
			_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
		}
	})
}
