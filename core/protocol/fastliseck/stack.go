package fastliseck

import (
	"net"
	"sync"

	"github.com/sagernet/sing-box/transport/wireguard"
)

// WireGuard may finish processing a queued packet while its device is being
// closed. Keep writes from reaching the stack after it detaches its receiver.
type guardedStack struct {
	wireguard.Device
	mu     sync.Mutex
	closed bool
}

func (d *guardedStack) Write(buffers [][]byte, offset int) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, net.ErrClosed
	}
	return d.Device.Write(buffers, offset)
}

func (d *guardedStack) Close() error {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	return d.Device.Close()
}
