//go:build badlinkname && go1.27

package masque

import _ "unsafe"

// Go 1.27 gates the HTTP/2 Extended CONNECT setting internally.
//
//go:linkname disableExtendedConnect net/http/internal/http2.disableExtendedConnectProtocol
var disableExtendedConnect bool

func init() {
	disableExtendedConnect = false
}

func h2Available() bool { return !disableExtendedConnect }
