package masque

import (
	"bufio"
	"context"
	stdtls "crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
)

// The client and server share the CONNECT-IP capsule reader. The request
// body carries outgoing IP packets and the response body carries replies.
type clientH2 struct {
	*h2Stream
	upload    *io.PipeWriter
	conn      net.Conn
	closeOnce sync.Once
}

func (c *clientH2) Close() error {
	c.closeOnce.Do(func() {
		c.upload.Close()
		c.conn.Close()
		c.body.Close()
	})
	return nil
}

func (c *clientH2) WritePacket(packet []byte) ([]byte, error) {
	_, err := c.upload.Write(makeCapsule(capsuleDatagram, append([]byte{0}, packet...)))
	return nil, err
}

func dialH2(ctx, lifetime context.Context, config *stdtls.Config, server string, profile Profile) (*clientH2, netip.Prefix, error) {
	var zero netip.Prefix
	conn, err := (&stdtls.Dialer{Config: config}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, zero, err
	}
	reader, writer := io.Pipe()
	success := false
	defer func() {
		if !success {
			writer.Close()
			reader.Close()
			conn.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	client, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		return nil, zero, err
	}
	req, err := http.NewRequestWithContext(lifetime, http.MethodPost, "https://"+server+profile.Path, reader)
	if err != nil {
		return nil, zero, err
	}
	req.ContentLength = -1
	// Go 1.27 ClientConn rejects pseudo-headers. Use the panel CLI capsule transport.
	req.Header.Set("Content-Type", h2CapsuleMediaType)
	req.Header.Set("Capsule-Protocol", "?1")
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(profile.Username+":"+profile.Password)))
	res, err := client.RoundTrip(req)
	if err != nil {
		return nil, zero, err
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Capsule-Protocol") != "?1" {
		res.Body.Close()
		return nil, zero, fmt.Errorf("MASQUE CONNECT-IP rejected: %s", res.Status)
	}
	input := bufio.NewReaderSize(res.Body, 16<<10)
	addr, err := readAssignment(input)
	if err != nil {
		res.Body.Close()
		return nil, zero, err
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		res.Body.Close()
		return nil, zero, err
	}
	success = true
	return &clientH2{h2Stream: &h2Stream{body: res.Body, input: input}, conn: conn, upload: writer}, addr, nil
}

// The panel sends one IPv4 /32 assignment followed by the default route.
func readAssignment(r *bufio.Reader) (netip.Prefix, error) {
	var zero netip.Prefix
	typ, err := quicvarint.Read(r)
	if err != nil {
		return zero, err
	}
	size, err := quicvarint.Read(r)
	if err != nil {
		return zero, err
	}
	if typ != capsuleAssign || size != 7 {
		return zero, errors.New("expected MASQUE IPv4 address assignment")
	}
	var b [7]byte
	if _, err = io.ReadFull(r, b[:]); err != nil {
		return zero, err
	}
	if b[0] != 0 || b[1] != 4 || b[6] != 32 {
		return zero, errors.New("invalid MASQUE IPv4 prefix")
	}
	return netip.PrefixFrom(netip.AddrFrom4([4]byte(b[2:6])), 32), nil
}
