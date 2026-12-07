package masque

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"github.com/sagernet/sing-box/adapter"
)

const (
	capsuleDatagram = 0
	capsuleAssign   = 1
	capsuleRoutes   = 3
)

func (h *Inbound) startH2(scope *adapter.Scope, config *tls.Config) error {
	listener, err := h.listener.ListenTCP()
	if err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	config = config.Clone()
	config.NextProtos = []string{"h2"}
	protocols := &http.Protocols{}
	protocols.SetHTTP2(true)
	server := &http.Server{
		Handler: http.HandlerFunc(h.serveConnectIP), TLSConfig: config, Protocols: protocols,
		ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
	}
	scope.Add(server.Close)
	go h.sendPackets()
	go func() {
		if err := server.Serve(tls.NewListener(listener, config)); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			h.logger.Error("serve MASQUE HTTP/2: ", err)
		}
	}()
	return nil
}

type h2Stream struct {
	body   io.ReadCloser
	input  *bufio.Reader
	output chan []byte
	done   chan struct{}
	once   sync.Once
}

func (h *Inbound) serveH2(w http.ResponseWriter, r *http.Request, address netip.Addr, session *session) {
	link := &h2Stream{body: r.Body, input: bufio.NewReader(r.Body), output: make(chan []byte, 64), done: make(chan struct{})}
	defer link.Close()
	if !h.attachSession(address, session, link) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Capsule-Protocol", "?1")
	w.WriteHeader(http.StatusOK)
	writer := http.NewResponseController(w)
	write := func(capsule []byte) error {
		if err := writer.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
			return err
		}
		defer writer.SetWriteDeadline(time.Time{})
		if _, err := w.Write(capsule); err != nil {
			return err
		}
		return writer.Flush()
	}

	addr := address.As4()
	// ADDRESS_ASSIGN request ID 0, IPv4, and its prefix length.
	if err := write(makeCapsule(capsuleAssign, []byte{0, 4, addr[0], addr[1], addr[2], addr[3], 32})); err != nil {
		return
	}
	// The same default IPv4 route as on HTTP/3, with protocol 0 (any).
	if err := write(makeCapsule(capsuleRoutes, []byte{4, 0, 0, 0, 0, 255, 255, 255, 255, 0})); err != nil {
		return
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer link.Close()
		h.readPackets(r.Context(), address, session, link)
	}()
	defer func() {
		link.Close()
		<-readDone
	}()
	for {
		select {
		case <-link.done:
			return
		case capsule := <-link.output:
			if err := write(capsule); err != nil {
				return
			}
		}
	}
}

func makeCapsule(kind uint64, payload []byte) []byte {
	frame := make([]byte, 0, quicvarint.Len(kind)+quicvarint.Len(uint64(len(payload)))+len(payload))
	frame = quicvarint.Append(frame, kind)
	frame = quicvarint.Append(frame, uint64(len(payload)))
	return append(frame, payload...)
}

func (s *h2Stream) ReadPacket(packet []byte) (int, error) {
	for {
		kind, err := quicvarint.Read(s.input)
		if err != nil {
			return 0, err
		}
		length, err := quicvarint.Read(s.input)
		if err != nil {
			return 0, err
		}
		if length > 65535 {
			return 0, errors.New("MASQUE capsule too large")
		}
		if kind != capsuleDatagram || length == 0 || length > uint64(len(packet)+8) {
			if _, err := io.CopyN(io.Discard, s.input, int64(length)); err != nil {
				return 0, err
			}
			continue
		}
		limited := &io.LimitedReader{R: s.input, N: int64(length)}
		contextID, err := quicvarint.Read(quicvarint.NewReader(limited))
		if err != nil {
			return 0, err
		}
		if contextID == 0 && limited.N > 0 && limited.N <= int64(len(packet)) {
			return io.ReadFull(limited, packet[:limited.N])
		}
		if _, err := io.CopyN(io.Discard, limited, limited.N); err != nil {
			return 0, err
		}
	}
}

func (s *h2Stream) WritePacket(packet []byte) ([]byte, error) {
	if len(packet) > MTU {
		return nil, nil
	}
	payload := append(make([]byte, 1, len(packet)+1), packet...)
	select {
	case <-s.done:
		return nil, net.ErrClosed
	case s.output <- makeCapsule(capsuleDatagram, payload):
	default:
		// Avoid blocking every user's server-side tunnel on a slow client.
	}
	return nil, nil
}

func (s *h2Stream) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.body.Close()
	})
	return nil
}
