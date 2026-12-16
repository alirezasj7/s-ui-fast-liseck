package masque

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"github.com/sagernet/sing-box/adapter"
)

const (
	h2CapsuleMediaType = "application/vnd.sui.ip-capsules"
	capsuleDatagram    = 0
	capsuleAssign      = 1
	capsuleRoutes      = 3
	h2QueuePackets     = 1024
	h2BatchPackets     = 12
)

type h2SocketKey struct{}

func (h *Inbound) startH2(scope *adapter.Scope, config *tls.Config) error {
	listener, err := h.listener.ListenTCP()
	if err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	config = config.Clone()
	config.NextProtos = []string{"h2"}
	h.enableDevices(config)
	protocols := &http.Protocols{}
	protocols.SetHTTP2(true)
	server := &http.Server{
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if c, ok := conn.(*tls.Conn); ok {
				return context.WithValue(ctx, h2SocketKey{}, c.NetConn())
			}
			return ctx
		},
		Handler: http.HandlerFunc(h.serveConnectIP), TLSConfig: config, Protocols: protocols,
		ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     2 << 20,
			MaxReceiveBufferPerConnection: 4 << 20,
		},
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
	output chan *h2Frame
	done   chan struct{}
	once   sync.Once
	drops  atomic.Uint64
}

func (h *Inbound) serveH2(w http.ResponseWriter, r *http.Request, address netip.Addr, session *session) {
	link := &h2Stream{body: r.Body, input: bufio.NewReaderSize(r.Body, 16<<10), output: make(chan *h2Frame, h2QueuePackets), done: make(chan struct{})}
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
	setup := makeCapsule(capsuleAssign, []byte{0, 4, addr[0], addr[1], addr[2], addr[3], 32})
	// Advertise the default IPv4 route with protocol 0 (any).
	setup = append(setup, makeCapsule(capsuleRoutes, []byte{4, 0, 0, 0, 0, 255, 255, 255, 255, 0})...)
	if err := write(setup); err != nil {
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
		if dropped := link.drops.Load(); dropped != 0 {
			h.logger.WarnContext(r.Context(), "MASQUE HTTP/2 send queue dropped ", dropped, " packets")
		}
	}()
	for {
		select {
		case <-link.done:
			return
		case capsule := <-link.output:
			// Flush immediately when the queue is empty; batch packets already waiting.
			if err := link.writeBatch(capsule, write); err != nil {
				return
			}
		}
	}
}

// A queued frame belongs to its receiver until it has been copied or
// written. Keep small ACKs separate from full-size data frames.
type h2Frame struct {
	data []byte
	pool *sync.Pool
}

func framePool(size int) *sync.Pool {
	p := new(sync.Pool)
	p.New = func() any { return &h2Frame{data: make([]byte, 0, size), pool: p} }
	return p
}

var (
	smallFrames  = framePool(128)
	mediumFrames = framePool(512)
	dataFrames   = framePool(H2MTU + 4)
	sendBatches  = framePool(h2BatchPackets * (H2MTU + 4))
)

func (s *h2Stream) writeBatch(first *h2Frame, write func([]byte) error) error {
	if len(s.output) == 0 {
		err := write(first.data)
		first.pool.Put(first)
		return err
	}
	buf := sendBatches.Get().(*h2Frame)
	batch := append(buf.data[:0], first.data...)
	first.pool.Put(first)
	// Exactly one consumer per stream. A producer can only add frames.
	for i := 1; i < h2BatchPackets && len(s.output) > 0; i++ {
		frame := <-s.output
		batch = append(batch, frame.data...)
		frame.pool.Put(frame)
	}
	err := write(batch)
	sendBatches.Put(buf)
	return err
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
		// A one-byte context ID of zero is the normal CONNECT-IP frame.
		// Skip the generic varint reader and LimitedReader allocation in this case.
		if length > 1 && length <= uint64(len(packet)+1) {
			first, err := s.input.Peek(1)
			if err != nil {
				return 0, err
			}
			if first[0] == 0 {
				_, _ = s.input.Discard(1)
				return io.ReadFull(s.input, packet[:length-1])
			}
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
	if len(packet) > H2MTU {
		return nil, nil
	}
	if len(s.output) == cap(s.output) {
		s.drops.Add(1)
		return nil, nil
	}
	pool := dataFrames
	switch {
	case len(packet)+4 <= 128:
		pool = smallFrames
	case len(packet)+4 <= 512:
		pool = mediumFrames
	}
	frame := pool.Get().(*h2Frame)
	capsule := frame.data[:0]
	capsule = quicvarint.Append(capsule, capsuleDatagram)
	capsule = quicvarint.Append(capsule, uint64(len(packet)+1))
	capsule = append(capsule, 0)
	frame.data = append(capsule, packet...)
	select {
	case <-s.done:
		pool.Put(frame)
		return nil, net.ErrClosed
	case s.output <- frame:
	default:
		pool.Put(frame)
		s.drops.Add(1)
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
