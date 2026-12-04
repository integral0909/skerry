package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/integral0909/skerry/transport"
)

// Limits for the network listeners.
const (
	maxUDPWorkers    = 1024
	maxTCPConns      = 256
	maxTCPInflight   = 16
	tcpIdleTimeout   = 10 * time.Second
	tcpWriteTimeout  = 5 * time.Second
	handleTimeout    = 10 * time.Second
	udpReadBufferLen = 65535
)

// Listener holds a bound UDP socket and TCP listener on the same port.
type Listener struct {
	UDP net.PacketConn
	TCP net.Listener
}

// Addr returns the bound address.
func (l *Listener) Addr() netip.AddrPort {
	return l.UDP.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Close closes both sockets.
func (l *Listener) Close() error {
	e1 := l.UDP.Close()
	e2 := l.TCP.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

// Listen binds UDP and TCP on addr. With port 0 it picks a free port that
// is available for both protocols.
func Listen(addr string) (*Listener, error) {
	for attempt := 0; attempt < 10; attempt++ {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, err
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		host, _, _ := net.SplitHostPort(addr)
		ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			pc.Close()
			_, p, _ := net.SplitHostPort(addr)
			if p == "0" {
				continue
			}
			return nil, err
		}
		return &Listener{UDP: pc, TCP: ln}, nil
	}
	return nil, errors.New("server: could not bind UDP and TCP on one port")
}

// Serve answers queries on l until ctx is cancelled. It closes l on
// return and waits for in-flight queries.
func (s *Server) Serve(ctx context.Context, l *Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errc := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errc <- s.serveUDP(ctx, l.UDP) }()
	go func() { defer wg.Done(); errc <- s.serveTCP(ctx, l.TCP) }()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	cancel()
	l.Close()
	wg.Wait()
	return err
}

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn) error {
	sem := make(chan struct{}, maxUDPWorkers)
	var wg sync.WaitGroup
	defer wg.Wait()
	buf := make([]byte, udpReadBufferLen)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		ua, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		client := ua.AddrPort()
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			hctx, cancel := context.WithTimeout(ctx, handleTimeout)
			defer cancel()
			for _, out := range s.HandleRaw(hctx, pkt, client, false) {
				_, _ = pc.WriteTo(out, ua)
			}
		}()
	}
}

func (s *Server) serveTCP(ctx context.Context, ln net.Listener) error {
	sem := make(chan struct{}, maxTCPConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			conn.Close() // too many connections
			continue
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			s.serveConn(ctx, conn)
		}()
	}
}

// serveConn reads queries from one TCP connection. Queries are handled
// concurrently (pipelining) and answers may go out of order.
func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	var client netip.AddrPort
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		client = ta.AddrPort()
	}
	var wmu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	inflight := make(chan struct{}, maxTCPInflight)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		msg, err := transport.ReadTCP(conn)
		if err != nil {
			return
		}
		select {
		case inflight <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer func() { <-inflight; wg.Done() }()
			hctx, cancel := context.WithTimeout(ctx, handleTimeout)
			defer cancel()
			outs := s.HandleRaw(hctx, msg, client, true)
			wmu.Lock()
			defer wmu.Unlock()
			for _, out := range outs {
				_ = conn.SetWriteDeadline(time.Now().Add(tcpWriteTimeout))
				if err := transport.WriteTCP(conn, out); err != nil {
					conn.Close()
					return
				}
			}
		}()
	}
}
