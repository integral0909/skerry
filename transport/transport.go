// Package transport sends DNS messages to servers over UDP and TCP. The
// Exchanger interface lets the resolver run over the real network or over
// the in-memory simulated network used in tests.
package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/integral0909/skerry/dns"
)

// ErrTimeout is returned when no answer arrives in time.
var ErrTimeout = errors.New("transport: timeout")

// Exchanger sends one raw DNS message to server and returns the raw
// response. With tcp set the message is sent over a stream connection.
type Exchanger interface {
	Exchange(ctx context.Context, server netip.AddrPort, req []byte, tcp bool) ([]byte, error)
}

// Net is an Exchanger that uses the operating system network.
type Net struct {
	// Timeout bounds one exchange. Zero means 2 seconds.
	Timeout time.Duration
}

// Exchange implements Exchanger.
func (n *Net) Exchange(ctx context.Context, server netip.AddrPort, req []byte, tcp bool) ([]byte, error) {
	timeout := n.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	network := "udp"
	if tcp {
		network = "tcp"
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, server.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if tcp {
		if err := WriteTCP(conn, req); err != nil {
			return nil, err
		}
		resp, err := ReadTCP(conn)
		return resp, mapTimeout(err)
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, mapTimeout(err)
		}
		// Ignore packets with a different ID (late or spoofed answers).
		if n >= 2 && len(req) >= 2 && buf[0] == req[0] && buf[1] == req[1] {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func mapTimeout(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrTimeout
	}
	return err
}

// WriteTCP writes a length-prefixed message.
func WriteTCP(w io.Writer, msg []byte) error {
	if len(msg) > 65535 {
		return errors.New("transport: message too large for TCP")
	}
	buf := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(buf, uint16(len(msg)))
	copy(buf[2:], msg)
	_, err := w.Write(buf)
	return err
}

// ReadTCP reads a length-prefixed message.
func ReadTCP(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// RandomID returns a random message ID.
func RandomID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// Query sends m to server, retrying over TCP when the UDP answer is
// truncated. It checks that the response matches the query ID and
// question.
func Query(ctx context.Context, ex Exchanger, server netip.AddrPort, m *dns.Message, forceTCP bool) (*dns.Message, error) {
	raw, err := m.Pack()
	if err != nil {
		return nil, err
	}
	tcp := forceTCP || len(raw) > 512 && m.EDNS == nil
	for {
		out, err := ex.Exchange(ctx, server, raw, tcp)
		if err != nil {
			return nil, err
		}
		resp, err := dns.Unpack(out)
		if err != nil {
			return nil, err
		}
		if err := CheckResponse(m, resp); err != nil {
			return nil, err
		}
		if resp.Truncated && !tcp {
			tcp = true
			continue
		}
		return resp, nil
	}
}

// CheckResponse verifies that resp answers req.
func CheckResponse(req, resp *dns.Message) error {
	if resp.ID != req.ID || !resp.Response {
		return fmt.Errorf("transport: response does not match query")
	}
	if len(req.Question) > 0 {
		if len(resp.Question) != 1 && resp.Rcode != dns.RcodeFormErr && resp.Rcode != dns.RcodeNotImp {
			return fmt.Errorf("transport: response has %d questions", len(resp.Question))
		}
		if len(resp.Question) == 1 {
			a, b := req.Question[0], resp.Question[0]
			// Compare case-sensitively so 0x20 randomisation catches
			// spoofed answers.
			if a.Name != b.Name || a.Type != b.Type || a.Class != b.Class {
				return fmt.Errorf("transport: response question %s does not match %s", b, a)
			}
		}
	}
	return nil
}
