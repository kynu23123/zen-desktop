package forkbackend

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	timeout      = 4 * time.Second
	healthDomain = "zen-backend-health.invalid"
)

// ServeDNS binds UDP and TCP on the same IPv4 loopback port. Clients opt in by configuring their resolver.
func (s Store) ServeDNS(ctx context.Context, listen, upstream netip.AddrPort, ready func(net.Addr) error) error {
	if listen.Addr() != netip.MustParseAddr("127.0.0.1") {
		return errors.New("DNS listener must be 127.0.0.1")
	}
	if !upstream.IsValid() || !upstream.Addr().IsGlobalUnicast() && !upstream.Addr().IsLoopback() || upstream.Port() == 0 {
		return errors.New("upstream must be a literal unicast IP and port")
	}
	tcp, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(listen))
	if err != nil {
		return fmt.Errorf("listen TCP DNS: %w", err)
	}
	defer tcp.Close()
	address := tcp.Addr().(*net.TCPAddr).AddrPort()
	if upstream.Addr().IsLoopback() && upstream.Port() == address.Port() {
		return errors.New("DNS upstream points at the listener")
	}
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
	if err != nil {
		return fmt.Errorf("listen UDP DNS: %w", err)
	}
	defer udp.Close()
	if err := ready(tcp.Addr()); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { tcp.Close(); udp.Close() })
	defer stop()
	failed := make(chan error, 2)
	slots := make(chan struct{}, 32)
	var workers sync.WaitGroup
	launch := func(fn func()) bool {
		select {
		case slots <- struct{}{}:
		default:
			return false
		}
		workers.Go(func() { defer func() { <-slots }(); fn() })
		return true
	}
	handle := func(raw []byte) []byte { return s.handleDNS(ctx, raw, upstream) }
	var listeners sync.WaitGroup
	listeners.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				_, _ = s.Read(now.UTC())
			}
		}
	})
	listeners.Go(func() {
		for {
			conn, err := tcp.AcceptTCP()
			if err != nil {
				failed <- err
				return
			}
			if !launch(func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(timeout))
				raw, err := readDNSFrame(conn)
				if err == nil {
					_ = writeDNSFrame(conn, handle(raw))
				}
			}) {
				conn.Close()
			}
		}
	})
	listeners.Go(func() {
		var buf [65535]byte
		for {
			n, peer, err := udp.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				failed <- err
				return
			}
			if n > 4096 {
				continue
			}
			raw := append([]byte(nil), buf[:n]...)
			launch(func() {
				response := handle(raw)
				if len(response) > 512 {
					var msg dnsmessage.Message
					if msg.Unpack(raw) != nil || len(msg.Questions) != 1 {
						return
					}
					response = packReply(msg, dnsmessage.RCodeSuccess, true)
				}
				if len(response) > 0 {
					_, _ = udp.WriteToUDPAddrPort(response, peer)
				}
			})
		}
	})
	err = <-failed
	canceled := ctx.Err() != nil
	cancel()
	listeners.Wait()
	workers.Wait()
	if canceled {
		return nil
	}
	return fmt.Errorf("serve DNS: %w", err)
}

func (s Store) handleDNS(ctx context.Context, raw []byte, upstream netip.AddrPort) []byte {
	var query dnsmessage.Message
	if err := query.Unpack(raw); err != nil || query.Response || query.OpCode != 0 || len(query.Questions) != 1 ||
		len(query.Answers) != 0 || len(query.Authorities) != 0 || query.Questions[0].Class != dnsmessage.ClassINET {
		return nil
	}
	q := query.Questions[0]
	domain, err := Domain(q.Name.String())
	if err != nil {
		return packReply(query, dnsmessage.RCodeRefused, false)
	}
	if domain == healthDomain {
		return packReply(query, dnsmessage.RCodeSuccess, false)
	}

	now := time.Now().UTC()
	state, err := s.Read(now)
	if err != nil {
		return packReply(query, dnsmessage.RCodeServerFailure, false)
	}
	decision := state.Decide(domain, "", now)
	event := Event{At: now, Source: "dns", Domain: domain, RuleID: decision.RuleID}
	var response []byte
	if decision.Action == "block" {
		event.Outcome = "blocked"
		response = packReply(query, dnsmessage.RCodeNameError, false)
	} else {
		// Strip EDNS options and additional records such as client subnet before forwarding.
		query.Additionals = nil
		query.AuthenticData = false
		query.Truncated = false
		query.Authoritative = false
		query.RecursionAvailable = false
		query.RCode = dnsmessage.RCodeSuccess
		wire, err := query.Pack()
		var answer dnsmessage.Message
		if err == nil {
			response, err = exchangeDNS(ctx, upstream, wire, q, query.ID, &answer)
		}
		if err != nil {
			event.Outcome = "upstream_error"
			response = packReply(query, dnsmessage.RCodeServerFailure, false)
		} else {
			event.Outcome = "forwarded"
			n := uint64(len(response) + len(wire) + 4) // Includes DNS TCP length prefixes only.
			event.ActualBytes = &n
			// A plaintext upstream is not a trusted source of DNSSEC validation.
			response[3] &^= 0x20
			for _, resource := range answer.Answers {
				if len(event.DNSAnswers) >= 8 {
					break
				}
				switch body := resource.Body.(type) {
				case *dnsmessage.AResource:
					event.DNSAnswers = append(event.DNSAnswers, netip.AddrFrom4(body.A))
				case *dnsmessage.AAAAResource:
					event.DNSAnswers = append(event.DNSAnswers, netip.AddrFrom16(body.AAAA))
				}
			}
		}
	}
	if state.Config.RetentionHours > 0 {
		_ = s.Update(time.Now().UTC(), func(st *State) error {
			if st.Config.RetentionHours > 0 {
				st.Events = append(st.Events, event)
			}
			return nil
		})
	}
	return response
}

func exchangeDNS(ctx context.Context, upstream netip.AddrPort, wire []byte, q dnsmessage.Question, id uint16, answer *dnsmessage.Message) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", upstream.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := writeDNSFrame(conn, wire); err != nil {
		return nil, err
	}
	raw, err := readDNSFrame(conn)
	if err != nil {
		return nil, err
	}
	if answer.Unpack(raw) != nil || !answer.Response || answer.OpCode != 0 || answer.ID != id || len(answer.Questions) != 1 {
		return nil, errors.New("invalid upstream DNS response")
	}
	got := answer.Questions[0]
	if got.Type != q.Type || got.Class != q.Class || !strings.EqualFold(got.Name.String(), q.Name.String()) {
		return nil, errors.New("upstream DNS question mismatch")
	}
	return raw, nil
}

func ProbeDNS(ctx context.Context, address netip.AddrPort) bool {
	if !address.Addr().IsLoopback() || address.Port() == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	name := dnsmessage.MustNewName(healthDomain + ".")
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 1}, Questions: []dnsmessage.Question{q}}
	wire, _ := query.Pack()
	var answer dnsmessage.Message
	_, err := exchangeDNS(ctx, address, wire, q, query.ID, &answer)
	return err == nil && answer.RCode == dnsmessage.RCodeSuccess && len(answer.Answers) == 0
}

func packReply(q dnsmessage.Message, code dnsmessage.RCode, truncated bool) []byte {
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: code, Truncated: truncated,
		RecursionDesired: q.RecursionDesired, RecursionAvailable: true}, Questions: q.Questions}
	raw, _ := msg.Pack()
	return raw
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	data := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, data)
	return data, err
}

func writeDNSFrame(w io.Writer, b []byte) error {
	if len(b) == 0 || len(b) > 65535 {
		return errors.New("invalid DNS frame size")
	}
	wire := binary.BigEndian.AppendUint16(make([]byte, 0, len(b)+2), uint16(len(b)))
	n, err := w.Write(append(wire, b...))
	if err == nil && n != len(b)+2 {
		return io.ErrShortWrite
	}
	return err
}
