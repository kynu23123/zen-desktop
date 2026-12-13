package forkbackend

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSListenerBlocksAndForwardsWithoutAdditionalMetadata(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	store := Store{Dir: t.TempDir()}
	err := store.Update(now, func(st *State) error {
		st.Config.RetentionHours = 1
		st.Rules = []Rule{{ID: "block", Action: "block", Domain: "tracker.example"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	upstreamAddress := upstream.Addr().(*net.TCPAddr).AddrPort()
	received := make(chan dnsmessage.Message, 1)
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		input, err := readDNSFrame(conn)
		if err != nil {
			return
		}
		var query dnsmessage.Message
		if query.Unpack(input) != nil {
			return
		}
		received <- query
		response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions,
			Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET},
				Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 4}}}}}
		wire, err := response.Pack()
		if err == nil {
			_ = writeDNSFrame(conn, wire)
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan netip.AddrPort, 1)
	stopped := make(chan error, 1)
	go func() {
		stopped <- store.ServeDNS(ctx, netip.MustParseAddrPort("127.0.0.1:0"), upstreamAddress, func(a net.Addr) error {
			ready <- a.(*net.TCPAddr).AddrPort()
			return nil
		})
	}()
	var addr netip.AddrPort
	select {
	case addr = <-ready:
	case err := <-stopped:
		t.Fatalf("server start: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("DNS server did not start")
	}
	if !ProbeDNS(ctx, addr) {
		t.Fatal("DNS health probe failed")
	}
	udp, err := net.Dial("udp4", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	blocked := dnsmessage.Message{Header: dnsmessage.Header{ID: 13, RecursionDesired: true}, Questions: []dnsmessage.Question{
		{Name: dnsmessage.MustNewName("tracker.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := blocked.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write(wire); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var answer dnsmessage.Message
	if err = answer.Unpack(buf[:n]); err != nil || answer.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("block response = %+v, want NXDOMAIN: %v", answer.Header, err)
	}

	q := dnsmessage.Question{Name: dnsmessage.MustNewName("ordinary.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 17, RecursionDesired: true}, Questions: []dnsmessage.Question{q},
		Additionals: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: 1232}, Body: &dnsmessage.OPTResource{}}}}
	wire, err = query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = exchangeDNS(ctx, addr, wire, q, 17, &answer); err != nil || len(answer.Answers) != 1 {
		t.Fatalf("forwarded answer = %+v, want one address: %v", answer, err)
	}
	forwarded := <-received
	if len(forwarded.Additionals) != 0 {
		t.Fatal("forwarded client additional metadata")
	}

	state, err := store.Read(time.Now().UTC())
	if err != nil || len(state.Events) != 2 {
		t.Fatalf("history has %d records, want 2: %v", len(state.Events), err)
	}
	if state.Events[0].ActualBytes != nil || state.Events[1].ActualBytes == nil || len(state.Events[1].DNSAnswers) != 1 || state.Events[1].App != "" {
		t.Fatalf("incorrect observation details: %+v", state.Events)
	}
	cancel()
	if err := <-stopped; err != nil {
		t.Fatalf("stop DNS: %v", err)
	}
}
