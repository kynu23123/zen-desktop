package process

import (
	"net"
	"os"
	"testing"
)

func TestTCPSnapshotFindsEstablishedLoopbackPeer(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			bind := "127.0.0.1:0"
			if network == "tcp6" {
				bind = "[::1]:0"
			}
			listener, err := net.Listen(network, bind)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			target := listener.Addr().(*net.TCPAddr).AddrPort()
			client, err := net.Dial(network, target.String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			entries, err := TCPSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if e.PID == PID(os.Getpid()) && e.IP == target.Addr() && e.Port == target.Port() && e.App != "" {
					return
				}
			}
			t.Fatalf("missing established peer %+v with PID %d and executable name", target, os.Getpid())
		})
	}
}
