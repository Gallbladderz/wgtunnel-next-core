package routing

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/things-go/go-socks5/statute"
	"golang.org/x/net/proxy"
)

func TestFirstMatchAndDefault(t *testing.T) {
	router, err := ParseRules("BLOCK=192.0.2.0/24,DIRECT=192.0.2.1/32,DIRECT=2001:db8::/32,VPN=2001:db8:1::/48")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]OutboundAction{
		"192.0.2.1:1": Block, "[::ffff:192.0.2.1]:1": Block,
		"[2001:db8:1::1]:1": Direct, "203.0.113.1:1": VPN, "[::1]:1": VPN,
	} {
		got := router.Decide(RoutingContext{Destination: netip.MustParseAddrPort(addr)})
		if got.Action != want || got.Reason == "" {
			t.Errorf("%s: got %v, want %s and a reason", addr, got, want)
		}
	}
	if _, err := ParseRules("DIRECT=not-a-prefix"); err == nil {
		t.Fatal("invalid configuration accepted")
	}
}

func TestVPNFailureDoesNotDialDirect(t *testing.T) {
	router, _ := ParseRules("VPN=192.0.2.0/24")
	unavailable := errors.New("tunnel unavailable")
	for _, r := range []Router{nil, router} {
		d := Dispatcher{
			Router: r,
			VPN: func(context.Context, string, string) (net.Conn, error) {
				return nil, unavailable
			},
			Direct: func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("failed VPN fell back to DIRECT")
				return nil, ErrBlocked
			},
		}
		_, err := d.Dial(context.Background(), RoutingContext{
			Destination: netip.MustParseAddrPort("192.0.2.2:53"),
			Transport:   "udp",
		})
		if !errors.Is(err, unavailable) {
			t.Fatalf("got %v, want original VPN error", err)
		}
	}
}

func TestDisabledUsesOnlyVPN(t *testing.T) {
	used := false
	d := Dispatcher{
		VPN: func(_ context.Context, network, addr string) (net.Conn, error) {
			used = network == "tcp" && addr == "[2001:db8::1]:443"
			return nil, ErrBlocked
		},
		Direct: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("disabled routing selected DIRECT")
			return nil, ErrBlocked
		},
	}
	_, _ = d.Dial(context.Background(), RoutingContext{
		Destination: netip.MustParseAddrPort("[2001:db8::1]:443"),
		Transport:   "tcp",
	})
	if !used {
		t.Fatal("disabled mode failed to use the VPN dialer")
	}
}

func TestManagedDNSCannotBypassTunnel(t *testing.T) {
	router, err := ParseRules("DIRECT=192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	used := false
	d := Dispatcher{
		Router:            router,
		PreserveTunnelDNS: true,
		VPN: func(context.Context, string, string) (net.Conn, error) {
			used = true
			return nil, ErrBlocked
		},
		Direct: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("managed DNS reached the physical dialer")
			return nil, ErrBlocked
		},
	}
	_, _ = d.Dial(context.Background(), RoutingContext{
		Destination: netip.MustParseAddrPort("192.0.2.8:53"),
		Transport:   "udp",
	})
	if !used {
		t.Fatal("managed DNS did not reach the VPN dialer")
	}
}

func taggedEcho(t *testing.T, tag byte) DialFunc {
	t.Helper()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback.AsSlice()})
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	t.Cleanup(func() {
		_ = tcp.Close()
		_ = udp.Close()
		workers.Wait()
	})
	workers.Go(func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer conn.Close()
				buf := make([]byte, 2000)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if _, err := conn.Write(append([]byte{tag}, buf[:n]...)); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			})
		}
	})
	workers.Go(func() {
		buf := make([]byte, 2000)
		for {
			n, addr, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteToUDP(append([]byte{tag}, buf[:n]...), addr)
		}
	})
	return func(ctx context.Context, protocol, _ string) (net.Conn, error) {
		addr := tcp.Addr().String()
		if protocol == "udp" {
			addr = udp.LocalAddr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, protocol, addr)
	}
}

const password = "test-bridge-password"

func testBridge(t *testing.T) *Bridge {
	t.Helper()
	router, err := ParseRules("DIRECT=2001:db8::/32,BLOCK=192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	b, err := StartBridge(Dispatcher{Router: router, VPN: taggedEcho(t, 'V'), Direct: taggedEcho(t, 'D')}, password)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}

func TestTCPBridgePathsAndShutdown(t *testing.T) {
	b := testBridge(t)
	socks, err := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(b.Port()), &proxy.Auth{User: bridgeUser, Password: password}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for addr, tag := range map[string]byte{"203.0.113.4:443": 'V', "[2001:db8::6]:443": 'D'} {
		conn, err := socks.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		var reply [2]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{tag, 'x'} {
			t.Fatalf("%s: %q, %v", addr, reply, err)
		}
	}
	if conn, err := socks.Dial("tcp", "192.0.2.4:443"); err == nil {
		conn.Close()
		t.Fatal("blocked TCP destination opened")
	}
	open, err := socks.Dial("tcp", "203.0.113.4:443")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	b.Close()
	_ = open.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := open.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("open control connection did not close: %v", err)
	}
}

func authenticatedControl(t *testing.T, b *Bridge) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(b.Port()), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	control := conn.(*net.TCPConn)
	t.Cleanup(func() { _ = control.Close() })
	_ = control.SetDeadline(time.Now().Add(time.Second))
	step := func(req []byte, reply []byte) {
		t.Helper()
		if _, err := control.Write(req); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(control, reply); err != nil {
			t.Fatal(err)
		}
	}
	var result [2]byte
	step([]byte{5, 1, 2}, result[:])
	if result != [2]byte{5, 2} {
		t.Fatalf("bad method reply %v", result)
	}
	auth := append([]byte{1, byte(len(bridgeUser))}, bridgeUser...)
	auth = append(append(auth, byte(len(password))), password...)
	step(auth, result[:])
	if result != [2]byte{1, 0} {
		t.Fatalf("bad auth reply %v", result)
	}
	return control
}

func udpAssociate(t *testing.T, b *Bridge) (net.Conn, *net.UDPConn, *net.UDPAddr) {
	t.Helper()
	control := authenticatedControl(t, b)
	var reply [10]byte
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(control, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0 || reply[3] != 1 {
		t.Fatalf("bad UDP reply %v", reply)
	}
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(reply[8])<<8 | int(reply[9])}
	udp, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	return control, udp, relay
}

func TestUDPAssociationPerDestination(t *testing.T) {
	b := testBridge(t)
	control, udp, relay := udpAssociate(t, b)
	check := func(addr string, want byte) {
		t.Helper()
		payload := make([]byte, 1200)
		payload[0] = 'q'
		pkt, err := statute.NewDatagram(addr, payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := udp.Write(pkt.Bytes()); err != nil {
			t.Fatal(err)
		}
		_ = udp.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buffer := make([]byte, 1500)
		n, err := udp.Read(buffer)
		if want == 0 {
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Fatalf("blocked UDP destination replied: %v", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		reply, err := statute.ParseDatagram(buffer[:n])
		if err != nil || reply.DstAddr.String() != addr || len(reply.Data) != 1201 ||
			reply.Data[0] != want || reply.Data[1] != 'q' {
			t.Fatalf("%s: unexpected UDP reply of %d bytes, err %v", addr, n, err)
		}
	}
	check("203.0.113.4:443", 'V')
	check("[2001:db8::6]:443", 'D')
	check("192.0.2.4:443", 0)
	check("203.0.113.4:443", 'V')
	_ = control.Close()
	b.Close()
	reopened, err := net.ListenUDP("udp4", relay)
	if err != nil {
		t.Fatalf("relay socket was not released: %v", err)
	}
	_ = reopened.Close()
}

func TestPolicyTCPDNSUsesSuccessfulSOCKSReply(t *testing.T) {
	bridge, err := StartPolicyBridge(BridgePolicy{
		Ready: func() bool { return true },
		DNS: func(_ context.Context, flow RoutingContext) bool {
			return flow.Destination == netip.MustParseAddrPort("198.18.0.2:53")
		},
		Dial: func(context.Context, RoutingContext) (net.Conn, error) {
			t.Error("DNS reached the user outbound")
			return nil, ErrBlocked
		},
		DNSUDP: func(context.Context, []byte, int) ([]byte, error) { return nil, ErrBlocked },
		DNSTCP: func(_ context.Context, conn net.Conn) error {
			var frame [3]byte
			if _, err := io.ReadFull(conn, frame[:]); err != nil {
				return err
			}
			_, err := conn.Write(frame[:])
			return err
		},
	}, password)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	socks, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(bridge.Port())),
		&proxy.Auth{User: bridgeUser, Password: password}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := socks.Dial("tcp", "198.18.0.2:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	frame := [3]byte{0, 1, 'x'}
	if _, err := conn.Write(frame[:]); err != nil {
		t.Fatal(err)
	}
	var reply [3]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || frame != reply {
		t.Fatalf("DNS frame %q: %v", reply, err)
	}
}
