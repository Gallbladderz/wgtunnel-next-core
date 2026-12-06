//go:build linux

package routing

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/things-go/go-socks5/statute"
	"golang.org/x/sys/unix"
)

func listenSource(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func sourceDescriptor(t *testing.T, conn *net.UDPConn) uint32 {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var descriptor uint32
	if err := raw.Control(func(fd uintptr) { descriptor = uint32(fd) }); err != nil {
		t.Fatal(err)
	}
	return descriptor
}

func requestUDPSource(t *testing.T, control net.Conn, source netip.AddrPort, fd uint32) (byte, *net.UDPAddr) {
	t.Helper()
	addrType := byte(statute.ATYPIPv4)
	if source.Addr().Is6() {
		addrType = statute.ATYPIPv6
	}
	req := append([]byte{5, 3, 0, addrType}, source.Addr().AsSlice()...)
	req = binary.BigEndian.AppendUint16(req, source.Port())
	req = binary.BigEndian.AppendUint32(req, fd)
	if _, err := control.Write(req); err != nil {
		t.Fatal(err)
	}
	var header [4]byte
	if _, err := io.ReadFull(control, header[:]); err != nil {
		t.Fatal(err)
	}
	if header[1] != statute.RepSuccess {
		return header[1], nil
	}
	if header[3] != statute.ATYPIPv4 {
		t.Fatalf("unexpected relay address family: %v", header)
	}
	var addr [6]byte
	if _, err := io.ReadFull(control, addr[:]); err != nil {
		t.Fatal(err)
	}
	return header[1], &net.UDPAddr{IP: net.IP(addr[:4]), Port: int(binary.BigEndian.Uint16(addr[4:]))}
}

func udpIsolationBridge(t *testing.T, dns func(context.Context, []byte, int) ([]byte, error), dial DialFunc) *Bridge {
	t.Helper()
	router, err := ParseRules("DIRECT=2001:db8::/32,BLOCK=192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	dispatch := Dispatcher{Router: router, VPN: dial, Direct: taggedEcho(t, 'D')}
	b, err := StartPolicyBridge(BridgePolicy{
		Ready:  func() bool { return true },
		Dial:   dispatch.Dial,
		DNS:    func(_ context.Context, flow RoutingContext) bool { return flow.Destination.Port() == 53 },
		DNSUDP: dns,
		DNSTCP: func(context.Context, net.Conn) error { return ErrBlocked },
	}, password)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}

func TestPolicyUDPRejectsInvalidSource(t *testing.T) {
	b := udpIsolationBridge(t, func(context.Context, []byte, int) ([]byte, error) { return nil, ErrBlocked }, taggedEcho(t, 'V'))
	source := listenSource(t)
	addr := source.LocalAddr().(*net.UDPAddr).AddrPort()
	fd := sourceDescriptor(t, source)
	for _, test := range []struct {
		name string
		addr netip.AddrPort
		fd   uint32
	}{
		{"zero port", netip.AddrPortFrom(loopback, 0), fd},
		{"wildcard", netip.AddrPortFrom(netip.IPv4Unspecified(), addr.Port()), fd},
		{"IPv6 loopback", netip.AddrPortFrom(netip.IPv6Loopback(), addr.Port()), fd},
		{"wrong endpoint", netip.AddrPortFrom(loopback, addr.Port()+1), fd},
		{"invalid descriptor", addr, ^uint32(0)},
	} {
		t.Run(test.name, func(t *testing.T) {
			control := authenticatedControl(t, b)
			if result, _ := requestUDPSource(t, control, test.addr, test.fd); result != statute.RepRuleFailure {
				t.Fatalf("got reply %d, want rule failure", result)
			}
		})
	}
	t.Run("missing descriptor", func(t *testing.T) {
		control := authenticatedControl(t, b)
		request := append([]byte{5, 3, 0, statute.ATYPIPv4}, loopback.AsSlice()...)
		request = binary.BigEndian.AppendUint16(request, addr.Port())
		if _, err := control.Write(request); err != nil {
			t.Fatal(err)
		}
		if err := control.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		var reply [2]byte
		if _, err := io.ReadFull(control, reply[:]); err != nil || reply[1] != statute.RepRuleFailure {
			t.Fatalf("got reply %v, %v, want rule failure", reply, err)
		}
	})
	for _, option := range []int{unix.SO_REUSEADDR, unix.SO_REUSEPORT} {
		raw, err := source.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var setErr error
		if err := raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, option, 1) }); err != nil || setErr != nil {
			t.Fatalf("set reuse option %d: %v %v", option, err, setErr)
		}
		control := authenticatedControl(t, b)
		if result, _ := requestUDPSource(t, control, addr, fd); result != statute.RepRuleFailure {
			t.Fatalf("enabled reuse option %d accepted: reply %d", option, result)
		}
		if err := raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, option, 0) }); err != nil || setErr != nil {
			t.Fatalf("reset reuse option %d: %v %v", option, err, setErr)
		}
	}
}

func TestPolicyUDPRequiresControlAuthentication(t *testing.T) {
	b := udpIsolationBridge(t, func(context.Context, []byte, int) ([]byte, error) { return nil, ErrBlocked }, taggedEcho(t, 'V'))
	control, err := net.DialTimeout("tcp4", b.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if err := control.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(control, reply[:]); err != nil || reply != [2]byte{5, 255} {
		t.Fatalf("unexpected unauthenticated control reply %v, %v", reply, err)
	}
}

func openPolicyAssociation(t *testing.T, b *Bridge, source *net.UDPConn) (*net.TCPConn, *net.UDPAddr) {
	t.Helper()
	control := authenticatedControl(t, b)
	result, relay := requestUDPSource(t, control, source.LocalAddr().(*net.UDPAddr).AddrPort(), sourceDescriptor(t, source))
	if result != statute.RepSuccess || !relay.IP.Equal(net.IPv4(127, 0, 0, 1)) || relay.Port == 0 {
		t.Fatalf("unexpected UDP associate reply: %d %v", result, relay)
	}
	return control, relay
}

func sendPolicyDatagram(t *testing.T, source *net.UDPConn, relay *net.UDPAddr, destination, payload string) {
	t.Helper()
	packet, err := statute.NewDatagram(destination, []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.WriteToUDP(packet.Bytes(), relay); err != nil {
		t.Fatal(err)
	}
}

func requirePolicyReply(t *testing.T, source *net.UDPConn, relay *net.UDPAddr, destination, want string) {
	t.Helper()
	var buffer [1500]byte
	if want == "" {
		_ = source.SetReadDeadline(time.Now().Add(125 * time.Millisecond))
		if _, _, err := source.ReadFromUDP(buffer[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("wanted a read timeout, got %v", err)
		}
		return
	}
	_ = source.SetReadDeadline(time.Now().Add(time.Second))
	n, sender, err := source.ReadFromUDP(buffer[:])
	if err != nil || sender.AddrPort() != relay.AddrPort() {
		t.Fatalf("reading reply from %s: got %v, %v", relay, sender, err)
	}
	reply, err := statute.ParseDatagram(buffer[:n])
	if err != nil || reply.DstAddr.String() != destination || string(reply.Data) != want {
		t.Fatalf("unexpected UDP reply %v, error %v", reply, err)
	}
}

func TestPolicyUDPSourceIsolation(t *testing.T) {
	const (
		vpn     = "203.0.113.4:443"
		foreign = "203.0.113.5:443"
		direct  = "[2001:db8::6]:443"
		block   = "192.0.2.4:443"
		dns     = "198.18.0.2:53"
	)
	forbidden := make(chan string, 8)
	echo := taggedEcho(t, 'V')
	b := udpIsolationBridge(t, func(_ context.Context, query []byte, _ int) ([]byte, error) {
		if string(query) == "unregistered" {
			forbidden <- "DNS"
		}
		return append([]byte("DNS "), query...), nil
	}, func(ctx context.Context, protocol, destination string) (net.Conn, error) {
		if destination != vpn {
			forbidden <- destination
		}
		return echo(ctx, protocol, destination)
	})
	owner, second, unrelated := listenSource(t), listenSource(t), listenSource(t)
	_, relay := openPolicyAssociation(t, b, owner)
	_, secondRelay := openPolicyAssociation(t, b, second)
	if relay.AddrPort() == secondRelay.AddrPort() {
		t.Fatal("associations share a relay")
	}
	for _, phase := range []string{"before owner traffic", "after owner traffic"} {
		t.Run(phase, func(t *testing.T) {
			sendPolicyDatagram(t, unrelated, relay, foreign, "unregistered")
			sendPolicyDatagram(t, unrelated, relay, dns, "unregistered")
			sendPolicyDatagram(t, second, relay, foreign, "unregistered")
			requirePolicyReply(t, unrelated, relay, "", "")
			requirePolicyReply(t, second, relay, "", "")
			for _, exchange := range []struct{ destination, payload, want string }{
				{vpn, "one", "Vone"}, {direct, "two", "Dtwo"}, {block, "three", ""}, {dns, "four", "DNS four"},
			} {
				sendPolicyDatagram(t, owner, relay, exchange.destination, exchange.payload)
				requirePolicyReply(t, owner, relay, exchange.destination, exchange.want)
			}
			select {
			case destination := <-forbidden:
				t.Fatalf("unexpected outbound operation: %s", destination)
			default:
			}
		})
	}
	for _, association := range []struct {
		name  string
		conn  *net.UDPConn
		relay *net.UDPAddr
	}{{"one", owner, relay}, {"two", second, secondRelay}} {
		t.Run(association.name, func(t *testing.T) {
			t.Parallel()
			for range 16 {
				sendPolicyDatagram(t, association.conn, association.relay, vpn, association.name)
				requirePolicyReply(t, association.conn, association.relay, vpn, "V"+association.name)
			}
		})
	}
}

func TestPolicyUDPSourcePortRetainedUntilControlCloses(t *testing.T) {
	b := udpIsolationBridge(t, func(context.Context, []byte, int) ([]byte, error) { return nil, ErrBlocked }, taggedEcho(t, 'V'))
	source := listenSource(t)
	addr := source.LocalAddr().(*net.UDPAddr)
	control, relay := openPolicyAssociation(t, b, source)
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	if bound, err := net.ListenUDP("udp4", addr); !errors.Is(err, unix.EADDRINUSE) {
		if bound != nil {
			bound.Close()
		}
		t.Fatalf("source port lease was released while control was open: %v", err)
	}
	if err := control.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err := control.Read(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("control did not close: %v", err)
	}
	closedRelay, err := net.ListenUDP("udp4", relay)
	if err != nil {
		t.Fatalf("relay port was not released before control closed: %v", err)
	}
	defer closedRelay.Close()
	for deadline := time.Now().Add(time.Second); ; {
		newOwner, err := net.ListenUDP("udp4", addr)
		if err == nil {
			defer newOwner.Close()
			_, newRelay := openPolicyAssociation(t, b, newOwner)
			const dst = "203.0.113.4:443"
			sendPolicyDatagram(t, newOwner, newRelay, dst, "new")
			requirePolicyReply(t, newOwner, newRelay, dst, "Vnew")
			return
		}
		if !errors.Is(err, unix.EADDRINUSE) || time.Now().After(deadline) {
			t.Fatalf("source port was not released: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
}
