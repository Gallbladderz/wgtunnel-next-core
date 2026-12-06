package routing

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	socks5 "github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

const bridgeUser = "local"
const datUser = "dat"

var loopback = netip.MustParseAddr("127.0.0.1")

type Bridge struct {
	listener       net.Listener
	cancel         context.CancelFunc
	done           chan struct{}
	policy         BridgePolicy
	idle           time.Duration
	leaseUDPSource bool
}

type BridgePolicy struct {
	Dial    func(context.Context, RoutingContext) (net.Conn, error)
	DialDat func(context.Context, string, uint16) (net.Conn, error)
	DNS     func(context.Context, RoutingContext) bool
	DNSUDP  func(context.Context, []byte, int) ([]byte, error)
	DNSTCP  func(context.Context, net.Conn) error
	Ready   func() bool
}

// StartPolicyBridge serves one tunnel's authenticated SOCKS ingress.
func StartPolicyBridge(policy BridgePolicy, password string) (*Bridge, error) {
	if policy.Dial == nil || policy.DNS == nil || policy.DNSUDP == nil || policy.DNSTCP == nil || policy.Ready == nil {
		return nil, errors.New("incomplete SOCKS bridge policy")
	}
	return startBridge(policy, password, true)
}

func StartBridge(dispatch Dispatcher, password string) (*Bridge, error) {
	return startBridge(BridgePolicy{Dial: dispatch.Dial, Ready: func() bool { return true }}, password, false)
}

func startBridge(policy BridgePolicy, password string, leaseUDPSource bool) (*Bridge, error) {
	if password == "" {
		return nil, errors.New("private SOCKS bridge requires authentication")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: loopback.AsSlice()})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &Bridge{
		listener: listener, cancel: cancel, done: make(chan struct{}),
		policy: policy, idle: 2 * time.Minute, leaseUDPSource: leaseUDPSource,
	}
	go b.serve(ctx, password)
	return b, nil
}

func (b *Bridge) Port() int { return b.listener.Addr().(*net.TCPAddr).Port }

func (b *Bridge) Close() {
	b.cancel()
	_ = b.listener.Close()
	<-b.done
}

type numericOnly struct{}

func (numericOnly) Resolve(ctx context.Context, _ string) (context.Context, net.IP, error) {
	return ctx, nil, errors.New("transparent SOCKS bridge requires a numeric destination")
}

// The DAT connect handler performs the only hostname resolution for this path.
type deferNameResolution struct{}

func (deferNameResolution) Resolve(ctx context.Context, _ string) (context.Context, net.IP, error) {
	return ctx, nil, nil
}

type bridgeRules struct{ dat bool }

func (r bridgeRules) Allow(ctx context.Context, req *socks5.Request) (context.Context, bool) {
	if req.AuthContext.Payload["username"] == datUser {
		return ctx, r.dat && req.Command == statute.CommandConnect && req.RawDestAddr.FQDN != ""
	}
	return ctx, req.RawDestAddr.FQDN == ""
}

func (b *Bridge) serve(ctx context.Context, password string) {
	defer close(b.done)
	credentials := socks5.StaticCredentials{bridgeUser: password}
	var resolver socks5.NameResolver = numericOnly{}
	methods := []socks5.Authenticator{socks5.UserPassAuthenticator{Credentials: credentials}}
	if b.policy.DialDat != nil {
		methods = append(methods, newDatAuth(password))
		resolver = deferNameResolution{}
	}
	server := socks5.NewServer(
		socks5.WithAuthMethods(methods),
		socks5.WithResolver(resolver),
		socks5.WithRule(bridgeRules{dat: b.policy.DialDat != nil}),
		socks5.WithConnectHandle(func(_ context.Context, w io.Writer, req *socks5.Request) error {
			return b.connect(ctx, w.(net.Conn), req)
		}),
		socks5.WithAssociateHandle(func(_ context.Context, w io.Writer, req *socks5.Request) error {
			return b.associate(ctx, w.(net.Conn), req)
		}),
	)
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 128)
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		workers.Go(func() {
			defer func() { <-slots }()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_ = server.ServeConn(conn)
		})
	}
}

func flowFor(addr *statute.AddrSpec, protocol string) RoutingContext {
	ip, _ := netip.AddrFromSlice(addr.IP)
	return RoutingContext{
		Destination: netip.AddrPortFrom(ip.Unmap(), uint16(addr.Port)),
		Transport:   protocol,
		Domain:      addr.FQDN,
	}
}

func (b *Bridge) connect(ctx context.Context, client net.Conn, request *socks5.Request) error {
	if !b.policy.Ready() {
		reply := byte(statute.RepRuleFailure)
		if request.AuthContext.Payload["username"] == datUser {
			reply = statute.RepHostUnreachable
		}
		return socks5.SendReply(client, reply, nil)
	}
	flow := flowFor(request.RawDestAddr, "tcp")
	isDat := request.AuthContext.Payload["username"] == datUser
	if !isDat && b.policy.DNS != nil && b.policy.DNS(ctx, flow) {
		if err := socks5.SendReply(client, statute.RepSuccess, client.LocalAddr()); err != nil {
			return err
		}
		if err := client.SetDeadline(time.Time{}); err != nil {
			return err
		}
		return b.policy.DNSTCP(ctx, bufferedConn{Conn: client, reader: request.Reader})
	}
	var out net.Conn
	var err error
	if isDat {
		out, err = b.connectDat(ctx, client, request)
	} else {
		out, err = b.policy.Dial(ctx, flow)
	}
	if err != nil {
		reply := byte(statute.RepHostUnreachable)
		if errors.Is(err, ErrBlocked) {
			reply = statute.RepRuleFailure
		}
		return socks5.SendReply(client, reply, nil)
	}
	defer out.Close()
	stop := context.AfterFunc(ctx, func() { _ = out.Close() })
	defer stop()

	if err := socks5.SendReply(client, statute.RepSuccess, out.LocalAddr()); err != nil {
		return err
	}
	_ = client.SetDeadline(time.Time{})
	done := make(chan error, 1)
	go func() { done <- copyHalf(out, request.Reader) }()
	if err := copyHalf(client, out); err != nil {
		_ = client.Close()
		_ = out.Close()
	}
	return <-done
}

func (b *Bridge) connectDat(parent context.Context, client net.Conn, req *socks5.Request) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	// No application data is legal before the CONNECT reply. Closing the
	// Java socket can therefore cancel DNS/dial while the client awaits it.
	done := make(chan struct{})
	go func() {
		defer close(done)
		var data [1]byte
		_, err := req.Reader.Read(data[:])
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			cancel()
		}
	}()
	out, err := b.policy.DialDat(ctx, req.RawDestAddr.FQDN, uint16(req.RawDestAddr.Port))
	_ = client.SetReadDeadline(time.Now())
	<-done
	if err == nil && (ctx.Err() != nil || !b.policy.Ready()) {
		_ = out.Close()
		return nil, net.ErrClosed
	}
	return out, err
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func copyHalf(dst net.Conn, src io.Reader) error {
	_, err := io.Copy(dst, src)
	if err != nil {
		_ = dst.Close()
		return err
	}
	if writer, ok := dst.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return dst.Close()
}
