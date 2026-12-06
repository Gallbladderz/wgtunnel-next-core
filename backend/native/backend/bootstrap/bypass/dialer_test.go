package bypass

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestProtectionFailureAbortsDial(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	rejected := errors.New("protect refused")
	var attempted bool
	dialer := NewBypassDialer(func(fd uintptr) error {
		attempted = true
		return rejected
	})
	conn, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if conn != nil {
		conn.Close()
		t.Fatal("a socket escaped failed protection")
	}
	if !attempted || !errors.Is(err, rejected) {
		t.Fatalf("expected protection error, got %v", err)
	}
	_ = listener.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("physical destination received connect before protection")
	}
}
