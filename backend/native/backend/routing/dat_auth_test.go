package routing

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/things-go/go-socks5/statute"
)

func TestDATBridgeAuthentication(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		server, client := net.Pipe()
		_ = client.SetDeadline(time.Now().Add(time.Second))
		auth := newDatAuth("session password")
		result := make(chan error, 1)
		go func() {
			defer server.Close()
			ctx, err := auth.Authenticate(server, server, "")
			if err == nil && (ctx.Method != datAuthMethod || ctx.Payload["username"] != datUser) {
				err = errors.New("expected DAT identity")
			}
			result <- err
		}()
		var version [2]byte
		if _, err := io.ReadFull(client, version[:]); err != nil || version != [2]byte{5, datAuthMethod} {
			t.Fatalf("method=%x err=%v", version, err)
		}
		var nonces [64]byte
		nonces[0] = 1
		if _, err := client.Write(nonces[:32]); err != nil {
			t.Fatal(err)
		}
		var reply [64]byte
		if _, err := io.ReadFull(client, reply[:]); err != nil {
			t.Fatal(err)
		}
		copy(nonces[32:], reply[:32])
		if !bytes.Equal(auth.proof("server", nonces[:]), reply[32:]) {
			t.Fatal("invalid server proof")
		}
		proof := auth.proof("client", nonces[:])
		if invalid {
			proof = reply[32:] // A server proof cannot be replayed as a client proof.
		}
		if _, err := client.Write(proof); err != nil {
			t.Fatal(err)
		}
		var status [1]byte
		_, readErr := io.ReadFull(client, status[:])
		_ = client.Close()
		if err := <-result; invalid {
			if !errors.Is(err, statute.ErrUserAuthFailed) || readErr == nil {
				t.Fatalf("replayed proof accepted: %v, %v", err, readErr)
			}
		} else if err != nil || readErr != nil || status[0] != 0 {
			t.Fatalf("valid proof rejected: %v, %v, %v", err, readErr, status[0])
		}
	}
}
