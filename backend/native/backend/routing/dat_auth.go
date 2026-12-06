package routing

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"io"

	socks5 "github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

// Private SOCKS authentication method. Mutual proofs prevent a process that
// rebinds a retired bridge port from impersonating the bridge or learning its key.
const datAuthMethod = 0x80

type datAuth struct{ key [32]byte }

func newDatAuth(password string) datAuth {
	return datAuth{key: sha256.Sum256([]byte("WG Tunnel DAT:" + password))}
}

func (a datAuth) GetCode() uint8 { return datAuthMethod }

func (a datAuth) proof(role string, nonces []byte) []byte {
	mac := hmac.New(sha256.New, a.key[:])
	_, _ = mac.Write([]byte(role))
	_, _ = mac.Write(nonces)
	return mac.Sum(nil)
}

func (a datAuth) Authenticate(r io.Reader, w io.Writer, _ string) (*socks5.AuthContext, error) {
	if _, err := w.Write([]byte{statute.VersionSocks5, datAuthMethod}); err != nil {
		return nil, err
	}
	var nonces [64]byte
	if _, err := io.ReadFull(r, nonces[:32]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonces[32:]); err != nil {
		return nil, err
	}
	if _, err := w.Write(append(nonces[32:64:64], a.proof("server", nonces[:])...)); err != nil {
		return nil, err
	}
	var proof [32]byte
	if _, err := io.ReadFull(r, proof[:]); err != nil {
		return nil, err
	}
	if !hmac.Equal(proof[:], a.proof("client", nonces[:])) {
		return nil, statute.ErrUserAuthFailed
	}
	if _, err := w.Write([]byte{0}); err != nil {
		return nil, err
	}
	return &socks5.AuthContext{Method: datAuthMethod, Payload: map[string]string{"username": datUser}}, nil
}
