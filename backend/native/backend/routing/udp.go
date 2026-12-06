package routing

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	socks5 "github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

type udpFlow struct {
	conn   net.Conn
	closed atomic.Bool
}

func (b *Bridge) associate(ctx context.Context, control net.Conn, request *socks5.Request) error {
	if !b.policy.Ready() {
		return socks5.SendReply(control, statute.RepRuleFailure, nil)
	}
	ip, ok := netip.AddrFromSlice(request.RawDestAddr.IP)
	if !ok || (!ip.Unmap().IsUnspecified() && ip.Unmap() != loopback) {
		return socks5.SendReply(control, statute.RepRuleFailure, nil)
	}
	sourcePort := uint16(request.RawDestAddr.Port)
	client := netip.AddrPortFrom(loopback, sourcePort)
	if b.leaseUDPSource {
		if ip.Unmap() != loopback || sourcePort == 0 {
			return socks5.SendReply(control, statute.RepRuleFailure, nil)
		}
		// The private HEV client appends its bound socket FD on the authenticated
		// control stream. Retain the socket until after the relay is closed.
		var descriptor [4]byte
		if _, err := io.ReadFull(request.Reader, descriptor[:]); err != nil {
			return socks5.SendReply(control, statute.RepRuleFailure, nil)
		}
		release, err := retainUDPSource(binary.BigEndian.Uint32(descriptor[:]), client)
		if err != nil {
			return socks5.SendReply(control, statute.RepRuleFailure, nil)
		}
		defer release()
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback.AsSlice()})
	if err != nil {
		return socks5.SendReply(control, statute.RepServerFailure, nil)
	}
	defer relay.Close()
	if b.leaseUDPSource {
		// HEV can enqueue a burst on loopback while the relay is dialing or
		// writing to a new flow. Ask the OS for additional receive queue space.
		// A system limit or unsupported socket option leaves the default queue.
		_ = relay.SetReadBuffer(256 * 1024)
	}
	if err := socks5.SendReply(control, statute.RepSuccess, relay.LocalAddr()); err != nil {
		return err
	}
	_ = control.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(ctx)
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		_, _ = io.Copy(io.Discard, request.Reader)
		cancel()
		_ = relay.Close()
	}()
	defer func() {
		cancel()
		_ = control.Close()
		<-controlDone
	}()

	var workers sync.WaitGroup
	sessions := make(map[netip.AddrPort]*udpFlow)
	defer func() {
		_ = relay.Close()
		for _, session := range sessions {
			_ = session.conn.Close()
		}
		workers.Wait()
	}()

	buffer := make([]byte, 65535)
	_ = relay.SetReadDeadline(time.Now().Add(b.idle))
	for ctx.Err() == nil {
		n, source, err := relay.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
		if source.Addr() != loopback || (client.Port() != 0 && source != client) {
			continue
		}
		packet := buffer[:n]
		if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			continue
		}
		datagram, err := statute.ParseDatagram(packet)
		if err != nil || datagram.DstAddr.FQDN != "" {
			continue
		}
		flow := flowFor(&datagram.DstAddr, "udp")
		if !b.policy.Ready() || !flow.Destination.IsValid() || flow.Destination.Port() == 0 {
			continue
		}
		if client.Port() == 0 {
			// Only the legacy PoC bridge permits an unspecified source port.
			client = source
		}
		_ = relay.SetReadDeadline(time.Now().Add(b.idle))
		if b.policy.DNS != nil && b.policy.DNS(ctx, flow) {
			answer, err := b.policy.DNSUDP(ctx, datagram.Data, 0)
			if err == nil && b.policy.Ready() {
				_, _ = relay.WriteToUDPAddrPort(append(datagram.Header(), answer...), client)
			}
			continue
		}
		for destination, session := range sessions {
			if session.closed.Load() {
				delete(sessions, destination)
			}
		}

		session := sessions[flow.Destination]
		if session == nil {
			if len(sessions) >= 16 {
				continue
			}
			out, err := b.policy.Dial(ctx, flow)
			if err != nil {
				continue
			}
			session = &udpFlow{conn: out}
			sessions[flow.Destination] = session
			_ = out.SetReadDeadline(time.Now().Add(b.idle))
			header := bytes.Clone(datagram.Header())
			workers.Go(func() { b.udpReplies(relay, session, source, header) })
		}
		_ = session.conn.SetDeadline(time.Now().Add(b.idle))
		if _, err := session.conn.Write(datagram.Data); err != nil {
			_ = session.conn.Close()
		}
	}
	return nil
}

func (b *Bridge) udpReplies(relay *net.UDPConn, session *udpFlow, client netip.AddrPort, header []byte) {
	defer session.closed.Store(true)
	defer session.conn.Close()
	packet := make([]byte, 65535)
	copy(packet, header)
	for {
		n, err := session.conn.Read(packet[len(header):])
		if err != nil {
			return
		}
		_ = session.conn.SetReadDeadline(time.Now().Add(b.idle))
		if _, err := relay.WriteToUDPAddrPort(packet[:len(header)+n], client); err != nil {
			return
		}
	}
}
