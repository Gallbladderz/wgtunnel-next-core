package fakeip

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/routing"
)

var ErrPacket = errors.New("fakeip: invalid DNS packet")

// HandleUDP handles one DNS datagram delivered to the owned virtual resolver.
// pathPayload is the UDP payload limit after IP/UDP overhead, or 0 for 1232.
func (r *Resolver) HandleUDP(ctx context.Context, packet []byte, pathPayload int) ([]byte, error) {
	if pathPayload < 0 || (pathPayload > 0 && pathPayload < dns.MinMsgSize) {
		return nil, ErrConfig
	}
	if pathPayload == 0 {
		pathPayload = 1232
	}
	return r.handle(ctx, packet, min(pathPayload, r.limits.MaxWire))
}

func (r *Resolver) handle(parent context.Context, packet []byte, udpLimit int) ([]byte, error) {
	if len(packet) < 12 || len(packet) > r.limits.MaxWire {
		return nil, ErrPacket
	}
	ctx, finish, err := r.begin(parent, r.queries)
	if err != nil {
		return nil, err
	}
	defer finish()

	var query dns.Msg
	if err := query.Unpack(packet); err != nil || query.Response {
		return nil, ErrPacket
	}
	response := new(dns.Msg).SetReply(&query)
	response.RecursionAvailable = true
	response.CheckingDisabled = query.CheckingDisabled
	response.Compress = true
	limit := r.limits.MaxWire
	edns, rcode := inspectQuery(&query)
	if udpLimit > 0 {
		advertised := uint16(dns.MinMsgSize)
		if edns != nil {
			advertised = max(advertised, edns.UDPSize())
		}
		limit = min(udpLimit, int(advertised))
	}
	if edns != nil {
		response.SetEdns0(uint16(limit), edns.Do())
	}
	if rcode == dns.RcodeSuccess {
		q := query.Question[0]
		name, err := routing.NormalizeDomainName(q.Name)
		if err != nil {
			rcode = dns.RcodeFormatError
		} else {
			rcode = r.answer(ctx, response, q, name)
		}
	}
	response.Rcode = rcode
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	wire, err := response.Pack()
	if err != nil {
		return nil, err
	}
	if len(wire) > limit {
		if udpLimit == 0 {
			response.Rcode = dns.RcodeServerFailure
		} else {
			response.Truncated = true
		}
		response.Answer, response.Ns = nil, nil
		return response.Pack()
	}
	return wire, nil
}

func inspectQuery(query *dns.Msg) (*dns.OPT, int) {
	if len(query.Question) != 1 || len(query.Answer) != 0 || len(query.Ns) != 0 ||
		query.Truncated || query.Rcode != dns.RcodeSuccess {
		return nil, dns.RcodeFormatError
	}
	var edns *dns.OPT
	for _, rr := range query.Extra {
		opt, ok := rr.(*dns.OPT)
		if !ok || edns != nil || opt.Hdr.Name != "." {
			return nil, dns.RcodeFormatError
		}
		edns = opt
	}
	if edns != nil && edns.Version() != 0 {
		return edns, dns.RcodeBadVers
	}
	if query.Opcode != dns.OpcodeQuery || query.Question[0].Qclass != dns.ClassINET {
		return edns, dns.RcodeNotImplemented
	}
	switch query.Question[0].Qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeHTTPS, dns.TypeSVCB:
		return edns, dns.RcodeSuccess
	default:
		return edns, dns.RcodeNotImplemented
	}
}

func (r *Resolver) answer(ctx context.Context, response *dns.Msg, q dns.Question, domain string) int {
	if domain == "ipv4only.arpa" {
		return dns.RcodeRefused
	}
	generation := r.generation()
	result, err := r.resolve(ctx, domain, q.Qtype)
	if err != nil || r.generation() != generation {
		return dns.RcodeServerFailure
	}
	switch result.rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	case dns.RcodeRefused:
		return dns.RcodeRefused
	default:
		return dns.RcodeServerFailure
	}
	if len(result.addresses) > 0 {
		ipv6 := q.Qtype == dns.TypeAAAA
		if !r.table.enabledFamily(ipv6) {
			return dns.RcodeSuccess
		}
		ttl := time.Duration(result.ttl) * time.Second
		if ttl == 0 {
			ttl = 5 * time.Second // Permit an immediate connection to a zero-TTL answer.
		}
		mapping, err := r.table.Allocate(domain, ipv6, ttl)
		if err != nil || r.generation() != generation {
			return dns.RcodeServerFailure
		}
		h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: result.ttl}
		if ipv6 {
			response.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: mapping.IP.AsSlice()}}
		} else {
			response.Answer = []dns.RR{&dns.A{Hdr: h, A: mapping.IP.AsSlice()}}
		}
	} else {
		// Treat HTTPS/SVCB as unavailable, including AliasMode and IP hints.
		if q.Qtype != dns.TypeHTTPS && q.Qtype != dns.TypeSVCB {
			for _, alias := range result.aliases {
				record := *alias
				record.Hdr.Ttl = min(record.Hdr.Ttl, result.ttl)
				response.Answer = append(response.Answer, &record)
			}
		}
		if result.soa != nil && (len(result.aliases) == 0 || len(response.Answer) > 0) {
			soa := *result.soa
			soa.Hdr.Ttl = result.ttl
			response.Ns = []dns.RR{&soa}
		}
	}
	return result.rcode
}

// ServeTCP owns conn and handles sequential DNS frames until EOF, cancellation,
// idle timeout or the request cap. The caller owns the listener and accept loop.
func (r *Resolver) ServeTCP(parent context.Context, conn net.Conn) error {
	defer conn.Close()
	ctx, finish, err := r.begin(parent, r.clients)
	if err != nil {
		return err
	}
	defer finish()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var header [2]byte
	for n := 0; n < r.limits.MaxTCPQueries; n++ {
		if err := conn.SetReadDeadline(time.Now().Add(r.limits.TCPIdle)); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err == io.EOF {
				return nil
			}
			return err
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size < 12 || size > r.limits.MaxWire {
			return ErrPacket
		}
		packet := make([]byte, size)
		if _, err := io.ReadFull(conn, packet); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		answer, err := r.handle(ctx, packet, 0)
		if err != nil {
			return err
		}
		if err := conn.SetWriteDeadline(time.Now().Add(r.limits.TCPIdle)); err != nil {
			return err
		}
		frame := binary.BigEndian.AppendUint16(make([]byte, 0, len(answer)+2), uint16(len(answer)))
		frame = append(frame, answer...)
		if n, err := conn.Write(frame); err != nil {
			return err
		} else if n != len(frame) {
			return io.ErrShortWrite
		}
	}
	return nil
}
