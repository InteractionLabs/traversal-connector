// Package dialpolicy dials a raw pipe's destination, refusing addresses a
// pipe must never reach: loopback, link-local, cloud metadata, and the
// connector's own addresses, and any the operator adds. Private ranges are
// allowed; reaching them is what raw pipes are for.
//
// A direct dial resolves the name once, refuses the pipe if any answer is
// forbidden, and races the checked addresses. A proxied dial sends CONNECT to
// the customer's forward proxy, which resolves the name itself: hostnames
// then go through only if the operator delegates that check to the proxy.
package dialpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/InteractionLabs/traversal-connector/connector-lib/capability"
	"github.com/InteractionLabs/traversal-connector/connector-lib/halfconn"
	"github.com/InteractionLabs/traversal-connector/connector-lib/httpconnect"
	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
)

// forbiddenPrefixes is the floor every Policy denies; Config.ExtraForbidden
// adds to it and cannot remove from it.
var forbiddenPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), // link-local and most metadata services
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	// 240.0.0.0/4 stays dialable: some networks use it as private space.
	netip.MustParsePrefix("255.255.255.255/32"), // limited broadcast
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fd00:ec2::/32"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}

// embedded maps IPv6 prefixes that carry an IPv4 address to where it sits,
// so the policy checks the IPv4 address too.
var embedded = []struct {
	prefix netip.Prefix
	ipv4   func(b [16]byte) [4]byte
}{
	// NAT64 (RFC 6052): /96 keeps it in the last 32 bits; /48 puts it in bits
	// 48-63 and 72-87, around the reserved u octet (bits 64-71).
	{netip.MustParsePrefix("64:ff9b::/96"), func(b [16]byte) [4]byte { return [4]byte(b[12:]) }},
	{netip.MustParsePrefix("64:ff9b:1::/48"),
		func(b [16]byte) [4]byte { return [4]byte{b[6], b[7], b[9], b[10]} }},
	// 6to4 (RFC 3056): bits 16-47.
	{netip.MustParsePrefix("2002::/16"), func(b [16]byte) [4]byte { return [4]byte(b[2:6]) }},
	// Teredo (RFC 4380): the client address, inverted, in the last 32 bits.
	{netip.MustParsePrefix("2001::/32"), func(b [16]byte) [4]byte {
		return [4]byte{^b[12], ^b[13], ^b[14], ^b[15]}
	}},
}

// Config configures a Policy.
type Config struct {
	// Proxy, if set, is the forward proxy every pipe dials through.
	Proxy *url.URL
	// ProxyResolves sends hostnames to Proxy, delegating their address checks
	// to it. Off, only IP literals go through the proxy.
	ProxyResolves bool
	// ExtraForbidden adds prefixes to the built-in deny list. Like the
	// built-ins, an IPv4 prefix also denies its NAT64, 6to4 and Teredo forms.
	ExtraForbidden []netip.Prefix
	// Resolver resolves hostnames; nil uses net.DefaultResolver.
	Resolver interface {
		LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	}
}

// Policy dials raw pipe destinations. It is safe for concurrent use.
type Policy struct {
	cfg  Config
	deny []netip.Prefix
}

func refuse(reason rawpipe.Reason, err error) error { return rawpipe.Errorf(reason, "%v", err) }

// New returns a Policy. It snapshots the host's own addresses.
func New(cfg Config) (*Policy, error) {
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	deny := append([]netip.Prefix(nil), forbiddenPrefixes...)
	for _, extra := range cfg.ExtraForbidden {
		// Addresses are unmapped before they are checked, so an IPv4-mapped
		// prefix would never match.
		if !extra.IsValid() || extra.Addr().Is4In6() {
			return nil, fmt.Errorf("dialpolicy: forbidden prefix %q: not an IPv4 or IPv6 prefix",
				extra)
		}
		deny = append(deny, extra.Masked())
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(n.IP); ok {
				deny = append(deny, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
			}
		}
	}
	return &Policy{cfg: cfg, deny: deny}, nil
}

// Dial connects to a canonical host:port. Every error is a *rawpipe.Error. It
// returns the address dialed, or the proxy, for the audit log.
//
// It is not a net.Dialer with a Control hook: Control sees one address per
// attempt, so it cannot refuse a name with any forbidden answer, and the
// dialer would resolve again rather than dial the addresses checked.
func (p *Policy) Dial(
	ctx context.Context,
	host string,
	port uint16,
) (halfconn.Conn, string, error) {
	literal, err := netip.ParseAddr(host)
	isLiteral := err == nil
	if isLiteral && p.forbidden(literal) || forbiddenName(host) {
		return nil, "", rawpipe.Errorf(rawpipe.ForbiddenAddress, "forbidden destination")
	}
	if p.cfg.Proxy != nil {
		if !isLiteral && !p.cfg.ProxyResolves {
			return nil, "", rawpipe.Errorf(rawpipe.ForbiddenAddress,
				"hostnames through the proxy are not allowed")
		}
		// No trailing dot: customer proxy ACLs match the name as written.
		conn, _, err := httpconnect.Dial(ctx, p.cfg.Proxy, //nolint:bodyclose // Dial closes it
			net.JoinHostPort(host, fmt.Sprint(port)), nil)
		if err != nil {
			return nil, "", refuse(rawpipe.DialFailed, err)
		}
		return conn, "proxy " + p.cfg.Proxy.Host, nil
	}
	addrs := []netip.Addr{literal}
	if !isLiteral {
		if addrs, err = p.cfg.Resolver.LookupNetIP(ctx, "ip", capability.Absolute(host)); err != nil ||
			len(addrs) == 0 {
			return nil, "", refuse(rawpipe.DNSFailed, fmt.Errorf("resolve %s: %w", host, err))
		}
		if len(addrs) > 8 {
			addrs = addrs[:8]
		}
	}
	for _, a := range addrs {
		if p.forbidden(a) {
			return nil, "", rawpipe.Errorf(
				rawpipe.ForbiddenAddress,
				"resolves to a forbidden address",
			)
		}
	}
	conn, err := race(ctx, addrs, port)
	if err != nil {
		return nil, "", refuse(rawpipe.DialFailed, err)
	}
	return conn, conn.RemoteAddr().String(), nil
}

func (p *Policy) forbidden(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	check := []netip.Addr{a}
	for _, e := range embedded {
		if e.prefix.Contains(a) {
			check = append(check, netip.AddrFrom4(e.ipv4(a.As16())))
		}
	}
	for _, c := range check {
		for _, d := range p.deny {
			if d.Contains(c) {
				return true
			}
		}
	}
	return false
}

func forbiddenName(host string) bool {
	switch host {
	case "localhost", "metadata.google.internal", "metadata.goog", "instance-data.ec2.internal":
		return true
	}
	return strings.HasSuffix(host, ".localhost")
}

// race dials every address at once and keeps the first to connect, so one
// that never answers cannot hide one that would.
func race(ctx context.Context, addrs []netip.Addr, port uint16) (*net.TCPConn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn *net.TCPConn
		err  error
	}
	results := make(chan result, len(addrs))
	for _, a := range addrs {
		go func() {
			c, err := (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp",
				netip.AddrPortFrom(a.Unmap(), port).String())
			tc, _ := c.(*net.TCPConn)
			results <- result{tc, err}
		}()
	}
	var winner *net.TCPConn
	var errs []error
	for range addrs {
		r := <-results
		switch {
		case r.err != nil:
			errs = append(errs, r.err)
		case winner == nil:
			winner = r.conn
			cancel()
		default:
			_ = r.conn.Close()
		}
	}
	if winner == nil {
		return nil, errors.Join(errs...)
	}
	return winner, nil
}
