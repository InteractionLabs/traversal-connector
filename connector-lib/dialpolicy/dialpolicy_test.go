package dialpolicy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"testing"

	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
)

type resolver map[string][]netip.Addr

func (r resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func listen(t *testing.T) (*net.TCPListener, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.(*net.TCPListener), uint16(ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // a port
}

func reason(err error) rawpipe.Reason { return rawpipe.ReasonOf(err, "") }

func TestDial(t *testing.T) {
	_, port := listen(t)
	p := &Policy{cfg: Config{Resolver: resolver{
		"up.test.":       {netip.MustParseAddr("127.0.0.1")},
		"metadata.test.": {netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("169.254.169.254")},
		"nat64.test.":    {netip.MustParseAddr("64:ff9b::7f00:1")},
	}}, deny: forbiddenPrefixes}
	for host, want := range map[string]rawpipe.Reason{
		"127.0.0.1":     rawpipe.ForbiddenAddress,
		"localhost":     rawpipe.ForbiddenAddress,
		"metadata.test": rawpipe.ForbiddenAddress, // one bad answer refuses the name
		"nat64.test":    rawpipe.ForbiddenAddress,
		"missing.test":  rawpipe.DNSFailed,
		"up.test":       rawpipe.ForbiddenAddress,
	} {
		if _, _, err := p.Dial(context.Background(), host, port); reason(err) != want {
			t.Errorf("%s: %v, want %s", host, err, want)
		}
	}
	p.deny = nil
	conn, addr, err := p.Dial(context.Background(), "up.test", port)
	if err != nil || addr != netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String() {
		t.Fatalf("dial: %v %s", err, addr)
	}
	_ = conn.Close()
}

func TestDialThroughProxy(t *testing.T) {
	ln, port := listen(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil || req.Method != http.MethodConnect || req.Host != "db.internal:5432" ||
			req.Header.Get("Proxy-Authorization") != "Basic dTpw" {
			_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\nhello")
	}()
	proxy := &url.URL{Scheme: "http", User: url.UserPassword("u", "p"),
		Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))}
	strict, _ := New(Config{Proxy: proxy})
	if _, _, err := strict.Dial(context.Background(), "db.internal", 5432); reason(err) !=
		rawpipe.ForbiddenAddress {
		t.Fatalf("hostname without ProxyResolves: %v", err)
	}
	p, _ := New(Config{Proxy: proxy, ProxyResolves: true})
	conn, _, err := p.Dial(context.Background(), "db.internal", 5432)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if b, _ := io.ReadAll(conn); string(b) != "hello" {
		t.Fatalf("read %q through the tunnel", b)
	}
}

// TestEmbeddedIPv4: an IPv6 address carrying a forbidden IPv4 address is
// forbidden, wherever its prefix puts it.
func TestEmbeddedIPv4(t *testing.T) {
	p := &Policy{deny: forbiddenPrefixes}
	for addr, want := range map[string]bool{
		"64:ff9b::a9fe:a9fe":       true,  // NAT64 /96: 169.254.169.254
		"64:ff9b:1:a9fe:a9:fe00::": true,  // NAT64 /48, around the u octet
		"64:ff9b:1:a00:1:100::":    false, // NAT64 /48: 10.0.1.1 (private, allowed)
		"2002:7f00:1::1":           true,  // 6to4: 127.0.0.1
		"2001:0:0:0:0:0:80ff:fffe": true,  // Teredo: inverted 127.0.0.1
		"2001:db8::1":              false, // documentation, not Teredo-encoded loopback
		"2606:4700::1111":          false,
	} {
		if got := p.forbidden(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: forbidden = %v, want %v", addr, got, want)
		}
	}
}

// TestReservedRanges: multicast and limited broadcast are forbidden, in every
// form; the rest of 240.0.0.0/4 is private space some networks use, so it is
// allowed.
func TestReservedRanges(t *testing.T) {
	p := &Policy{deny: forbiddenPrefixes}
	for addr, want := range map[string]bool{
		"223.255.255.255":          false,
		"224.0.0.0":                true, // multicast
		"239.255.255.255":          true,
		"240.0.0.0":                false, // 240.0.0.0/4
		"240.240.0.1":              false,
		"255.255.255.254":          false,
		"255.255.255.255":          true,  // limited broadcast
		"::ffff:240.240.0.1":       false, // IPv4-mapped
		"::ffff:224.0.0.1":         true,
		"::ffff:255.255.255.255":   true,
		"64:ff9b::f0f0:1":          false, // NAT64 /96: 240.240.0.1
		"64:ff9b::e000:1":          true,  // NAT64 /96: 224.0.0.1
		"64:ff9b::ffff:ffff":       true,  // NAT64 /96: 255.255.255.255
		"2002:f0f0:1::1":           false, // 6to4: 240.240.0.1
		"2002:e000:1::1":           true,  // 6to4: 224.0.0.1
		"2002:ffff:ffff::1":        true,  // 6to4: 255.255.255.255
		"2001:0:0:0:0:0:f0f:fffe":  false, // Teredo: inverted 240.240.0.1
		"2001:0:0:0:0:0:1fff:fffe": true,  // Teredo: inverted 224.0.0.1
		"2001:0:0:0:0:0:0:0":       true,  // Teredo: inverted 255.255.255.255
		"2001:0:0:0:0:0:0:1":       false, // Teredo: inverted 255.255.255.254
		"64:ff9b:1:f0f0:0:100::":   false, // NAT64 /48: 240.240.0.1
		"64:ff9b:1:e000:0:100::":   true,  // NAT64 /48: 224.0.0.1
		"64:ff9b:1:ffff:ff:ff00::": true,  // NAT64 /48: 255.255.255.255
	} {
		if got := p.forbidden(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: forbidden = %v, want %v", addr, got, want)
		}
	}
}

// TestExtraForbidden: an operator's prefixes join the deny list, for literals,
// resolved names and the IPv6 forms that embed an IPv4 address.
func TestExtraForbidden(t *testing.T) {
	_, port := listen(t)
	p, err := New(Config{
		ExtraForbidden: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")},
		Resolver:       resolver{"db.test.": {netip.MustParseAddr("10.9.3.4")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"10.9.0.1", "db.test", "64:ff9b::a09:304"} {
		if _, _, err := p.Dial(context.Background(), host, port); reason(err) !=
			rawpipe.ForbiddenAddress {
			t.Errorf("%s: %v, want %s", host, err, rawpipe.ForbiddenAddress)
		}
	}
	if p.forbidden(netip.MustParseAddr("10.8.0.1")) {
		t.Error("10.8.0.1 is outside the extra prefix but forbidden")
	}
	for _, bad := range []netip.Prefix{{}, netip.MustParsePrefix("::ffff:10.0.0.0/104")} {
		if _, err := New(Config{ExtraForbidden: []netip.Prefix{bad}}); err == nil {
			t.Errorf("New accepted forbidden prefix %q", bad)
		}
	}
}
