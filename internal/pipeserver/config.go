package pipeserver

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/http/httpproxy"

	"github.com/InteractionLabs/traversal-connector/connector-lib/capability"
	"github.com/InteractionLabs/traversal-connector/connector-lib/dialpolicy"
	"github.com/InteractionLabs/traversal-connector/connector-lib/halfconn"
	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
	"github.com/InteractionLabs/traversal-connector/internal/config"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
	"github.com/InteractionLabs/traversal-connector/internal/upstream"
	"github.com/InteractionLabs/traversal-connector/internal/version"
)

// New builds the pipe side from cfg, or says why the connector cannot run
// it. Responses from hosts cfg's redaction rules cover are redacted; ready
// answers probes (rawpipe.ProbeAuthority); restart stops the connector, as
// SIGTERM does, when Traversal asks it to restart (rawpipe.RestartMethod).
func New(cfg *config.Config, ready http.Handler, restart func()) (*Tunnels, error) {
	s := cfg.Static
	verifier, trust, err := newVerifier(s)
	if err != nil {
		return nil, err
	}
	dial, err := newPolicy(s)
	if err != nil {
		return nil, err
	}
	up, err := upstream.New(cfg, dial)
	if err != nil {
		return nil, err
	}
	m, err := newMetrics()
	if err != nil {
		return nil, err
	}
	if err := observeTrust(trust); err != nil {
		return nil, err
	}
	server := &Server{
		metrics:     m,
		ConnectorID: s.ConnectorID,
		Verifier:    verifier,
		Upstream:    up,
		Ready:       ready,
		MaxPipes:    s.MaxPipes,
		Runtime:     cfg.Runtime,
		Restart:     restart,
	}
	if !s.DisableTelemetry {
		server.Describe = cfg.Describe
	}
	drain, drainSource := resolveDrainGrace(s)
	pod, _ := os.Hostname() // the pod's name in Kubernetes; empty is left out
	t := &Tunnels{
		Hello: rawpipe.Hello{
			ConnectorID: s.ConnectorID, Roots: trust.Roots, Kids: trust.Kids,
			Version: version.Version, Commit: version.Commit, Pod: pod,
			// New runs once per process, so a restarted pod reports a new one.
			Boot: uuid.NewString(),
		},
		Count:      s.TunnelCount,
		Server:     server,
		DrainGrace: drain,
	}
	if omitted := t.Hello.Omitted(); len(omitted) > 0 {
		slog.Warn("the tunnel preface leaves out fields it cannot carry", "fields", omitted)
	}
	server.Tunnels = t.Count
	if t.TLS, t.Addr, err = tunnelTLS(s); err != nil {
		return nil, err
	}
	server.Certificate = t.TLS.Certificates[0]
	if s.TunnelsConnectTo != "" {
		err := settings.ValidateConnectTo("TRAVERSAL_TUNNELS_CONNECT_TO", s.TunnelsConnectTo)
		if err != nil {
			return nil, err
		}
		t.Addr = s.TunnelsConnectTo
	} else if s.TraversalControllerConnectTo != "" {
		// Tunnels go to the controller, so its route is theirs unless set
		// apart. config.Load has validated it.
		t.Addr = s.TraversalControllerConnectTo
	}
	if s.EgressProxyURL != "" {
		if s.TunnelsConnectTo != "" {
			return nil, errors.New(
				"EGRESS_PROXY_URL cannot be combined with TRAVERSAL_TUNNELS_CONNECT_TO")
		}
		if t.Proxy, err = tunnelProxy(s.EgressProxyURL); err != nil {
			return nil, err
		}
	}
	slog.Info("drain grace", "grace", t.DrainGrace, "source", drainSource)
	return t, nil
}

// resolveDrainGrace is how long a stopping connector waits for requests in
// flight, and where that came from (termination_grace, drain_grace or
// default). The pod's termination grace
// (TRAVERSAL_TERMINATION_GRACE_PERIOD_SECONDS) decides: the drain is that
// less stopOverhead, so the kubelet never kills the pod mid-request. An
// explicit TRAVERSAL_PIPES_DRAIN_GRACE can only shorten it. config.Load has
// refused a termination grace too short to leave a drain.
func resolveDrainGrace(s settings.Static) (time.Duration, string) {
	explicit := s.PipesDrainGrace
	if s.TerminationGracePeriodSeconds == 0 {
		if explicit != 0 {
			return explicit, "drain_grace"
		}
		return defaultDrainGrace, "default"
	}
	derived := time.Duration(s.TerminationGracePeriodSeconds)*time.Second - stopOverhead
	switch {
	case explicit == 0:
		return derived, "termination_grace"
	case explicit <= derived:
		return explicit, "drain_grace"
	}
	slog.Warn("TRAVERSAL_PIPES_DRAIN_GRACE is longer than the pod's termination grace allows; "+
		"capped to fit it", "requested", explicit, "capped_to", derived)
	return derived, "termination_grace"
}

// tunnelProxy parses EGRESS_PROXY_URL, the http:// forward proxy tunnels
// reach the controller through. config.Load refuses it beside a connect-to.
func tunnelProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, errors.New("EGRESS_PROXY_URL: must be an http:// URL with a host")
	}
	return u, nil
}

// newPolicy is how every request a pipe carries reaches its destination:
// through the dial policy, and the egress proxy unless NO_PROXY exempts the
// destination.
func newPolicy(s settings.Static) (upstream.Dialer, error) {
	proxy, direct, err := egressProxy(s)
	if err != nil {
		return nil, err
	}
	forbidden, err := forbiddenCIDRs(s.ForbiddenCIDRs)
	if err != nil {
		return nil, err
	}
	// A proxy from HTTPS_PROXY or HTTP_PROXY resolves by default, as in #67.
	resolves := direct != nil
	switch v := s.PipesEgressProxyResolves; v {
	case "":
	case "true", "false":
		resolves = v == "true"
	default:
		return nil, fmt.Errorf(
			"TRAVERSAL_PIPES_EGRESS_PROXY_RESOLVES: must be true or false, got %q", v)
	}
	cfg := dialpolicy.Config{
		Proxy:          proxy,
		ProxyResolves:  resolves,
		ExtraForbidden: forbidden,
	}
	proxied, err := dialpolicy.New(cfg)
	if err != nil {
		return nil, err
	}
	viaProxy := proxied.Dial
	if cfg.Proxy != nil {
		if cfg.ProxyResolves {
			slog.Warn("the egress proxy resolves destination hostnames: the connector's " +
				"loopback, link-local and metadata floor applies only to IP literals, and the " +
				"proxy must refuse those addresses itself (TRAVERSAL_PIPES_EGRESS_PROXY_RESOLVES)")
		}
		if viaProxy, err = countProxyDials(proxied.Dial); err != nil {
			return nil, err
		}
	}
	if direct == nil {
		return viaProxy, nil
	}
	cfg.Proxy = nil
	unproxied, err := dialpolicy.New(cfg)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, host string, port uint16) (halfconn.Conn, string, error) {
		if direct(host, port) {
			return unproxied.Dial(ctx, host, port)
		}
		return viaProxy(ctx, host, port)
	}, nil
}

// egressProxy is the forward proxy destinations are reached through, if any,
// and, for one from HTTPS_PROXY or HTTP_PROXY, whether NO_PROXY sends a
// destination direct instead.
func egressProxy(s settings.Static) (*url.URL, func(host string, port uint16) bool, error) {
	raw := cmp.Or(s.HTTPSProxy, s.HTTPProxy)
	if setting := s.PipesEgressProxy; setting != "" {
		if raw != "" {
			slog.Info("HTTPS_PROXY, HTTP_PROXY and NO_PROXY are ignored for destinations: " +
				"TRAVERSAL_PIPES_EGRESS_PROXY is set")
		}
		proxy, err := parseProxy("TRAVERSAL_PIPES_EGRESS_PROXY", setting)
		return proxy, nil, err
	}
	if raw == "" {
		return nil, nil, nil
	}
	// Backwards compatibility with #67, which honoured HTTP(S)_PROXY and
	// NO_PROXY for destinations and sent hostnames to the proxy unresolved;
	// TRAVERSAL_PIPES_EGRESS_PROXY is the documented setting.
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw // as net/http reads a bare host:port
	}
	proxy, err := parseProxy("HTTPS_PROXY or HTTP_PROXY", raw)
	if err != nil {
		return nil, nil, err
	}
	match := (&httpproxy.Config{HTTPSProxy: raw, NoProxy: s.NoProxy}).ProxyFunc()
	return proxy, func(host string, port uint16) bool {
		dest := &url.URL{Scheme: "https", Host: net.JoinHostPort(host, strconv.Itoa(int(port)))}
		u, err := match(dest)
		return err == nil && u == nil
	}, nil
}

// parseProxy is the http:// proxy URL raw, from setting name.
func parseProxy(name, raw string) (*url.URL, error) {
	proxy, err := url.Parse(raw)
	if err != nil || proxy.Scheme != "http" || proxy.Host == "" {
		return nil, errors.New(name + ": must be an http:// URL")
	}
	return proxy, nil
}

// bundleEnv is the setting each capability trust bundle comes from.
var bundleEnv = map[capability.Bundle]string{
	capability.BundleKeys:  "TRAVERSAL_CAPABILITY_KEYS",
	capability.BundleRoots: "TRAVERSAL_CAPABILITY_ROOTS",
}

// newVerifier trusts capabilities signed by a pinned key
// (TRAVERSAL_CAPABILITY_KEYS, with TRAVERSAL_CAPABILITY_ISSUER), or certified
// under a pinned root (TRAVERSAL_CAPABILITY_ROOTS) for the controller host
// the connector dials, or both while moving from keys to roots.
func newVerifier(s settings.Static) (*capability.Verifier, capability.Loaded, error) {
	issuer, keys, roots := s.CapabilityIssuer, s.CapabilityKeys, s.CapabilityRoots
	var host string
	switch {
	case keys == "" && roots == "":
		return nil, capability.Loaded{}, errors.New(
			"TRAVERSAL_CAPABILITY_KEYS or TRAVERSAL_CAPABILITY_ROOTS: one is required")
	case keys != "" && issuer == "":
		return nil, capability.Loaded{}, errors.New(
			"TRAVERSAL_CAPABILITY_ISSUER: required with TRAVERSAL_CAPABILITY_KEYS")
	case roots != "":
		u, err := url.Parse(s.TraversalControllerURL)
		ok := false
		if err == nil {
			host, ok = capability.Canonical(u.Hostname())
		}
		if !ok {
			return nil, capability.Loaded{}, errors.New(
				"TRAVERSAL_CAPABILITY_ROOTS: needs a controller URL with a host name")
		}
	}
	v, loaded, err := capability.ParseTrust(
		settings.DecodePEM(keys), settings.DecodePEM(roots), issuer, host)
	if te, ok := errors.AsType[*capability.TrustError](err); ok {
		return nil, capability.Loaded{}, fmt.Errorf("%s: %w", bundleEnv[te.Bundle], te.Err)
	}
	return v, loaded, err
}

// tunnelTLS is mutual TLS 1.3 to the controller host, with the connector's
// own certificate and the controller CA (or the system roots) that
// settings.BuildClientTLSConfig trusts.
func tunnelTLS(cfg settings.Static) (*tls.Config, string, error) {
	u, err := url.Parse(cfg.TraversalControllerURL)
	if err != nil || u.Scheme != "https" || cfg.TLSCert == nil || cfg.TLSKey == nil {
		return nil, "", errors.New(
			"tunnels need an https:// controller URL and a client certificate")
	}
	tlsCfg, err := settings.BuildClientTLSConfig(cfg)
	if err != nil {
		return nil, "", err
	}
	if err := checkIdentity(tlsCfg.Certificates[0].Leaf, cfg.ConnectorID); err != nil {
		return nil, "", err
	}
	tlsCfg.MinVersion = tls.VersionTLS13
	tlsCfg.ServerName = u.Hostname()
	tlsCfg.NextProtos = []string{rawpipe.ALPN}
	return tlsCfg, net.JoinHostPort(u.Hostname(), "443"), nil
}

// forbiddenCIDRs parses TRAVERSAL_PIPES_FORBIDDEN_CIDRS, comma-separated
// CIDRs the connector refuses beside its built-in list.
func forbiddenCIDRs(v string) ([]netip.Prefix, error) {
	if v == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for cidr := range strings.SplitSeq(v, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return nil, fmt.Errorf("TRAVERSAL_PIPES_FORBIDDEN_CIDRS: %q is not a CIDR", cidr)
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

// checkIdentity refuses, at start, a certificate the edge controller would
// refuse at every tunnel: rawpipe.CheckIdentity, the edge controller's rule,
// naming the setting and certificate it read.
func checkIdentity(cert *x509.Certificate, connectorID string) error {
	if !rawpipe.IsConnectorID(connectorID) {
		return fmt.Errorf("TRAVERSAL_CONNECTOR_ID: %q is not a lower-case UUID", connectorID)
	}
	if cert == nil || len(cert.URIs) != 1 {
		return errors.New("the client certificate needs exactly one Traversal tenant SPIFFE ID")
	}
	if err := rawpipe.CheckIdentity(cert.URIs[0].String(), connectorID); err != nil {
		return fmt.Errorf("the client certificate: %w", err)
	}
	return nil
}
