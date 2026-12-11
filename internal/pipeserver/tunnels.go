package pipeserver

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v5"

	"github.com/InteractionLabs/traversal-connector/connector-lib/httpconnect"
	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
)

// Tunnels holds W tunnels to the controller host, serving pipes on each.
type Tunnels struct {
	ConnectorID string
	// Addr is dialed; TLS carries the client certificate, the roots, and the
	// controller host as ServerName.
	Addr string
	// Proxy, if set, is the http:// forward proxy (EGRESS_PROXY_URL) tunnels
	// reach Addr through with CONNECT, as 0.9.x reached the controller; TLS
	// then runs end to end inside it.
	Proxy  *url.URL
	TLS    *tls.Config
	Count  int
	Server *Server
	// Roots and Kids are the capability trust the connector has loaded,
	// reported in the preface: each root's rawpipe.RootFingerprint, and the
	// pinned keys' IDs.
	Roots, Kids []string
	// DrainGrace is the longest a stopping connector waits for requests in
	// flight; zero means defaultDrainGrace. New derives it from the pod's
	// termination grace (TRAVERSAL_TERMINATION_GRACE_PERIOD_SECONDS less
	// stopOverhead) or TRAVERSAL_PIPES_DRAIN_GRACE.
	DrainGrace time.Duration

	up       atomic.Int64
	everUp   atomic.Bool // a tunnel has been up since start
	stopping atomic.Bool
}

const (
	// defaultDrainGrace is Tunnels.DrainGrace when neither the pod's
	// termination grace nor TRAVERSAL_PIPES_DRAIN_GRACE sets it. A drain
	// ends as soon as the requests in flight have finished, so an idle
	// connector stops at once and the grace only matters while requests are
	// in flight.
	defaultDrainGrace = 30 * time.Second
	// stopOverhead is what a stop needs after the drain: up to 5 s for the
	// probe server's shutdown, 5 s for the telemetry exporters' flush, and
	// 5 s of margin. The pod's termination grace less this is the longest
	// drain that finishes before the kubelet kills the pod.
	stopOverhead = 15 * time.Second
	// dialTimeout bounds a tunnel's dial and TLS handshake.
	dialTimeout = 15 * time.Second
	// stableAfter is how long a tunnel must last for the redial backoff to
	// start over: one that drops sooner is still failing.
	stableAfter = 30 * time.Second
)

// Start holds the tunnels until ctx is done, then drains: no more redials,
// new pipes refused with connector_draining, open ones told to stop (a
// GOAWAY) and given up to DrainGrace for their requests in flight. The
// returned channel closes once the tunnels are closed, as soon as those
// requests have finished.
func (t *Tunnels) Start(ctx context.Context) <-chan struct{} {
	// The tunnels outlive ctx so pipes already on their way are refused
	// rather than reset.
	tunnelCtx, closeTunnels := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	for range t.Count {
		go t.hold(tunnelCtx)
	}
	go func() {
		defer close(done)
		<-ctx.Done()
		t.stopping.Store(true)
		grace, cancel := context.WithTimeout(tunnelCtx, cmp.Or(t.DrainGrace, defaultDrainGrace))
		t.Server.Drain(grace)
		cancel()
		closeTunnels()
	}()
	return done
}

// Up is how many tunnels are up.
func (t *Tunnels) Up() int { return int(t.up.Load()) }

// errNoTunnel is a connector that has not yet held a tunnel.
var errNoTunnel = errors.New("no tunnel")

// Ready is nil once the connector should take pipes: from its first tunnel
// on. Later, tunnels flapping (a controller rollout, a lossy proxy) never
// make it unready, which would restart every replica at once; that shows in
// connector.raw_tunnels_up instead.
func (t *Tunnels) Ready(context.Context) error {
	if t.up.Load() > 0 || t.everUp.Load() {
		return nil
	}
	return errNoTunnel
}

// redialBackoff spaces redials after a failed tunnel: 0.5-1 s, doubling to
// 15-30 s, uniformly jittered.
func redialBackoff() *backoff.ExponentialBackOff {
	return &backoff.ExponentialBackOff{InitialInterval: 750 * time.Millisecond,
		RandomizationFactor: 1.0 / 3, Multiplier: 2, MaxInterval: 22500 * time.Millisecond}
}

func (t *Tunnels) hold(ctx context.Context) {
	retry := redialBackoff()
	for ctx.Err() == nil && !t.stopping.Load() {
		start := time.Now()
		err := t.serveOne(ctx)
		if time.Since(start) > stableAfter {
			retry.Reset()
		}
		wait := retry.NextBackOff()
		if err == nil {
			// The edge controller asked for a replacement: not a failure, so
			// the next failure's wait starts over.
			retry.Reset()
			wait = 0
		}
		slog.InfoContext(ctx, "tunnel down; redialing", "error", err, "in", wait)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
	<-ctx.Done()
}

// dial opens one tunnel's TLS connection to Addr: direct, or through Proxy.
func (t *Tunnels) dial(ctx context.Context) (*tls.Conn, error) {
	if t.Proxy == nil {
		c, err := (&tls.Dialer{Config: t.TLS}).DialContext(ctx, "tcp", t.Addr)
		if err != nil {
			return nil, err
		}
		return c.(*tls.Conn), nil //nolint:forcetypeassert,errcheck // tls.Dialer
	}
	raw, _, err := httpconnect.Dial(ctx, t.Proxy, t.Addr, nil) //nolint:bodyclose // Dial closes it
	if err != nil {
		return nil, fmt.Errorf("through EGRESS_PROXY_URL %s: %w", t.Proxy.Redacted(), err)
	}
	c := tls.Client(raw, t.TLS)
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

// serveOne dials one tunnel and serves it. It returns nil as soon as the
// edge controller asks for a replacement, leaving the old tunnel serving
// until the edge controller closes it, or the tunnel's error when it closes.
func (t *Tunnels) serveOne(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c, err := t.dial(dctx)
	if err != nil {
		t.Server.metrics.dialed("failed")
		return err
	}
	if c.ConnectionState().NegotiatedProtocol != rawpipe.ALPN {
		// Something between here and Traversal answered without the tunnel
		// ALPN: most often a TLS-intercepting proxy.
		t.Server.metrics.dialed("no_alpn")
		_ = c.Close()
		return fmt.Errorf("%s did not accept the tunnel protocol", t.Addr)
	}
	if err := rawpipe.WritePreface(c, rawpipe.Hello{
		ConnectorID: t.ConnectorID, Roots: t.Roots, Kids: t.Kids,
	}); err != nil {
		_ = c.Close()
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	t.tracked(1)
	replaced := make(chan struct{})
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		defer t.tracked(-1)
		t.Server.ServeConn(c, func() { close(replaced) })
	}()
	t.Server.metrics.dialed("connected")
	select {
	case <-replaced:
		t.Server.metrics.dialed("replaced")
		return nil
	case <-closed:
		stop()
		return net.ErrClosed
	}
}

func (t *Tunnels) tracked(delta int64) {
	t.Server.metrics.tunnelsUp.Add(context.Background(), delta)
	if delta > 0 {
		t.everUp.Store(true)
	}
	t.up.Add(delta)
}
