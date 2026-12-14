// Package pipeserver is the connector's pipe side. It holds tunnels to
// Traversal's edge controller (tunnels.go) and serves each pipe the edge
// controller opens on them: verify the capability, then speak TLS with the
// Integration Proxy (server.go) and forward the HTTP inside it to the
// capability's destination (forward.go).
package pipeserver

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/InteractionLabs/traversal-connector/connector-lib/capability"
	"github.com/InteractionLabs/traversal-connector/connector-lib/drain"
	"github.com/InteractionLabs/traversal-connector/connector-lib/halfconn"
	"github.com/InteractionLabs/traversal-connector/connector-lib/httpserve"
	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
	"github.com/InteractionLabs/traversal-connector/internal/upstream"
)

const (
	// streamWindow carries one pipe at full speed at WAN latency and bounds
	// what a pipe whose destination stops reading can hold.
	streamWindow = 512 << 10
	// pingAfter and pingTimeout find a tunnel whose far end is gone without
	// a FIN (a lost controller node behind a gateway that keeps the socket):
	// the connector then redials instead of holding a tunnel to nowhere.
	pingAfter   = 45 * time.Second
	pingTimeout = 15 * time.Second
	// prefaceTimeout bounds the wait for the edge controller's HTTP/2 preface
	// on a new tunnel; net/http clears the deadline once HTTP/2 starts.
	prefaceTimeout = 15 * time.Second
	// handshakeTimeout bounds a pipe's TLS handshake, which holds a pipe slot.
	handshakeTimeout = 10 * time.Second
	// restartAfter is how long a restart waits once answered, so the answer
	// reaches the edge controller before the tunnels close: with no pipe
	// to drain, they close at once.
	restartAfter = time.Second
)

// h2 is the tunnel's HTTP/2 configuration. Its stream limit is the
// connector's pipe limit per tunnel, so a pipe over it is refused as capacity
// rather than queued into open_timeout.
func (s *Server) h2() *http.HTTP2Config {
	tunnels := max(1, s.Tunnels)
	perTunnel := max(1, (s.MaxPipes+tunnels-1)/tunnels)
	return &http.HTTP2Config{
		// Headroom for the edge controller's requests and refusals.
		MaxConcurrentStreams:          min(perTunnel+16, 1<<20),
		MaxReceiveBufferPerStream:     streamWindow,
		MaxReceiveBufferPerConnection: min(perTunnel*streamWindow, 1<<30),
		MaxReadFrameSize:              256 << 10,
		SendPingTimeout:               pingAfter,
		PingTimeout:                   pingTimeout,
	}
}

// Server serves pipes on tunnels.
type Server struct {
	ConnectorID string
	Verifier    *capability.Verifier
	// Certificate is the tunnel certificate; each pipe's TLS presents it.
	Certificate tls.Certificate
	Upstream    *upstream.Client
	// Ready answers requests to rawpipe.ProbeAuthority.
	Ready http.Handler
	// MaxPipes caps the pipes open at once; zero is no cap.
	MaxPipes int
	// Tunnels is how many tunnels share MaxPipes; 0 means 1.
	Tunnels int
	// Runtime is the current live settings. Each pipe reads them once, as
	// it starts, for its lifetime, idle timeout and HTTP/2 limits.
	Runtime func() *settings.Runtime
	// Describe is the connector's configuration report, the JSON answer to
	// a rawpipe.DescribeMethod request (config.Config.Describe). It is nil
	// with telemetry disabled, and the request is then answered 403.
	Describe func() []byte
	// Restart stops the connector as SIGTERM does, for a
	// rawpipe.RestartMethod request.
	Restart func()
	metrics *metrics

	pipes drain.Tracker
	// requests counts the requests being forwarded now, on all pipes: what a
	// drain that runs out of grace cuts.
	requests atomic.Int64

	// mu guards live and drainCtx.
	mu sync.Mutex
	// live is the pipes whose HTTP server is running.
	live map[*pipeServer]struct{}
	// drainCtx is Drain's context once it has begun, else nil.
	drainCtx context.Context
}

// pipeServer is one pipe's inner HTTP server, which Drain shuts down.
type pipeServer struct {
	srv *http.Server
	// serving is set, under Server.mu, once srv has been handed its
	// connection.
	serving bool
	// Shutdown runs at most twice, at stage 0 and stage 1: begun[i] is set
	// before it starts and done[i] closes when it returns.
	begun [2]atomic.Bool
	done  [2]chan struct{}
}

// Shutdown stages. net/http tracks a connection just after it hands it to
// ConnContext, so a Shutdown that starts at stageOpen can race ahead of it,
// find nothing to send a GOAWAY on, and return. The pipe's first request is
// then certain to be tracked, and stageRequest repeats the Shutdown.
const (
	stageOpen = iota
	stageRequest
)

// shutdown starts srv's graceful shutdown at stage, once: GOAWAY on HTTP/2
// and Connection: close on HTTP/1.1, so the Integration Proxy opens its next
// request on a new pipe (which a draining connector refuses as
// connector_draining, so it tries another replica). Idle connections close
// at once, and busy ones when their requests finish or ctx is done.
func (p *pipeServer) shutdown(ctx context.Context, stage int) {
	if !p.begun[stage].CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer close(p.done[stage])
		_ = p.srv.Shutdown(ctx)
	}()
}

// wait returns once every shutdown that has begun is done. httpserve.ServeConn
// returns when Shutdown has closed its listener and its handlers have
// returned, which can be before the last response is flushed or the
// connection is closed. Waiting here keeps the pipe open until Shutdown has
// seen its connection idle, so a response is never cut by the pipe's end.
func (p *pipeServer) wait() {
	for i := range p.begun {
		if p.begun[i].Load() {
			<-p.done[i]
		}
	}
}

func (s *Server) track(srv *http.Server) *pipeServer {
	p := &pipeServer{srv: srv, done: [2]chan struct{}{make(chan struct{}), make(chan struct{})}}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		s.live = make(map[*pipeServer]struct{})
	}
	s.live[p] = struct{}{}
	return p
}

func (s *Server) untrack(p *pipeServer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.live, p)
}

// accepted runs when p's server has been handed its connection. Either Drain
// sees p serving and shuts it down, or p sees the drain here and shuts itself
// down: a pipe that registers after Drain began is shut down at once. A server
// shut down before it has its connection would never serve it.
func (s *Server) accepted(p *pipeServer) {
	s.mu.Lock()
	p.serving = true
	ctx := s.drainCtx
	s.mu.Unlock()
	if ctx != nil {
		p.shutdown(ctx, stageOpen)
	}
}

// requested runs as p's handler starts a request: the repeat of a shutdown
// that may have come before net/http tracked the connection.
func (s *Server) requested(p *pipeServer) {
	s.mu.Lock()
	ctx := s.drainCtx
	s.mu.Unlock()
	if ctx != nil {
		p.shutdown(ctx, stageRequest)
	}
}

// ServeConn serves pipes on one tunnel, and the edge controller's requests
// on it, until it closes. drained runs once if the edge controller asks for
// a replacement tunnel. The tunnel is HTTP/2 with prior knowledge inside TLS
// whose ALPN is rawpipe.ALPN, not h2; net/http would serve a *tls.Conn by its
// ALPN, so it gets nc without its TLS state.
func (s *Server) ServeConn(nc net.Conn, drained func()) {
	var once sync.Once
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	_ = httpserve.ServeConn(&http.Server{
		Protocols:         protocols,
		HTTP2:             s.h2(),
		ReadHeaderTimeout: prefaceTimeout,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case rawpipe.DrainMethod:
				once.Do(drained)
			case rawpipe.DescribeMethod:
				if s.Describe == nil {
					http.Error(w, "telemetry is disabled", http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(s.Describe())
			case rawpipe.RestartMethod:
				slog.Info("restart requested by Traversal; stopping as on SIGTERM",
					"in", restartAfter)
				w.WriteHeader(http.StatusAccepted)
				time.AfterFunc(restartAfter, s.Restart)
			default:
				s.serve(w, r)
			}
		}),
	}, struct{ net.Conn }{nc})
}

// Drain refuses new pipes with connector_draining, shuts down each open
// pipe's HTTP server, and waits until ctx is done for the requests in flight
// to finish. A pipe is pooled and idle for most of its life, so it is the
// requests, not the pipes, that Drain waits for: an idle pipe closes at once,
// a busy one when its last request is done, and an idle connector returns
// immediately. Its clients get a GOAWAY, so they send nothing more on the
// pipe. A request still running when ctx is done is cut with its pipe.
//
// Tunnels stay up, so a pipe already on its way gets a connector_draining
// refusal, a reason, rather than a reset. An upgraded or hijacked connection
// (a WebSocket) is not waited for by Shutdown: it runs until ctx is done.
func (s *Server) Drain(ctx context.Context) {
	start := time.Now()
	s.pipes.Drain()
	s.mu.Lock()
	s.drainCtx = ctx
	var open []*pipeServer
	for p := range s.live {
		if p.serving {
			open = append(open, p)
		}
	}
	s.mu.Unlock()
	for _, p := range open {
		p.shutdown(ctx, stageOpen)
	}
	if err := s.pipes.Wait(ctx); err != nil {
		requests := s.requests.Load()
		s.metrics.drained(time.Since(start), true, requests)
		slog.Warn("drain timed out; ending open pipes", "error", err,
			"pipes", s.pipes.InFlight(), "requests", requests)
		// Shutdown leaves its connections open when ctx is done: end them.
		s.mu.Lock()
		for p := range s.live {
			_ = p.srv.Close()
		}
		s.mu.Unlock()
		return
	}
	elapsed := time.Since(start)
	s.metrics.drained(elapsed, false, 0)
	slog.Info("drain complete", "elapsed", elapsed)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	log := slog.With("target", r.Host)
	target, claims, err := s.open(r)
	if err != nil {
		reason := rawpipe.ReasonOf(err, rawpipe.ProtocolError)
		s.metrics.opened(reason)
		log.Info("pipe refused", "reason", reason, "error", err)
		rawpipe.Refuse(w, reason, string(reason))
		return
	}
	defer s.pipes.Done()
	stream, err := rawpipe.Accept(w, r)
	if err != nil {
		s.metrics.acceptFailed()
		log.Info("pipe", "outcome", "accept_failed", "error", err)
		return
	}
	// The audit line: logged only for a pipe admitted and accepted, so a pipe
	// refused after its capability verified is never taken for one that ran.
	log.Info("pipe opened", "jti", claims.JTI, "organization_id", claims.OrganizationID,
		"integration_id", claims.IntegrationID, "consumer_id", claims.ConsumerID,
		"session_id", claims.SessionID)
	s.metrics.opened("")
	s.metrics.pipes.Add(context.Background(), 1)
	start := time.Now()
	conn := halfconn.NewStreamConn(stream)
	proto, outcome := s.servePipe(r.Context(), conn, target)
	_ = conn.Close()
	sent, received := conn.Wait()
	s.metrics.pipes.Add(context.Background(), -1)
	s.metrics.ended(sent, received, outcome)
	log.Info("pipe", "protocol", proto, "outcome", outcome, "bytes_sent", sent,
		"bytes_received", received, "duration_ms", time.Since(start).Milliseconds())
	stream.Finish()
}

// open checks and admits the pipe, and returns its destination and its
// verified capability.
func (s *Server) open(r *http.Request) (*url.URL, *capability.Claims, error) {
	host, port, ok := capability.SplitAuthority(r.Host)
	switch {
	case s.pipes.Draining():
		return nil, nil, rawpipe.Errorf(rawpipe.Draining, "draining")
	case r.Method != http.MethodConnect || !ok:
		return nil, nil, rawpipe.Errorf(rawpipe.ProtocolError,
			"expected CONNECT to a canonical host:port")
	}
	claims, err := s.Verifier.Verify(r.Header.Get(rawpipe.HeaderCapability), s.ConnectorID,
		host, port)
	if err != nil {
		return nil, nil, err
	}
	authority := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if host == rawpipe.ProbeHost && authority != rawpipe.ProbeAuthority {
		// Never dialed: a customer resolver might answer for the name.
		return nil, nil, rawpipe.Errorf(rawpipe.WrongDestination, "probes are on port 443")
	}
	if !s.pipes.Add(s.MaxPipes) {
		return nil, nil, rawpipe.Errorf(rawpipe.Capacity, "pipe cap reached")
	}
	return &url.URL{Host: authority}, claims, nil
}

// servePipe runs the pipe's TLS and serves the protocol it negotiated until
// the Integration Proxy closes it, it idles out, or it reaches its maximum
// lifetime.
func (s *Server) servePipe(ctx context.Context, conn net.Conn, target *url.URL,
) (string, halfconn.Outcome) {
	rt := s.Runtime()
	if rt.PipeMaxLifetime > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, rt.PipeMaxLifetime)
		defer cancel()
	}
	tc := tls.Server(conn, rawpipe.PipeServerTLS(s.Certificate))
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		slog.Info("pipe TLS failed", "error", err)
		return "", halfconn.CallerAborted
	}
	// The server does not end its connection when its context does.
	defer context.AfterFunc(ctx, func() { _ = tc.Close() })()
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	var pipe *pipeServer // set before the server runs
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.requests.Add(1)
			defer s.requests.Add(-1)
			s.requested(pipe)
			s.forward(w, r, target)
		}),
		Protocols: protocols,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          min(rt.PipeMaxStreams, 1<<20),
			MaxReceiveBufferPerStream:     min(rt.PipeStreamWindowKB<<10, 1<<30),
			MaxReceiveBufferPerConnection: min(rt.PipeConnectionWindowKB<<10, 1<<30),
		},
		ReadHeaderTimeout: handshakeTimeout,
		IdleTimeout:       rt.PipeIdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			s.accepted(pipe)
			return ctx
		},
	}
	pipe = s.track(srv)
	defer s.untrack(pipe)
	_ = httpserve.ServeConn(srv, tc)
	pipe.wait()
	proto := tc.ConnectionState().NegotiatedProtocol
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return proto, halfconn.Limit
	}
	return proto, halfconn.Completed
}
