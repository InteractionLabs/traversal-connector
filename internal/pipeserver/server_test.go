package pipeserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
	"github.com/InteractionLabs/traversal-connector/internal/config/configtest"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
	"github.com/InteractionLabs/traversal-connector/internal/telemetry"
)

// TestPipeRefusals: an open is refused before any TLS or dial for a bad
// capability, the probe name on another port, and while draining.
func TestPipeRefusals(t *testing.T) {
	h := newHarness(t, nil, "127.0.0.1:1")
	refusal := func(authority, token string) rawpipe.Reason {
		t.Helper()
		_, err := rawpipe.Connect(t.Context(), h.cc, "tunnel", authority,
			http.Header{rawpipe.HeaderCapability: {token}}, 5*time.Second)
		r, ok := errors.AsType[*rawpipe.Refusal](err)
		if !ok {
			t.Fatalf("%s: %v, want a refusal", authority, err)
		}
		return r.Reason
	}
	if r := refusal("db.internal:443", "bogus"); r != rawpipe.InvalidCapability {
		t.Errorf("bad capability: %s", r)
	}
	if r := refusal(rawpipe.ProbeHost+":80", h.token(rawpipe.ProbeHost, 80)); r != rawpipe.WrongDestination {
		t.Errorf("probe host on port 80: %s", r)
	}
	h.tunnels.Server.pipes.Drain()
	if r := refusal("db.internal:443", h.token("db.internal", 443)); r != rawpipe.Draining {
		t.Errorf("draining: %s", r)
	}
}

// TestDescribe: the edge controller's Describe request gets the connector's
// configuration report, as JSON, whatever the tunnel is doing.
func TestDescribe(t *testing.T) {
	h := newHarness(t, nil, "127.0.0.1:1")
	h.tunnels.Server.pipes.Drain()
	req, _ := http.NewRequest(rawpipe.DescribeMethod, "http://tunnel/", http.NoBody)
	resp, err := h.cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var report struct {
		Settings map[string]struct{ Active string } `json:"settings"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil ||
		resp.StatusCode != http.StatusOK ||
		resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("%s %s: %v", resp.Status, resp.Header.Get("Content-Type"), err)
	}
	if got := report.Settings["requestTimeout"].Active; got != "5s" {
		t.Errorf("requestTimeout is %q, want the harness's 5s", got)
	}
}

// TestDescribe_TelemetryDisabled: with telemetry disabled, a Describe request
// is refused 403, with the reason as text, and gets no report.
func TestDescribe_TelemetryDisabled(t *testing.T) {
	cfg := configtest.New(func(s *settings.Static, _ *settings.Runtime) {
		s.DisableTelemetry = true
	})
	h := newHarness(t, cfg, "127.0.0.1:1")
	req, _ := http.NewRequest(rawpipe.DescribeMethod, "http://tunnel/", http.NoBody)
	resp, err := h.cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusForbidden ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") ||
		string(body) != "telemetry is disabled\n" {
		t.Fatalf("%s %s %q: %v", resp.Status, resp.Header.Get("Content-Type"), body, err)
	}
}

// TestRestart: a restart request is answered 202, then the connector stops
// as on SIGTERM: new pipes are refused as draining while open ones finish.
// A second request is answered 202 too.
func TestRestart(t *testing.T) {
	h := newHarness(t, nil, "127.0.0.1:1")
	if _, err := h.open("db.internal:443", nil); err != nil { // holds the drain open
		t.Fatal(err)
	}
	for range 2 {
		if status := restart(t, h); status != http.StatusAccepted {
			t.Fatalf("restart: %d, want 202", status)
		}
	}
	eventuallyDraining(t, h)
	_, err := rawpipe.Connect(t.Context(), h.cc, "tunnel", "db.internal:443",
		http.Header{rawpipe.HeaderCapability: {h.token("db.internal", 443)}}, 5*time.Second)
	if r, ok := errors.AsType[*rawpipe.Refusal](err); !ok || r.Reason != rawpipe.Draining {
		t.Fatalf("a pipe after the restart: %v, want refused as draining", err)
	}
}

// TestRestartIdle: with no pipe open, the tunnels close as soon as the
// connector stops, and the 202 still reaches the edge controller first.
func TestRestartIdle(t *testing.T) {
	h := newHarness(t, nil, "127.0.0.1:1")
	if status := restart(t, h); status != http.StatusAccepted {
		t.Fatalf("restart: %d, want 202", status)
	}
	eventuallyDraining(t, h)
}

// eventuallyDraining fails t unless h's connector starts to stop soon after
// restartAfter.
func eventuallyDraining(t *testing.T, h *harness) {
	t.Helper()
	deadline := time.Now().Add(restartAfter + 5*time.Second)
	for !h.tunnels.Server.pipes.Draining() {
		if time.Now().After(deadline) {
			t.Fatal("the connector did not stop")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// restart sends a restart request on h's tunnel, and is its status.
func restart(t *testing.T, h *harness) int {
	t.Helper()
	req, _ := http.NewRequest(rawpipe.RestartMethod, "http://tunnel/", http.NoBody)
	resp, err := h.cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// logBuffer is a goroutine-safe log sink.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestPipeOpenedLog: the audit line naming a pipe's capability is logged only
// for a pipe that opens, never for one refused after its capability verified.
func TestPipeOpenedLog(t *testing.T) {
	logs := &logBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	h := newHarness(t, nil, "127.0.0.1:1")

	// Verified, then refused: the probe name on another port.
	_, err := rawpipe.Connect(t.Context(), h.cc, "tunnel", rawpipe.ProbeHost+":80",
		http.Header{rawpipe.HeaderCapability: {h.token(rawpipe.ProbeHost, 80)}}, 5*time.Second)
	if _, ok := errors.AsType[*rawpipe.Refusal](err); !ok {
		t.Fatalf("probe host on port 80: %v, want a refusal", err)
	}
	if got := logs.String(); strings.Contains(got, "jti=") {
		t.Errorf("a refused pipe's capability was logged:\n%s", got)
	}

	if _, err := h.open("db.internal:443", nil); err != nil {
		t.Fatal(err)
	}
	opened := regexp.MustCompile(`msg="pipe opened" .*jti=.*consumer_id=consumer`)
	deadline := time.Now().Add(5 * time.Second)
	for !opened.MatchString(logs.String()) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := logs.String()
	if !opened.MatchString(got) {
		t.Errorf("no pipe opened line with the capability:\n%s", got)
	}
	if n := strings.Count(got, "jti="); n != 1 {
		t.Errorf("%d capability lines for one opened pipe and one refused:\n%s", n, got)
	}
}

// TestTunnelServerLimits: the tunnel advertises the connector's pipe limit
// per tunnel (so opens past it are capacity refusals, not open timeouts),
// and pings a quiet tunnel so a dead far end is found.
func TestTunnelServerLimits(t *testing.T) {
	s := &Server{MaxPipes: 4000, Tunnels: 2}
	h := s.h2()
	if h.MaxConcurrentStreams < 2000 || h.MaxConcurrentStreams > 2100 {
		t.Errorf("MaxConcurrentStreams = %d for 4000 pipes over 2 tunnels", h.MaxConcurrentStreams)
	}
	if h.SendPingTimeout == 0 || h.PingTimeout == 0 {
		t.Error("no read-idle ping: a tunnel to a dead controller would be held forever")
	}
	if h.MaxReceiveBufferPerStream > 1<<20 {
		t.Errorf("per-stream window %d: a stalled pipe holds too much", h.MaxReceiveBufferPerStream)
	}
}

// captureCounter installs a collectable meter provider for the test; it must
// run before the instruments are created. The returned func is the count of
// the counter name with attribute key set to v.
func captureCounter(t *testing.T, name, key string) (count func(v string) int64) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(previous) })
	return func(v string) int64 {
		t.Helper()
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatal(err)
		}
		var n int64
		for _, scope := range rm.ScopeMetrics {
			for _, m := range scope.Metrics {
				sum, ok := m.Data.(metricdata.Sum[int64])
				if m.Name != name || !ok {
					continue
				}
				for _, p := range sum.DataPoints {
					if got, _ := p.Attributes.Value(attribute.Key(key)); got.AsString() == v {
						n += p.Value
					}
				}
			}
		}
		return n
	}
}

// TestAcceptFailedCounted: a pipe admitted but whose stream cannot be
// accepted (here a ResponseRecorder, which cannot run full duplex) is counted
// as accept_failed, and frees its slot.
func TestAcceptFailedCounted(t *testing.T) {
	opens := captureCounter(t, telemetry.MetricRawPipeOpenTotal, "outcome")
	h := newHarness(t, nil, "127.0.0.1:1")
	s := &Server{ConnectorID: connector, Verifier: h.tunnels.Server.Verifier, MaxPipes: 1,
		metrics: testMetrics(t)}
	req := httptest.NewRequest(http.MethodConnect, "https://db.internal:443", http.NoBody)
	req.Host = "db.internal:443"
	req.Header.Set(rawpipe.HeaderCapability, h.token("db.internal", 443))
	s.serve(httptest.NewRecorder(), req)
	if got := opens("accept_failed"); got != 1 {
		t.Errorf("accept_failed opens = %d, want 1", got)
	}
	if got := opens("opened"); got != 0 {
		t.Errorf("opened opens = %d, want 0", got)
	}
	if !s.pipes.Add(s.MaxPipes) {
		t.Error("the failed pipe still holds its slot")
	}
	s.pipes.Done()
}
