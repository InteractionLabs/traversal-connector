package pipeserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
	"github.com/InteractionLabs/traversal-connector/internal/telemetry"
)

// drainFixture is a pipe server in front of a destination whose handler the
// test controls, and an HTTP/2 client that counts the pipes it opens.
type drainFixture struct {
	*harness
	// started gets a value as each request reaches the destination; release
	// lets the requests that wait on it finish.
	started chan struct{}
	release chan struct{}
	once    sync.Once
	opened  atomic.Int32
	rt      http.RoundTripper
}

const drainAuthority = "api.internal:80"

func newDrainFixture(t *testing.T) *drainFixture {
	t.Helper()
	f := &drainFixture{started: make(chan struct{}, 16), release: make(chan struct{})}
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			f.started <- struct{}{}
			select {
			case <-f.release:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = io.WriteString(w, "done")
	}))
	t.Cleanup(dest.Close)
	// Release before the destination closes, whichever way the test ends.
	t.Cleanup(f.finish)
	f.harness = newHarness(t, nil, nil, dest.Listener.Addr().String())
	tr := f.h2(drainAuthority)
	for _, dial := range []*func(context.Context, string, string) (net.Conn, error){
		&tr.DialContext, &tr.DialTLSContext,
	} {
		inner := *dial
		*dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			f.opened.Add(1)
			return inner(ctx, network, addr)
		}
	}
	f.rt = upstreamScheme{tr}
	t.Cleanup(tr.CloseIdleConnections)
	return f
}

// finish lets the slow requests complete.
func (f *drainFixture) finish() { f.once.Do(func() { close(f.release) }) }

// get sends a GET for path through the client and returns its body.
func (f *drainFixture) get(path string) (string, error) {
	req, err := http.NewRequestWithContext(f.t.Context(), http.MethodGet,
		"http://api.internal"+path, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := f.rt.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

// drain runs Server.Drain with grace and returns a channel that gets how long
// it took.
func (f *drainFixture) drain(grace time.Duration) <-chan time.Duration {
	took := make(chan time.Duration, 1)
	start := time.Now() // before the grace starts, so took is never short of it
	ctx, cancel := context.WithTimeout(f.t.Context(), grace)
	f.t.Cleanup(cancel)
	go func() {
		f.tunnels.Server.Drain(ctx)
		took <- time.Since(start)
	}()
	return took
}

func awaitTook(t *testing.T, took <-chan time.Duration, within time.Duration) time.Duration {
	t.Helper()
	select {
	case d := <-took:
		return d
	case <-time.After(within):
		t.Fatalf("Drain did not return within %v", within)
		return 0
	}
}

func (f *drainFixture) awaitStarted() {
	f.t.Helper()
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		f.t.Fatal("request never reached the destination")
	}
}

// TestDrainIdlePipe: a pipe the Integration Proxy keeps pooled, with no
// request on it, does not hold the drain for its idle timeout or the grace.
func TestDrainIdlePipe(t *testing.T) {
	f := newDrainFixture(t)
	if body, err := f.get("/"); err != nil || body != "done" {
		t.Fatalf("first request: %q, %v", body, err)
	}
	if got := f.tunnels.Server.pipes.InFlight(); got != 1 {
		t.Fatalf("%d pipes open, want 1 pooled", got)
	}
	const grace = 10 * time.Second
	if took := awaitTook(t, f.drain(grace), grace/2); took > time.Second {
		t.Errorf("Drain took %v with only an idle pipe open", took)
	}
	if got := f.tunnels.Server.pipes.InFlight(); got != 0 {
		t.Errorf("%d pipes still open after Drain", got)
	}
}

// TestDrainWaitsForRequest: a request in flight when the drain starts
// finishes, and the drain returns once it has, well before the grace.
func TestDrainWaitsForRequest(t *testing.T) {
	f := newDrainFixture(t)
	type result struct {
		body string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		body, err := f.get("/slow")
		got <- result{body, err}
	}()
	f.awaitStarted()

	const grace = 10 * time.Second
	took := f.drain(grace)
	select {
	case d := <-took:
		t.Fatalf("Drain returned after %v with a request in flight", d)
	case <-time.After(200 * time.Millisecond):
	}
	f.finish()
	if d := awaitTook(t, took, grace/2); d > time.Second+200*time.Millisecond {
		t.Errorf("Drain took %v after the request finished", d)
	}
	select {
	case r := <-got:
		if r.err != nil || r.body != "done" {
			t.Errorf("request in flight at the drain: %q, %v", r.body, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("request never finished")
	}
}

// TestDrainSendsGoAway: once the drain starts, the client of a pipe gets a
// GOAWAY and puts nothing more on it. Its next request needs a new pipe,
// which the draining connector refuses, so the Integration Proxy moves to
// another replica.
func TestDrainSendsGoAway(t *testing.T) {
	f := newDrainFixture(t)
	got := make(chan error, 1)
	go func() {
		_, err := f.get("/slow")
		got <- err
	}()
	f.awaitStarted()
	if n := f.opened.Load(); n != 1 {
		t.Fatalf("%d pipes opened, want 1", n)
	}

	took := f.drain(10 * time.Second)
	// The pipe is still busy, so the client's only sign of the drain is the
	// GOAWAY: its next request is not sent on the busy pipe but dials, and
	// the dial is refused.
	deadline := time.Now().Add(5 * time.Second)
	var err error
	for time.Now().Before(deadline) {
		_, err = f.get("/")
		if f.opened.Load() > 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := f.opened.Load(); n != 2 {
		t.Fatalf("%d pipes opened after the drain began, want a second dialed (err %v)", n, err)
	}
	if refusal, ok := errors.AsType[*rawpipe.Refusal](err); !ok ||
		refusal.Reason != rawpipe.Draining {
		t.Errorf("request after GOAWAY: %v, want a %s refusal", err, rawpipe.Draining)
	}

	f.finish()
	if err := <-got; err != nil {
		t.Errorf("request in flight at the drain: %v", err)
	}
	awaitTook(t, took, 5*time.Second)
}

// TestDrainCutsRequestAtGrace: a request still running when the grace ends is
// cut, and the warning says how many requests and pipes the drain ended.
func TestDrainCutsRequestAtGrace(t *testing.T) {
	logs := &logBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	f := newDrainFixture(t)
	got := make(chan error, 1)
	go func() {
		_, err := f.get("/slow")
		got <- err
	}()
	f.awaitStarted()

	const grace = 300 * time.Millisecond
	if took := awaitTook(t, f.drain(grace), 5*time.Second); took < grace {
		t.Errorf("Drain returned after %v, before the %v grace", took, grace)
	}
	select {
	case err := <-got:
		if err == nil {
			t.Error("request that outlived the grace succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("request still running 5 s after the grace")
	}
	out := logs.String()
	for _, want := range []string{"drain timed out", "requests=1", "pipes=1"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "drain complete") {
		t.Errorf("a drain that cut a request logged completion:\n%s", out)
	}
}

// TestDrainCompleteLog: a drain that waited on nothing but idle pipes logs
// that it completed, and not the timeout warning.
func TestDrainCompleteLog(t *testing.T) {
	logs := &logBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	f := newDrainFixture(t)
	if _, err := f.get("/"); err != nil {
		t.Fatal(err)
	}
	awaitTook(t, f.drain(5*time.Second), 4*time.Second)
	out := logs.String()
	if !strings.Contains(out, `msg="drain complete"`) || !strings.Contains(out, "elapsed=") {
		t.Errorf("no completion line:\n%s", out)
	}
	if strings.Contains(out, "drain timed out") {
		t.Errorf("timeout warning on a clean drain:\n%s", out)
	}
}

// drainHistogram is the sample count of the drain duration histogram with
// outcome o, from reader.
func drainHistogram(t *testing.T, reader *sdkmetric.ManualReader, o string) uint64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var n uint64
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			h, ok := m.Data.(metricdata.Histogram[float64])
			if m.Name != telemetry.MetricDrainDuration || !ok {
				continue
			}
			for _, p := range h.DataPoints {
				if got, _ := p.Attributes.Value("outcome"); got.AsString() == o {
					n += p.Count
				}
			}
		}
	}
	return n
}

// TestDrainMetrics: a drain that completes is recorded as complete and cuts
// nothing; one that outlives its grace is recorded as timeout and counts the
// requests it cut.
func TestDrainMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(previous) })
	cut := func() int64 {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatal(err)
		}
		var n int64
		for _, scope := range rm.ScopeMetrics {
			for _, m := range scope.Metrics {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok &&
					m.Name == telemetry.MetricDrainRequestsCutTotal {
					for _, p := range sum.DataPoints {
						n += p.Value
					}
				}
			}
		}
		return n
	}

	idle := newDrainFixture(t)
	awaitTook(t, idle.drain(5*time.Second), 4*time.Second)
	if got := drainHistogram(t, reader, "complete"); got != 1 {
		t.Errorf("complete drains = %d, want 1", got)
	}
	if got := cut(); got != 0 {
		t.Errorf("requests cut by a complete drain = %d", got)
	}

	busy := newDrainFixture(t)
	go func() { _, _ = busy.get("/slow") }()
	busy.awaitStarted()
	awaitTook(t, busy.drain(200*time.Millisecond), 5*time.Second)
	if got := drainHistogram(t, reader, "timeout"); got != 1 {
		t.Errorf("timed out drains = %d, want 1", got)
	}
	if got := cut(); got != 1 {
		t.Errorf("requests cut = %d, want 1", got)
	}
}
