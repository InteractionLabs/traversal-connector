package overrides

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
	"github.com/InteractionLabs/traversal-connector/internal/telemetry"
)

// instrumentationName names the meter of the config metrics, as package
// config names its own, so all of them keep one instrumentation scope.
const instrumentationName = "traversal-connector/config"

const (
	// maxOverridesBytes bounds an overrides file.
	maxOverridesBytes = 1 << 20
	// fetchTimeout bounds one fetch of the overrides file.
	fetchTimeout = 15 * time.Second
	// noOverridesHeader marks a 404 as the gateway's answer for a connector
	// with no overrides file, set to "none". Any other 404, such as one from a
	// gateway without the overrides route, is a failed fetch.
	noOverridesHeader = "X-Traversal-Config-Overrides"
)

// errMalformed is an overrides file the connector cannot read.
var errMalformed = errors.New("malformed overrides file")

// Fetcher gets this connector's overrides file from the edge gateway.
// Only one goroutine may use it at a time.
type Fetcher struct {
	client *http.Client
	url    string
	// etag is the last file read's, so an unchanged file is not sent again;
	// none is whether the last answer was that there is no file. Each is
	// what makes the next answer unchanged.
	etag string
	none bool
	// refreshes counts fetches by outcome; lastSuccess is when one last
	// succeeded, in Unix nanoseconds, for the staleness gauge.
	refreshes   metric.Int64Counter
	lastSuccess atomic.Int64
}

// NewFetcher fetches over the controller connection's mTLS, proxy and
// routing, all locked settings, so no override can change where overrides
// come from. It never follows a redirect, which would carry the client
// certificate elsewhere.
func NewFetcher(s settings.Static) (*Fetcher, error) {
	transport, err := newTransport(s)
	if err != nil {
		return nil, err
	}
	u, err := overridesURL(s)
	if err != nil {
		return nil, err
	}
	f := &Fetcher{
		client: &http.Client{
			Transport: transport,
			Timeout:   fetchTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		url: u,
	}
	meter := otel.Meter(instrumentationName)
	if f.refreshes, err = meter.Int64Counter(telemetry.MetricConfigRefreshTotal); err != nil {
		return nil, fmt.Errorf("config refresh metric: %w", err)
	}
	_, err = meter.Float64ObservableGauge(telemetry.MetricConfigStaleness,
		metric.WithUnit("s"),
		metric.WithFloat64Callback(func(_ context.Context, o metric.Float64Observer) error {
			if last := f.LastSuccess(); !last.IsZero() {
				o.Observe(time.Since(last).Seconds())
			}
			return nil
		}))
	if err != nil {
		return nil, fmt.Errorf("config staleness metric: %w", err)
	}
	return f, nil
}

// LastSuccess is when a fetch last succeeded: a 200, a 304, or the gateway's
// marked 404. It is zero before one has.
func (f *Fetcher) LastSuccess() time.Time {
	if last := f.lastSuccess.Load(); last != 0 {
		return time.Unix(0, last)
	}
	return time.Time{}
}

// overridesURL is the controller's origin with the gateway's fixed path for
// this connector. The gateway takes the organization from the client
// certificate, never from the URL.
func overridesURL(s settings.Static) (string, error) {
	controller, err := url.Parse(s.TraversalControllerURL)
	if err != nil || controller.Hostname() == "" {
		return "", errors.New("invalid controller URL")
	}
	return (&url.URL{
		Scheme: controller.Scheme,
		Host:   controller.Host,
		Path:   "/v1/config-overrides/" + s.ConnectorID,
	}).String(), nil
}

// Fetch is the overrides file, and whether it changed since the last fetch.
// A file the connector cannot read is errMalformed.
func (f *Fetcher) Fetch(ctx context.Context) (o File, changed bool, err error) {
	outcome := outcomeError
	defer func() {
		f.refreshes.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome)))
		if err == nil {
			f.lastSuccess.Store(time.Now().UnixNano())
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return File{}, false, errors.New("invalid overrides request")
	}
	if f.etag != "" {
		req.Header.Set("If-None-Match", f.etag)
	}
	// overridesURL derives this URL from the validated controller origin
	// alone, and redirects are never followed.
	// #nosec G704 -- Same-origin endpoint; redirects are disabled.
	resp, err := f.client.Do(req)
	if err != nil {
		return File{}, false, telemetry.SanitizeError(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && f.etag != "":
		outcome = outcomeUnchanged
		return File{}, false, nil
	case resp.StatusCode == http.StatusNotFound && resp.Header.Get(noOverridesHeader) == "none":
		outcome = outcomeNone
		changed = !f.none
		f.etag, f.none = "", true
		return File{}, changed, nil
	case resp.StatusCode == http.StatusOK:
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxOverridesBytes+1))
		if err != nil {
			return File{}, false, errors.New("could not read the response")
		}
		outcome = outcomeMalformed
		if len(data) > maxOverridesBytes {
			return File{}, false,
				fmt.Errorf("%w: larger than %d bytes", errMalformed, maxOverridesBytes)
		}
		if o, err = parse(data); err != nil {
			return File{}, false, fmt.Errorf("%w: %w", errMalformed, err)
		}
		// Only a file read whole is remembered, so a malformed one is
		// fetched, and refused, again at every refresh.
		outcome = outcomeUpdated
		f.etag, f.none = resp.Header.Get("ETag"), false
		return o, true, nil
	case resp.StatusCode == http.StatusNotFound:
		return File{}, false, errors.New(
			"HTTP 404 without the gateway's no-overrides marker: " +
				"the edge gateway may not serve config overrides yet")
	default:
		return File{}, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
}

// The refresh metric's outcomes.
const (
	outcomeUpdated   = "updated"
	outcomeUnchanged = "unchanged"
	outcomeNone      = "none"
	outcomeMalformed = "malformed"
	outcomeError     = "error"
)
