package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"

	"github.com/InteractionLabs/traversal-connector/connector-lib/logging"
	"github.com/InteractionLabs/traversal-connector/connector-lib/telemetry"
	"github.com/InteractionLabs/traversal-connector/internal/client"
	"github.com/InteractionLabs/traversal-connector/internal/config"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
	"github.com/InteractionLabs/traversal-connector/internal/pipeserver"
	"github.com/InteractionLabs/traversal-connector/internal/router"
	"github.com/InteractionLabs/traversal-connector/internal/version"
)

const (
	shutdownContextTimeout = 5 * time.Second
	readHeaderTimeout      = 5 * time.Second
)

func main() {
	signals, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt, syscall.SIGTERM, syscall.SIGHUP,
	)
	defer stop()
	ctx, restart := context.WithCancel(signals)
	defer restart()

	// Load keeps the live settings current until ctx is done.
	cfg, loadErr := config.Load(ctx)
	if loadErr != nil {
		slog.Error("failed to load config", "error", loadErr)
		os.Exit(1)
	}
	// Reuse the control-plane mTLS credentials for the OTLP exporters. Nil when
	// no client cert/key is configured, leaving exporters on their default
	// transport.
	otlpTLS, tlsErr := settings.BuildClientTLSConfig(cfg.Static)
	if tlsErr != nil {
		slog.Error("failed to build OTLP mTLS config", "error", tlsErr)
		os.Exit(1)
	}
	flush, err := setupTelemetry(cfg.Static, otlpTLS)
	if err != nil {
		slog.Error("failed to initialize telemetry", "error", err)
		flush() // os.Exit runs no defers
		os.Exit(1)
	}
	defer flush()
	setMemoryLimit(cfg.Static)
	// Emitted here rather than where the opt-out is read, so the one line saying
	// this deployment is unobservable lands on the same stream, in the same
	// format, as everything an operator reads after it.
	if cfg.Static.DisableTelemetry {
		slog.Warn(
			"telemetry export disabled by TRAVERSAL_DISABLE_TELEMETRY; " +
				"Traversal cannot diagnose issues in this deployment",
		)
	}
	if len(cfg.Static.LegacyTLSEnvVars) > 0 {
		slog.Warn(
			"controller mTLS material is read from legacy environment variables, "+
				"which expose the private key in the process environment; "+
				"mount it as files and set TLS_DIR instead",
			"variables", cfg.Static.LegacyTLSEnvVars,
		)
	}

	// Probes answer with the tunnels' readiness, so the handler reads them
	// once New has returned.
	var tunnels *pipeserver.Tunnels
	tunnels, err = pipeserver.New(cfg,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			router.Readiness(tunnels).ServeHTTP(w, r)
		}), restart)
	if err != nil {
		slog.ErrorContext(ctx, "tunnels cannot start", "error", err)
		os.Exit(1)
	}
	done := tunnels.Start(ctx)

	slog.InfoContext(ctx, "traversal connector service starting",
		"version", version.Version,
		"commit", version.Commit,
		"chart_version", cfg.Static.ChartVersion,
		"controller_logical_url", config.WithoutCredentials(cfg.Static.TraversalControllerURL),
		"controller_logical_authority", logicalAuthority(cfg.Static.TraversalControllerURL),
		"controller_effective_address", effectiveAddress(
			cfg.Static.TraversalControllerConnectTo, cfg.Static.TraversalControllerURL,
		),
		"tunnels", tunnels.Count,
		"env", cfg.Static.EnvName)

	if err = client.CheckConnectivity(cfg.Static); err != nil {
		slog.Error("connectivity test failed", "error", err)
	}

	defer serveProbes(cfg.Static, tunnels)()
	<-done
	slog.InfoContext(ctx, "traversal connector service shutting down")
}

// setupTelemetry starts log, metric and trace export over otlpTLS, and
// returns what flushes them at exit. Local runs log text; others log JSON to
// stdout, and to OTLP when its endpoint is set.
func setupTelemetry(cfg settings.Static, otlpTLS *tls.Config) (flush func(), err error) {
	var localLogs slog.Handler
	if cfg.EnvLevel.IsDev() {
		localLogs = logging.NewTextHandler(os.Stdout)
	}
	flushTelemetry, err := telemetry.Setup(context.Background(), telemetry.Config{
		ServiceName:     cfg.OTELServiceName,
		Env:             cfg.EnvName,
		Protocol:        cfg.OTLPProtocol,
		LogsEndpoint:    cfg.OTLPLogsEndpoint,
		MetricsEndpoint: cfg.OTLPMetricsEndpoint,
		TracesEndpoint:  cfg.OTLPTracesEndpoint,
		TLS:             otlpTLS,
		// EGRESS_PROXY_URL, the exporters' forward proxy: used only when
		// mTLS is configured and the endpoint is TLS.
		EgressProxy: parseOTLPEgressProxyURL(cfg.EgressProxyURL),
		ConnectTo:   cfg.OTLPConnectTo,
		Fallback:    localLogs,
		Attributes:  versionAttributes(cfg),
	})
	return func() { flushTelemetry(shutdownContextTimeout) }, err
}

// versionAttributes are the connector's release and, when the chart set it,
// the chart's version, for every signal and log line.
func versionAttributes(cfg settings.Static) []attribute.KeyValue {
	attrs := []attribute.KeyValue{semconv.ServiceVersionKey.String(version.Version)}
	if cfg.ChartVersion != "" {
		attrs = append(attrs, telemetry.ChartVersionKey.String(cfg.ChartVersion))
	}
	return attrs
}

// serveProbes serves /healthz and /readyz on HTTP_PORT, and returns what
// shuts the server down.
func serveProbes(cfg settings.Static, tunnels router.Tunnels) (shutdown func()) {
	srv := &http.Server{
		Addr:              ":" + cfg.HTTPPort,
		Handler:           router.NewRouter(cfg, tunnels),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	go func() {
		slog.Info("HTTP server starting", "port", cfg.HTTPPort)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("HTTP server error", "error", err)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownContextTimeout)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			slog.Error("failed to shutdown HTTP server", "error", err)
		}
	}
}

func effectiveAddress(connectTo, logicalURL string) string {
	if connectTo != "" {
		return connectTo
	}
	return logicalAuthority(logicalURL)
}

func logicalAuthority(logicalURL string) string {
	parsed, err := url.Parse(logicalURL)
	if err != nil {
		return ""
	}
	return parsed.Host
}

// parseOTLPEgressProxyURL parses cfg.EgressProxyURL for use by the OTLP
// exporters. An invalid value is logged and ignored — the exporters then
// dial directly. An empty input (proxy not configured) returns nil.
func parseOTLPEgressProxyURL(raw string) *url.URL {
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		slog.Error("invalid EGRESS_PROXY_URL for OTLP, exporters will dial direct")
		return nil
	}
	return parsed
}
