package telemetry

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"google.golang.org/grpc"
)

const (
	// OTLPProtocolGRPC selects the gRPC OTLP exporter.
	OTLPProtocolGRPC = "grpc"
	// OTLPProtocolHTTPProtobuf selects the gRPC OTLP exporter
	// (same transport as "grpc").
	OTLPProtocolHTTPProtobuf = "http/protobuf"
	// OTLPProtocolHTTPJSON selects the HTTP/JSON OTLP exporter.
	OTLPProtocolHTTPJSON = "http/json"
)

// ChartVersionKey is the resource attribute for the version of the Helm
// chart that deployed the service. OpenTelemetry has no convention for it.
const ChartVersionKey = attribute.Key("helm.chart.version")

// IsGRPCProtocol returns true when the OTLP protocol value indicates
// that the gRPC exporter should be used ("grpc" or "http/protobuf").
// When false (including empty / "http/json"), the HTTP exporter is used.
func IsGRPCProtocol(protocol string) bool {
	return protocol == OTLPProtocolGRPC ||
		protocol == OTLPProtocolHTTPProtobuf
}

// OTLPEndpoint holds the parsed components of an OTLP endpoint URL
// that HTTP exporters need (host, path, TLS flag).
type OTLPEndpoint struct {
	// Host is the host or host:port for the exporter.
	Host string
	// Path is the URL path (e.g. "/ot/v1/logs"). Empty for default.
	Path string
	// TLS indicates whether the endpoint uses HTTPS.
	TLS bool
}

// ParseOTLPEndpoint splits a full OTLP URL into host, path, and TLS
// flag. Accepts full URLs and bare host:port.
//
// Examples:
//
//	"https://otel.example.com/ot/v1/logs" → {Host: "otel.example.com", Path: "/ot/v1/logs", TLS: true}
//	"http://localhost:4318/v1/metrics" → {Host: "localhost:4318", Path: "/v1/metrics", TLS: false}
//	"localhost:4318"                   → {Host: "localhost:4318", Path: "", TLS: false}
func ParseOTLPEndpoint(raw string) OTLPEndpoint {
	if !strings.Contains(raw, "://") {
		return OTLPEndpoint{Host: raw}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return OTLPEndpoint{Host: raw}
	}
	return OTLPEndpoint{
		Host: u.Host,
		Path: u.Path,
		TLS:  u.Scheme == "https",
	}
}

// otlpTransport is the parsed transport plan shared by every OTLP
// exporter constructor (gRPC and HTTP, across logs/metrics/traces). It
// captures where to dial, whether the endpoint is TLS, the optional
// mTLS material, and an optional forward proxy. Translation into per-
// signal exporter options happens inside each constructor — the plan
// itself is just data.
type otlpTransport struct {
	Host           string
	Path           string
	TLSConfig      *tls.Config
	EgressProxyURL *url.URL
	ConnectTo      string
}

// planOTLPTransport parses the raw endpoint and merges it with the
// caller's mTLS and proxy preferences. mTLS material and the egress
// proxy are silently dropped for cleartext endpoints, so downstream
// code can decide what to do by checking field presence alone:
// TLSConfig != nil ⇒ mTLS, EgressProxyURL != nil ⇒ proxy.
//
// "TLS endpoint without mTLS config" is not a supported configuration
// for this connector — the SaaS gateway requires mutual TLS — so we
// don't model it as a third state.
func planOTLPTransport(
	rawEndpoint string,
	tlsConfig *tls.Config,
	egressProxyURL *url.URL,
	connectTo string,
) otlpTransport {
	ep := ParseOTLPEndpoint(rawEndpoint)
	if !ep.TLS {
		tlsConfig = nil
		egressProxyURL = nil
	}
	return otlpTransport{
		Host:           ep.Host,
		Path:           ep.Path,
		TLSConfig:      tlsConfig,
		EgressProxyURL: egressProxyURL,
		ConnectTo:      connectTo,
	}
}

// UseMTLS reports whether the exporter should authenticate with a
// client cert/key. Equivalent to "the endpoint is TLS and we have
// material" — both conditions are folded into TLSConfig by
// planOTLPTransport.
func (t otlpTransport) UseMTLS() bool {
	return t.TLSConfig != nil
}

// UseProxy reports whether the exporter should traverse the forward
// proxy.
func (t otlpTransport) UseProxy() bool {
	return t.EgressProxyURL != nil
}

// LogFields returns the standard structured fields used in exporter
// init logs, so each signal logs the same shape.
func (t otlpTransport) LogFields() []any {
	return []any{
		"logical_host", t.Host,
		"logical_path", t.Path,
		"mtls", t.UseMTLS(),
		"proxy", t.UseProxy(),
		"connect_to", t.ConnectTo,
	}
}

func (t otlpTransport) grpcDialOptions() []grpc.DialOption {
	if t.ConnectTo != "" {
		return []grpc.DialOption{grpc.WithContextDialer(fixedDialer(t.ConnectTo))}
	}
	if t.UseProxy() {
		return []grpc.DialOption{grpc.WithContextDialer(httpConnectDialer(t.EgressProxyURL))}
	}
	return nil
}

func fixedDialer(address string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
}

func (t otlpTransport) overrideHTTPClient() *http.Client {
	if t.ConnectTo == "" {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, t.ConnectTo)
	}
	if t.TLSConfig != nil {
		transport.TLSClientConfig = t.TLSConfig.Clone()
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

// NewResource builds an OTel resource with standard service metadata and
// extra, such as service.version. Additional attributes can be injected by
// the operator via the OTEL_RESOURCE_ATTRIBUTES environment variable
// (OpenTelemetry standard), which is merged into the resource automatically
// and wins over extra.
func NewResource(
	ctx context.Context,
	serviceName, envName string,
	extra ...attribute.KeyValue,
) (*resource.Resource, error) {
	hostname, err := os.Hostname()
	if err != nil {
		slog.WarnContext(ctx, "failed to get hostname",
			"error", err)
		hostname = "unknown"
	}

	attrs := []attribute.KeyValue{
		semconv.ServiceNameKey.String(serviceName),
		semconv.ServiceNamespaceKey.String(envName),
		semconv.ServiceInstanceIDKey.String(hostname),
		semconv.DeploymentEnvironmentKey.String(envName),
	}
	attrs = append(attrs, extra...)

	slog.InfoContext(ctx, "building OTLP resource",
		"service.name", serviceName,
		"service.namespace", envName,
		"service.instance.id", hostname,
		"deployment.environment", envName,
		slog.GroupAttrs("extra", slogAttrs(extra)...),
		"total_attributes", len(attrs))

	return resource.New(ctx,
		resource.WithAttributes(attrs...),
		resource.WithFromEnv(),
	)
}

// slogAttrs converts OTel attributes to slog attributes, so stdout log lines
// can carry the same metadata as the resource.
func slogAttrs(attrs []attribute.KeyValue) []slog.Attr {
	out := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		out = append(out, slog.Any(string(a.Key), a.Value.AsInterface()))
	}
	return out
}
