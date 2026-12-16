package settings

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// maxTCPPort is the highest port an endpoint URL can name.
const maxTCPPort = 65535

// Check refuses settings that cannot work, alone or together, and warns of
// ones that work but may not be what was meant. It runs after Derive, on
// every set of settings the connector builds, whatever their source.
func Check(s Static, r Runtime) (warnings []error, err error) {
	if err := checkStatic(s); err != nil {
		return nil, err
	}
	for _, w := range r.RedactionRules.Warnings() {
		warnings = append(warnings, errors.New("REDACTION_RULES_FILE (redaction.rules): "+w))
	}
	return warnings, nil
}

func checkStatic(s Static) error {
	if s.EgressProxyURL != "" && (s.TraversalControllerConnectTo != "" || s.OTLPConnectTo != "") {
		return errors.New(
			"EGRESS_PROXY_URL cannot be combined with " +
				"TRAVERSAL_CONTROLLER_CONNECT_TO or OTEL_EXPORTER_OTLP_CONNECT_TO",
		)
	}
	if err := ValidateConnectTo(
		"TRAVERSAL_CONTROLLER_CONNECT_TO", s.TraversalControllerConnectTo,
	); err != nil {
		return err
	}
	if err := ValidateConnectTo("OTEL_EXPORTER_OTLP_CONNECT_TO", s.OTLPConnectTo); err != nil {
		return err
	}
	if err := validateControllerConnection(s); err != nil {
		return err
	}
	if err := validateUpstreamTLS(s); err != nil {
		return err
	}
	if err := checkOverridesID(s); err != nil {
		return err
	}
	return checkTelemetry(s)
}

// validateUpstreamTLS validates the optional upstream client certificate and
// private key so malformed or mismatched pairs fail at startup rather than on
// the first upstream request.
func validateUpstreamTLS(cfg Static) error {
	if cfg.UpstreamTLSCert == nil && cfg.UpstreamTLSKey == nil {
		return nil
	}
	if cfg.UpstreamTLSCert == nil || cfg.UpstreamTLSKey == nil {
		return errors.New("UPSTREAM_TLS_CERT_FILE and UPSTREAM_TLS_KEY_FILE must both be set")
	}
	if _, err := tls.X509KeyPair(
		[]byte(*cfg.UpstreamTLSCert), []byte(*cfg.UpstreamTLSKey),
	); err != nil {
		return fmt.Errorf("failed to parse upstream client TLS certificate: %w", err)
	}
	return nil
}

// checkOverridesID requires, with config overrides on, a connector ID that
// names exactly one overrides file: the gateway serves it by the ID in the
// URL (package config fetches it).
func checkOverridesID(s Static) error {
	if !s.ConfigEnabled {
		return nil
	}
	if id, err := uuid.Parse(s.ConnectorID); err != nil || id.String() != s.ConnectorID {
		return errors.New("TRAVERSAL_CONNECTOR_ID (connectorID): config overrides need " +
			"a canonical lowercase UUID")
	}
	return nil
}

// checkTelemetry requires telemetry export outside development: Traversal
// cannot support a connector it cannot observe, and a partly configured
// exporter is worse than none because it still looks healthy from the
// outside. Failing at startup surfaces that at deploy time rather than at the
// first incident.
//
// Opting out is the exception: Derive has dropped the endpoints of a
// deployment that opted out.
func checkTelemetry(cfg Static) error {
	if cfg.DisableTelemetry {
		return nil
	}

	// Local development runs without a collector to export to, the same
	// exemption http:// controller URLs get.
	if cfg.EnvLevel.IsDev() {
		return nil
	}

	for _, endpoint := range []otlpEndpoint{
		{"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", cfg.OTLPMetricsEndpoint},
		{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", cfg.OTLPTracesEndpoint},
		{"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", cfg.OTLPLogsEndpoint},
	} {
		if err := endpoint.validate(); err != nil {
			return err
		}
	}
	return nil
}

// ValidateConnectTo validates a routing-only host:port without ever echoing
// its value. This keeps malformed credential-bearing input out of startup logs.
func ValidateConnectTo(envVar, address string) error {
	if address == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid %s: expected host:port", envVar)
	}
	if host == "" || strings.TrimSpace(host) != host || port == "" ||
		strings.TrimSpace(port) != port {
		return fmt.Errorf(
			"invalid %s: host and port must be non-empty and contain no surrounding whitespace",
			envVar,
		)
	}
	if strings.ContainsAny(host, "/?#@") || strings.Contains(host, "://") {
		return fmt.Errorf(
			"invalid %s: expected host:port without scheme, path, query, fragment, or credentials",
			envVar,
		)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > maxTCPPort {
		return fmt.Errorf("invalid %s: port must be a number from 1 to %d", envVar, maxTCPPort)
	}
	return nil
}

// otlpEndpoint pairs a configured OTLP endpoint with the variable that set it,
// so a rejection can name what the operator has to fix.
type otlpEndpoint struct {
	envVar string
	value  string
}

// validate rejects an endpoint that is unset, malformed, or would export in
// cleartext.
//
// A bare host:port is rejected along with http://: the exporters read the scheme
// to decide whether to negotiate TLS at all, so a scheme-less endpoint silently
// ships telemetry in cleartext.
//
// Loopback is the one exception, and it is a colocated telemetry forwarder: that
// hop never leaves the pod's network namespace, and the forwarder holds the mTLS
// identity for the egress that does leave it.
func (e otlpEndpoint) validate() error {
	if e.value == "" {
		return fmt.Errorf(
			"%s is required: set all three OTLP endpoints, or set "+
				"TRAVERSAL_DISABLE_TELEMETRY=true to run without telemetry "+
				"(Traversal cannot then support this deployment)",
			e.envVar,
		)
	}

	u, err := url.Parse(e.value)
	if err != nil {
		return fmt.Errorf("invalid %s: it does not parse as a URL", e.envVar)
	}
	// Hostname(), not Host: "https://:4317" parses with a non-empty Host of
	// ":4317" and no hostname at all. An exporter resolves that to localhost and
	// drops every batch. This check closes that silent gap.
	if u.Hostname() == "" {
		return fmt.Errorf("%s must be an https:// URL including a host", e.envVar)
	}
	// url.Parse rejects a non-numeric port but not an out-of-range one, and a
	// port nothing can listen on fails at export rather than at startup.
	if port := u.Port(); port != "" {
		if n, convErr := strconv.Atoi(port); convErr != nil || n < 1 || n > maxTCPPort {
			return fmt.Errorf(
				"%s has an out-of-range port: it must be 1 to %d", e.envVar, maxTCPPort,
			)
		}
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf(
		"%s must be an https:// URL; http:// is accepted only on "+
			"loopback, where a colocated telemetry forwarder receives it",
		e.envVar,
	)
}

// isLoopbackHost reports whether host addresses the local pod. Host names are
// case-insensitive and may carry the root dot, and both spellings reach the
// same forwarder.
//
// Shorthand IPv4 ("127.1") is deliberately not accepted even though a resolver
// expands it: recognizing it means resolving, and startup validation that
// depends on resolution answers a different question than the one asked.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validateControllerConnection enforces the controller-URL / TLS rules so
// misconfigurations fail at startup rather than after the connector has
// entered the reconnect-with-backoff loop. The rules:
//
//   - https:// requires a client certificate and key, from TLS_DIR or
//     TLS_CERT_BASE64 and TLS_KEY_BASE64 (mTLS is mandatory for production
//     deployments).
//   - http:// is rejected when ENV_LEVEL=production.
//   - Other schemes are rejected.
//
// When mTLS material is configured but the URL is http://, the certs would
// silently be ignored; that case is allowed but logs a WARN so the operator
// notices.
func validateControllerConnection(cfg Static) error {
	u, err := url.Parse(cfg.TraversalControllerURL)
	if err != nil {
		return errors.New("invalid TRAVERSAL_CONTROLLER_URL: it does not parse as a URL")
	}

	switch u.Scheme {
	case "https":
		if cfg.TLSCert == nil || cfg.TLSKey == nil {
			return errors.New(
				"TLS_DIR (with tls.crt and tls.key) is required when " +
					"TRAVERSAL_CONTROLLER_URL uses https:// (mTLS is required); " +
					"the legacy TLS_CERT_BASE64 and TLS_KEY_BASE64 are still accepted",
			)
		}
		if _, err := tls.X509KeyPair(
			[]byte(*cfg.TLSCert), []byte(*cfg.TLSKey),
		); err != nil {
			return fmt.Errorf("failed to parse client TLS certificate: %w", err)
		}
	case "http":
		if !cfg.EnvLevel.IsDev() {
			return errors.New(
				"http:// TRAVERSAL_CONTROLLER_URL is not allowed when " +
					"ENV_LEVEL=production; use https:// with TLS_DIR",
			)
		}
		if cfg.TLSCert != nil || cfg.TLSKey != nil {
			slog.Warn(
				"TLS client cert is configured but " +
					"TRAVERSAL_CONTROLLER_URL uses http://; " +
					"cert will be ignored",
			)
		}
	default:
		return errors.New("TRAVERSAL_CONTROLLER_URL has an unsupported scheme; " +
			"expected http:// or https://")
	}
	return nil
}
