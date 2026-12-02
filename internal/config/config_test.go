package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/InteractionLabs/traversal-connector/connector-lib/env"
)

func ptrTo[T any](v T) *T { return &v }

// generateTestKeyPair returns a freshly-generated self-signed cert and key
// as PEM strings. Used by tests that go through Load() with an https://
// controller URL, since validateControllerConnection calls tls.X509KeyPair.
func generateTestKeyPair(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &priv.PublicKey, priv,
	)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: der},
	))
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = string(pem.EncodeToMemory(
		&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER},
	))
	return certPEM, keyPEM
}

// minimalEnv is the environment Load requires.
var minimalEnv = map[string]string{
	"ENV_NAME":                 "test",
	"TRAVERSAL_CONTROLLER_URL": "http://localhost:9080",
	"TRAVERSAL_CONNECTOR_ID":   "connector-1",
}

// defaults are Load's settings for minimalEnv, pinning each tag default.
func defaults() (Static, Runtime) {
	return Static{
		ConnectorID:             "connector-1",
		TraversalControllerURL:  "http://localhost:9080",
		EnvName:                 "test",
		EnvLevel:                env.EnvLevelDevelopment,
		HTTPPort:                "8080",
		OTELServiceName:         "traversal-connector",
		RequestTimeout:          time.Minute,
		UpstreamTLSVerify:       true,
		TunnelCount:             2,
		MaxPipes:                200,
		MaxConcurrentRedactions: 8,
		RedactionReloadInterval: 10 * time.Second,
		ConfigRefreshInterval:   30 * time.Second,
	}, Runtime{
		PipeMaxLifetime:              4 * time.Hour,
		PipeIdleTimeout:              15 * time.Minute,
		PipeMaxStreams:               100,
		PipeStreamWindowKB:           256,
		PipeConnectionWindowKB:       1024,
		MaxRequestBodySizeMB:         32,
		MaxResponseBodySizeMB:        32,
		MaxDecodedResponseBodySizeMB: 256,
		UncoveredStreamMaxLifetime:   15 * time.Minute,
	}
}

// TestDefaults: Defaults is Load's defaults, with the required settings
// empty.
func TestDefaults(t *testing.T) {
	wantStatic, wantRuntime := defaults()
	wantStatic.ConnectorID, wantStatic.TraversalControllerURL, wantStatic.EnvName = "", "", ""
	gotStatic, gotRuntime := Defaults()
	if diff := cmp.Diff(wantStatic, gotStatic); diff != "" {
		t.Errorf("Defaults() Static mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(wantRuntime, gotRuntime); diff != "" {
		t.Errorf("Defaults() Runtime mismatch (-want +got):\n%s", diff)
	}
}

// setEnv is clearEnv, then minimalEnv with vars, until the test ends.
func setEnv(t *testing.T, vars map[string]string) {
	t.Helper()
	clearEnv()
	t.Cleanup(clearEnv)
	for k, v := range minimalEnv {
		_ = os.Setenv(k, v)
	}
	for k, v := range vars {
		_ = os.Setenv(k, v)
	}
}

func TestLoad(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)

	tests := []struct {
		name string
		env  map[string]string
		// want changes defaults() to what Load should return.
		want func(*Static, *Runtime)
	}{
		{name: "default values"},
		{
			name: "quoted connector id is trimmed",
			env:  map[string]string{"TRAVERSAL_CONNECTOR_ID": `"connector-1"`},
		},
		{
			name: "a negative request body limit is no limit",
			env:  map[string]string{"MAX_REQUEST_BODY_SIZE_MB": "-1"},
			want: func(_ *Static, r *Runtime) { r.MaxRequestBodySizeMB = -1 },
		},
		{
			name: "custom values",
			env: map[string]string{
				"TRAVERSAL_CONTROLLER_URL":            "https://controller.example.com:9080",
				"ENV_NAME":                            "production",
				"TRAVERSAL_CONNECTOR_ID":              "connector-prod",
				"ENV_LEVEL":                           "production",
				"REQUEST_TIMEOUT":                     "25s",
				"MAX_REQUEST_BODY_SIZE_MB":            "16",
				"MAX_RESPONSE_BODY_SIZE_MB":           "64",
				"MAX_DECODED_RESPONSE_BODY_SIZE_MB":   "512",
				"TRAVERSAL_REDACTION_MAX_CONCURRENT":  "4",
				"TRAVERSAL_TUNNELS_COUNT":             "4",
				"TRAVERSAL_PIPES_MAX_LIFETIME":        "1h",
				"https_proxy":                         "http://proxy.internal:3128",
				"TLS_CERT_BASE64":                     certPEM,
				"TLS_KEY_BASE64":                      keyPEM,
				"OTEL_SERVICE_NAME":                   "custom-traversal-connector",
				"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "https://otlp.example.com:4317",
				"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT":  "https://otlp.example.com:4317",
				"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT":    "https://otlp.example.com:4317",
				"OTEL_EXPORTER_OTLP_PROTOCOL":         "grpc",
			},
			want: func(s *Static, r *Runtime) {
				s.TraversalControllerURL = "https://controller.example.com:9080"
				s.EnvName = "production"
				s.ConnectorID = "connector-prod"
				s.EnvLevel = env.EnvLevelProduction
				s.RequestTimeout = 25 * time.Second
				s.MaxConcurrentRedactions = 4
				s.TunnelCount = 4
				s.HTTPSProxy = "http://proxy.internal:3128"
				s.TLSCertBase64, s.TLSKeyBase64 = certPEM, keyPEM
				s.TLSCert, s.TLSKey = &certPEM, &keyPEM
				s.LegacyTLSEnvVars = []string{"TLS_CERT_BASE64", "TLS_KEY_BASE64"}
				s.OTELServiceName = "custom-traversal-connector"
				s.OTLPMetricsEndpoint = "https://otlp.example.com:4317"
				s.OTLPTracesEndpoint = "https://otlp.example.com:4317"
				s.OTLPLogsEndpoint = "https://otlp.example.com:4317"
				s.OTLPProtocol = "grpc"
				r.MaxRequestBodySizeMB = 16
				r.MaxResponseBodySizeMB = 64
				r.MaxDecodedResponseBodySizeMB = 512
				r.PipeMaxLifetime = time.Hour
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() returned error: %v", err)
			}
			wantStatic, wantRuntime := defaults()
			if tt.want != nil {
				tt.want(&wantStatic, &wantRuntime)
			}
			if diff := cmp.Diff(wantStatic, cfg.Static); diff != "" {
				t.Errorf("Load() Static mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(wantRuntime, *cfg.Runtime()); diff != "" {
				t.Errorf("Load() Runtime mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLoad_RequiresEnvName(t *testing.T) {
	clearEnv()
	defer clearEnv()

	if _, err := Load(); err == nil {
		t.Fatal("Load() returned nil error when ENV_NAME is unset; expected an error")
	}
}

func TestLoad_RequiresTraversalControllerURL(t *testing.T) {
	clearEnv()
	defer clearEnv()

	_ = os.Setenv("ENV_NAME", "test")

	if _, err := Load(); err == nil {
		t.Fatal(
			"Load() returned nil error when TRAVERSAL_CONTROLLER_URL is unset; expected an error",
		)
	}
}

func TestLoad_RequiresConnectorID(t *testing.T) {
	clearEnv()
	defer clearEnv()

	_ = os.Setenv("ENV_NAME", "test")
	_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")

	if _, err := Load(); err == nil {
		t.Fatal(
			"Load() returned nil error when TRAVERSAL_CONNECTOR_ID is unset; expected an error",
		)
	}
}

func TestLoad_EnvFileMissing(t *testing.T) {
	clearEnv()
	defer clearEnv()

	_ = os.Setenv("ENV_NAME", "test")
	_ = os.Setenv("ENV_FILE", "/does/not/exist")

	if _, err := Load(); err == nil {
		t.Fatal(
			"Load() returned nil error when ENV_FILE points at a missing path; expected an error",
		)
	}
}

func TestLoad_EnvFilePopulatesEnv(t *testing.T) {
	clearEnv()
	defer clearEnv()

	tmp := t.TempDir() + "/secrets.env"
	envFileContent := "ENV_NAME=from-file\nTRAVERSAL_CONTROLLER_URL=http://localhost:9080\nTRAVERSAL_CONNECTOR_ID=connector-1\n"
	if err := os.WriteFile(tmp, []byte(envFileContent), 0o600); err != nil {
		t.Fatalf("write temp env file: %v", err)
	}
	_ = os.Setenv("ENV_FILE", tmp)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.Static.EnvName != "from-file" {
		t.Errorf("EnvName = %q, want %q", cfg.Static.EnvName, "from-file")
	}
}

func TestLoad_RequiresMTLSForHTTPS(t *testing.T) {
	tests := []struct {
		name    string
		envVars map[string]string
	}{
		{
			name: "https URL without cert or key",
			envVars: map[string]string{
				"ENV_NAME":                 "test",
				"TRAVERSAL_CONTROLLER_URL": "https://controller.example.com:9080",
				"TRAVERSAL_CONNECTOR_ID":   "connector-1",
			},
		},
		{
			name: "https URL with cert but no key",
			envVars: map[string]string{
				"ENV_NAME":                 "test",
				"TRAVERSAL_CONTROLLER_URL": "https://controller.example.com:9080",
				"TRAVERSAL_CONNECTOR_ID":   "connector-1",
				"TLS_CERT_BASE64":          "-----BEGIN CERTIFICATE-----\nXXX\n-----END CERTIFICATE-----",
			},
		},
		{
			name: "https URL with key but no cert",
			envVars: map[string]string{ //nolint:gosec // G101: test fixture, intentional fake key
				"ENV_NAME":                 "test",
				"TRAVERSAL_CONTROLLER_URL": "https://controller.example.com:9080",
				"TRAVERSAL_CONNECTOR_ID":   "connector-1",
				"TLS_KEY_BASE64":           "-----BEGIN EC PRIVATE KEY-----\nXXX\n-----END EC PRIVATE KEY-----",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			for k, v := range tt.envVars {
				_ = os.Setenv(k, v)
			}
			if _, err := Load(); err == nil {
				t.Fatal("Load() returned nil error; expected mTLS-required error")
			}
		})
	}
}

func TestLoad_RejectsMalformedCert(t *testing.T) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("ENV_NAME", "test")
	_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "https://controller.example.com:9080")
	_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
	_ = os.Setenv("TLS_CERT_BASE64", "not a valid PEM")
	_ = os.Setenv("TLS_KEY_BASE64", "also not valid")

	if _, err := Load(); err == nil {
		t.Fatal("Load() returned nil error for malformed cert; expected parse error")
	}
}

// TestLoad_InvalidValues: a setting set to a value that does not parse, or
// is out of bounds, stops Load with an error naming it. The connector does
// not guess: whoever set it is deploying, and sees the error then.
func TestLoad_InvalidValues(t *testing.T) {
	for _, c := range []struct{ env, value, key string }{
		{"TRAVERSAL_REDACTION_MAX_CONCURRENT", "eight", "redaction.maxConcurrent"},
		{"TRAVERSAL_REDACTION_MAX_CONCURRENT", "0", "redaction.maxConcurrent"},
		{"TRAVERSAL_REDACTION_MAX_CONCURRENT", "1025", "redaction.maxConcurrent"},
		{"TRAVERSAL_REDACTION_MAX_CONCURRENT", "4.5", "redaction.maxConcurrent"},
		{"TRAVERSAL_UNCOVERED_STREAM_MAX_LIFETIME", "fifteen", "redaction.uncoveredStreamMaxLifetime"},
		{"TRAVERSAL_UNCOVERED_STREAM_MAX_LIFETIME", "-1m", "redaction.uncoveredStreamMaxLifetime"},
		{"TRAVERSAL_PIPES_MAX", "4097", "pipes.maxPipes"},
		{"TRAVERSAL_PIPES_DRAIN_GRACE", "0s", "pipes.drainGrace"},
		{"TRAVERSAL_PIPES_DRAIN_GRACE", "-5s", "pipes.drainGrace"},
		{"TRAVERSAL_PIPES_DRAIN_GRACE", "soon", "pipes.drainGrace"},
		{"TRAVERSAL_TERMINATION_GRACE_PERIOD_SECONDS", "15", "terminationGracePeriodSeconds"},
		{"TRAVERSAL_TERMINATION_GRACE_PERIOD_SECONDS", "86401", "terminationGracePeriodSeconds"},
		{"TRAVERSAL_TERMINATION_GRACE_PERIOD_SECONDS", "abc", "terminationGracePeriodSeconds"},
		{"TRAVERSAL_CONFIG_ENABLED", "on", "configUpdates.enabled"},
	} {
		t.Run(c.env+"="+c.value, func(t *testing.T) {
			setEnv(t, map[string]string{c.env: c.value})
			_, err := Load()
			if err == nil || !strings.HasPrefix(err.Error(), c.env+" ("+c.key+"): ") ||
				!strings.Contains(err.Error(), c.value) {
				t.Fatalf("Load() = %v, want an error naming %s and %q", err, c.env, c.value)
			}
		})
	}
}

// TestLoad_InvalidValuesRunDefault: a setting with invalid:"default" set to
// a value that does not parse, or is out of bounds, runs its default, and
// fill says why.
func TestLoad_InvalidValuesRunDefault(t *testing.T) {
	for _, c := range []struct{ env, value, key string }{
		{"REQUEST_TIMEOUT", "nope", "requestTimeout"},
		{"REQUEST_TIMEOUT", "0s", "requestTimeout"},
		{"REQUEST_TIMEOUT", "-1s", "requestTimeout"},
		{"MAX_REQUEST_BODY_SIZE_MB", "16MB", "maxRequestBodySizeMB"},
		{"MAX_RESPONSE_BODY_SIZE_MB", "0", "maxResponseBodySizeMB"},
		{"MAX_RESPONSE_BODY_SIZE_MB", "-1", "maxResponseBodySizeMB"},
		{"MAX_DECODED_RESPONSE_BODY_SIZE_MB", "0", "maxDecodedResponseBodySizeMB"},
		{"UPSTREAM_TLS_VERIFY", "yes", "upstreamTLS.verify"},
		{"TRAVERSAL_DISABLE_TELEMETRY", "yes", "disableTelemetry"},
		{"TRAVERSAL_CONFIG_REFRESH_INTERVAL", "often", "configUpdates.refreshInterval"},
		{"TRAVERSAL_CONFIG_REFRESH_INTERVAL", "0s", "configUpdates.refreshInterval"},
		{"TRAVERSAL_CONFIG_REFRESH_INTERVAL", "25h", "configUpdates.refreshInterval"},
		{"REDACTION_RELOAD_INTERVAL", "typo", "redaction.reloadInterval"},
	} {
		t.Run(c.env+"="+c.value, func(t *testing.T) {
			setEnv(t, map[string]string{c.env: c.value})
			if _, err := Load(); err != nil {
				t.Fatalf("Load() returned error: %v", err)
			}
			var s Static
			var r Runtime
			ignored, _ := fill(func(name string) string {
				return map[string]string{c.env: c.value}[name]
			}, &s, &r)
			if len(ignored) != 1 || !strings.HasPrefix(ignored[0].Error(), c.env+" ("+c.key+"): ") ||
				!strings.Contains(ignored[0].Error(), c.value) {
				t.Fatalf("fill ignored %v, want %q refused", ignored, c.value)
			}
			wantStatic, wantRuntime := Defaults()
			if diff := cmp.Diff(wantStatic, s); diff != "" {
				t.Errorf("Static is not the defaults (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(wantRuntime, r); diff != "" {
				t.Errorf("Runtime is not the defaults (-want +got):\n%s", diff)
			}
		})
	}
}

// TestLoad_UncoveredStreamMaxLifetime: TRAVERSAL_UNCOVERED_STREAM_MAX_LIFETIME
// is 15 minutes unset, and the duration set, 0 included.
func TestLoad_UncoveredStreamMaxLifetime(t *testing.T) {
	for _, c := range []struct {
		value string
		want  time.Duration
	}{{"", 15 * time.Minute}, {"5m", 5 * time.Minute}, {"0s", 0}} {
		t.Run(c.value, func(t *testing.T) {
			setEnv(t, map[string]string{"TRAVERSAL_UNCOVERED_STREAM_MAX_LIFETIME": c.value})
			cfg, err := Load()
			if err != nil || cfg.Runtime().UncoveredStreamMaxLifetime != c.want {
				t.Fatalf("Load() = %v; want %v", err, c.want)
			}
		})
	}
}

func TestLoad_AcceptsHTTPInDev(t *testing.T) {
	hosts := []string{
		"localhost", "127.0.0.1", "host.docker.internal",
		"controller.example.com", "internal-test-controller.dev",
	}
	for _, host := range hosts {
		t.Run(host, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			_ = os.Setenv("ENV_NAME", "test")
			_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
			_ = os.Setenv(
				"TRAVERSAL_CONTROLLER_URL",
				"http://"+host+":9080",
			)
			if _, err := Load(); err != nil {
				t.Fatalf("Load() returned error for %s: %v", host, err)
			}
		})
	}
}

func TestLoad_RejectsHTTPInProduction(t *testing.T) {
	hosts := []string{"localhost", "127.0.0.1", "controller.example.com"}
	for _, host := range hosts {
		t.Run(host, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			_ = os.Setenv("ENV_NAME", "test")
			_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
			_ = os.Setenv("ENV_LEVEL", "production")
			_ = os.Setenv(
				"TRAVERSAL_CONTROLLER_URL",
				"http://"+host+":9080",
			)
			if _, err := Load(); err == nil {
				t.Fatalf(
					"Load() returned nil error for http://%s "+
						"with ENV_LEVEL=production",
					host,
				)
			}
		})
	}
}

func TestLoad_RejectsUnsupportedScheme(t *testing.T) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("ENV_NAME", "test")
	_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
	_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "ftp://controller.example.com")

	if _, err := Load(); err == nil {
		t.Fatal("Load() returned nil error for unsupported scheme; expected error")
	}
}

// setProductionEnv sets the minimum environment for a production-level Load.
// ENV_LEVEL=production forces an https:// controller URL, which in turn requires
// mTLS material.
func setProductionEnv(t *testing.T, certPEM, keyPEM string) {
	t.Helper()
	_ = os.Setenv("ENV_NAME", "test")
	_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
	_ = os.Setenv("ENV_LEVEL", "production")
	_ = os.Setenv(
		"TRAVERSAL_CONTROLLER_URL", "https://controller.example.com:9080",
	)
	_ = os.Setenv("TLS_CERT_BASE64", certPEM)
	_ = os.Setenv("TLS_KEY_BASE64", keyPEM)
}

// setOTLPEndpoints points all three signals at one endpoint.
func setOTLPEndpoints(endpoint string) {
	_ = os.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", endpoint)
	_ = os.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint)
	_ = os.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", endpoint)
}

func TestLoad_RequiresEveryOTLPEndpointInProduction(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	for _, missing := range []string{
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
	} {
		t.Run(missing, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			setProductionEnv(t, certPEM, keyPEM)
			setOTLPEndpoints("https://otlp.example.com:4317")
			_ = os.Unsetenv(missing)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() returned nil error with %s unset", missing)
			}
			if !strings.Contains(err.Error(), missing) {
				t.Errorf("error %q does not name %s", err, missing)
			}
		})
	}
}

func TestLoad_RejectsUnusableOTLPEndpointInProduction(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	tests := []struct {
		endpoint string
		// wantErrContains keeps each case on the branch it is meant to exercise:
		// asserting only "some error" lets a case drift onto another branch, or
		// pass because the surrounding environment broke instead.
		wantErrContains string
	}{
		// Cleartext on the wire.
		{"http://otlp.example.com:4317", "must be an https:// URL"},
		{"ftp://otlp.example.com:4317", "must be an https:// URL"},
		// Non-loopback host that merely reads as local.
		{"http://localhost.example.com:4318", "must be an https:// URL"},
		// Scheme-less: the exporters never negotiate TLS for these.
		{"otlp.example.com:4317", "must be an https:// URL including a host"},
		// Authority with a port but no host. Parses with a non-empty Host, and an
		// exporter would resolve it to localhost and drop every batch.
		{"https://:4317", "must be an https:// URL including a host"},
		{"https://", "must be an https:// URL including a host"},
		{"https://otlp.example.com:99999", "out-of-range port"},
	}
	for _, tt := range tests {
		t.Run(tt.endpoint, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			setProductionEnv(t, certPEM, keyPEM)
			setOTLPEndpoints(tt.endpoint)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() returned nil error for endpoint %q", tt.endpoint)
			}
			if !strings.Contains(err.Error(), tt.wantErrContains) {
				t.Errorf(
					"error %q does not contain %q", err, tt.wantErrContains,
				)
			}
			if !strings.Contains(err.Error(), "OTEL_EXPORTER_OTLP_") {
				t.Errorf("error %q does not name the offending variable", err)
			}
		})
	}
}

// A credential embedded in an endpoint must not reach the startup error, which
// is logged and may be shipped off-host.
func TestLoad_RedactsCredentialsInOTLPEndpointError(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	clearEnv()
	defer clearEnv()
	setProductionEnv(t, certPEM, keyPEM)
	setOTLPEndpoints("http://user:supersecret@otlp.example.com:4317")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() returned nil error for a cleartext endpoint")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Errorf("error leaks the endpoint credential: %q", err)
	}
}

// The colocated-forwarder shape: the connector ships OTLP over the pod loopback
// and the forwarder holds the mTLS identity for the egress.
func TestLoad_AcceptsLoopbackHTTPOTLPEndpointInProduction(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	endpoints := []string{
		"http://127.0.0.1:4318/v1/metrics",
		"http://localhost:4318",
		"http://[::1]:4318",
		// Host names are case-insensitive and may carry the root dot.
		"http://LOCALHOST:4318",
		"http://localhost.:4318",
		// Anywhere in 127.0.0.0/8, and the IPv4-mapped IPv6 form.
		"http://127.9.9.9:4318",
		"http://[::ffff:127.0.0.1]:4318",
	}
	for _, endpoint := range endpoints {
		t.Run(endpoint, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			setProductionEnv(t, certPEM, keyPEM)
			setOTLPEndpoints(endpoint)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() returned error for endpoint %q: %v", endpoint, err)
			}
			if cfg.Static.OTLPMetricsEndpoint != endpoint {
				t.Errorf(
					"OTLPMetricsEndpoint = %q, want %q",
					cfg.Static.OTLPMetricsEndpoint, endpoint,
				)
			}
		})
	}
}

func TestLoad_AllowsMissingOTLPEndpointsInDev(t *testing.T) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("ENV_NAME", "test")
	_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
	_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")

	if _, err := Load(); err != nil {
		t.Fatalf("Load() returned error with no endpoints in dev: %v", err)
	}
}

func TestLoad_DisableTelemetryDropsConfiguredEndpoints(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	clearEnv()
	defer clearEnv()
	setProductionEnv(t, certPEM, keyPEM)
	// Endpoints that would otherwise be rejected: the opt-out is absolute, so
	// they are dropped rather than validated.
	setOTLPEndpoints("http://otlp.example.com:4317")
	_ = os.Setenv("TRAVERSAL_DISABLE_TELEMETRY", "true")
	_ = os.Setenv("OTEL_EXPORTER_OTLP_CONNECT_TO", "collector.internal:4317")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error with telemetry disabled: %v", err)
	}
	if !cfg.Static.DisableTelemetry {
		t.Error("DisableTelemetry = false, want true")
	}
	for name, got := range map[string]string{
		"OTLPMetricsEndpoint": cfg.Static.OTLPMetricsEndpoint,
		"OTLPTracesEndpoint":  cfg.Static.OTLPTracesEndpoint,
		"OTLPLogsEndpoint":    cfg.Static.OTLPLogsEndpoint,
	} {
		if got != "" {
			t.Errorf("%s = %q, want empty", name, got)
		}
	}
	if cfg.Static.OTLPConnectTo != "" {
		t.Errorf("OTLPConnectTo = %q, want empty", cfg.Static.OTLPConnectTo)
	}
}

func TestLoad_DisableTelemetryIgnoresInvalidOTLPConnectToAndProxyConflict(
	t *testing.T,
) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("ENV_NAME", "test")
	_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")
	_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
	_ = os.Setenv("TRAVERSAL_DISABLE_TELEMETRY", "true")
	_ = os.Setenv("OTEL_EXPORTER_OTLP_CONNECT_TO", "not-an-address")
	_ = os.Setenv("EGRESS_PROXY_URL", "http://proxy.internal:3128")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.Static.OTLPConnectTo != "" {
		t.Fatalf("OTLPConnectTo = %q, want empty", cfg.Static.OTLPConnectTo)
	}
}

func TestLoad_ConnectToOverrides(t *testing.T) {
	valid := []string{
		"collector.internal:4317",
		"127.0.0.1:443",
		"[2001:db8::1]:4317",
		"[fe80::1%eth0]:4317",
	}
	for _, address := range valid {
		t.Run("valid "+address, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			_ = os.Setenv("ENV_NAME", "test")
			_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "http://logical.invalid:9080/base")
			_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
			_ = os.Setenv("TRAVERSAL_CONTROLLER_CONNECT_TO", address)
			_ = os.Setenv("OTEL_EXPORTER_OTLP_CONNECT_TO", address)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() error: %v", err)
			}
			if cfg.Static.TraversalControllerConnectTo != address ||
				cfg.Static.OTLPConnectTo != address {
				t.Fatalf("connect-to overrides not retained: %+v", cfg)
			}
		})
	}

	invalid := []string{
		"collector.internal", "collector.internal:", ":4317", " collector:4317",
		"collector:abc", "collector:0", "collector:65536", "https://collector:4317",
		"user:password@collector:4317", "collector:4317/path", "2001:db8::1:4317",
	}
	for _, address := range invalid {
		t.Run("invalid "+address, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			_ = os.Setenv("ENV_NAME", "test")
			_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")
			_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
			_ = os.Setenv("TRAVERSAL_CONTROLLER_CONNECT_TO", address)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "TRAVERSAL_CONTROLLER_CONNECT_TO") {
				t.Fatalf("Load() error = %v", err)
			}
			if strings.Contains(err.Error(), address) {
				t.Fatalf("error exposed connect-to value: %v", err)
			}
		})
	}
}

func TestLoad_RejectsProxyWithConnectToOverride(t *testing.T) {
	for _, override := range []string{
		"TRAVERSAL_CONTROLLER_CONNECT_TO", "OTEL_EXPORTER_OTLP_CONNECT_TO",
	} {
		t.Run(override, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			_ = os.Setenv("ENV_NAME", "test")
			_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")
			_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
			_ = os.Setenv("EGRESS_PROXY_URL", "http://proxy.internal:3128")
			_ = os.Setenv(override, "route.internal:443")
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "EGRESS_PROXY_URL") ||
				!strings.Contains(err.Error(), override) {
				t.Fatalf("Load() error = %v", err)
			}
		})
	}
}

func TestLoad_UpstreamTLSCASources(t *testing.T) {
	const caPEM = "-----BEGIN CERTIFICATE-----\nMIIBxxx\n-----END CERTIFICATE-----\n"
	caFile := t.TempDir() + "/ca.crt"
	if err := os.WriteFile(caFile, []byte(caPEM), 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	b64CAFile := t.TempDir() + "/ca-b64.crt"
	if err := os.WriteFile(b64CAFile, []byte(base64.StdEncoding.EncodeToString([]byte(caPEM))+"\n"), 0o600); err != nil {
		t.Fatalf("write base64 CA file: %v", err)
	}

	tests := []struct {
		name    string
		env     map[string]string
		want    *string
		wantErr string
	}{
		{
			name: "file is read",
			env:  map[string]string{"UPSTREAM_TLS_CA_FILE": caFile},
			want: ptrTo(caPEM),
		},
		{
			name: "base64 is decoded",
			env: map[string]string{
				"UPSTREAM_TLS_CA_BASE64": base64.StdEncoding.EncodeToString([]byte(caPEM)),
			},
			want: ptrTo(caPEM),
		},
		{
			name: "base64-encoded file is decoded",
			env:  map[string]string{"UPSTREAM_TLS_CA_FILE": b64CAFile},
			want: ptrTo(caPEM),
		},
		{
			name: "both set is rejected",
			env: map[string]string{
				"UPSTREAM_TLS_CA_FILE":   caFile,
				"UPSTREAM_TLS_CA_BASE64": caPEM,
			},
			wantErr: "mutually exclusive",
		},
		{
			name:    "missing file is rejected",
			env:     map[string]string{"UPSTREAM_TLS_CA_FILE": caFile + ".missing"},
			wantErr: "read UPSTREAM_TLS_CA_FILE",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			_ = os.Setenv("ENV_NAME", "test")
			_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")
			_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
			for k, v := range tt.env {
				_ = os.Setenv(k, v)
			}
			cfg, err := Load()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if diff := cmp.Diff(tt.want, cfg.Static.UpstreamTLSCA); diff != "" {
				t.Fatalf("UpstreamTLSCA mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLoad_TLSDirSources(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	otherCertPEM, _ := generateTestKeyPair(t)
	const caPEM = "-----BEGIN CERTIFICATE-----\nMIIBxxx\n-----END CERTIFICATE-----\n"

	writeDir := func(t *testing.T, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for name, contents := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}
		return dir
	}

	tests := []struct {
		name    string
		files   map[string]string
		noDir   bool
		env     map[string]string
		wantCA  *string
		wantErr string
	}{
		{
			name:   "cert, key and CA are read",
			files:  map[string]string{"tls.crt": certPEM, "tls.key": keyPEM, "ca.crt": caPEM},
			wantCA: ptrTo(caPEM),
		},
		{
			name:  "missing ca.crt is unset",
			files: map[string]string{"tls.crt": certPEM, "tls.key": keyPEM},
		},
		{
			name:  "empty ca.crt is unset",
			files: map[string]string{"tls.crt": certPEM, "tls.key": keyPEM, "ca.crt": ""},
		},
		{
			name:    "missing tls.key is rejected",
			files:   map[string]string{"tls.crt": certPEM},
			wantErr: "read TLS_DIR tls.key",
		},
		{
			name:    "empty tls.crt is rejected",
			files:   map[string]string{"tls.crt": "\n", "tls.key": keyPEM},
			wantErr: "TLS_DIR tls.crt is empty",
		},
		{
			name:    "missing directory is rejected",
			noDir:   true,
			wantErr: "read TLS_DIR tls.crt",
		},
		{
			name:    "mismatched cert and key are rejected",
			files:   map[string]string{"tls.crt": otherCertPEM, "tls.key": keyPEM},
			wantErr: "failed to parse client TLS certificate",
		},
		{
			name: "base64-encoded files are decoded",
			files: map[string]string{
				"tls.crt": base64.StdEncoding.EncodeToString([]byte(certPEM)) + "\n",
				"tls.key": base64.StdEncoding.EncodeToString([]byte(keyPEM)),
				"ca.crt":  base64.StdEncoding.EncodeToString([]byte(caPEM)),
			},
			wantCA: ptrTo(caPEM),
		},
		{
			name:    "whitespace-only tls.key is rejected",
			files:   map[string]string{"tls.crt": certPEM, "tls.key": " \n\t"},
			wantErr: "TLS_DIR tls.key is empty",
		},
		{
			name:    "combined with TLS_CERT_BASE64 is rejected",
			files:   map[string]string{"tls.crt": certPEM, "tls.key": keyPEM},
			env:     map[string]string{"TLS_CERT_BASE64": certPEM},
			wantErr: "TLS_DIR and TLS_CERT_BASE64 are mutually exclusive",
		},
		{
			name:    "combined with TLS_KEY_BASE64 is rejected",
			files:   map[string]string{"tls.crt": certPEM, "tls.key": keyPEM},
			env:     map[string]string{"TLS_KEY_BASE64": keyPEM},
			wantErr: "TLS_DIR and TLS_KEY_BASE64 are mutually exclusive",
		},
		{
			name:    "combined with TLS_CA_BASE64 is rejected",
			files:   map[string]string{"tls.crt": certPEM, "tls.key": keyPEM},
			env:     map[string]string{"TLS_CA_BASE64": caPEM},
			wantErr: "TLS_DIR and TLS_CA_BASE64 are mutually exclusive",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			setProductionEnv(t, "", "")
			_ = os.Unsetenv("TLS_CERT_BASE64")
			_ = os.Unsetenv("TLS_KEY_BASE64")
			setOTLPEndpoints("https://otlp.example.com:4317")
			dir := filepath.Join(t.TempDir(), "missing")
			if !tt.noDir {
				dir = writeDir(t, tt.files)
			}
			_ = os.Setenv("TLS_DIR", dir)
			for k, v := range tt.env {
				_ = os.Setenv(k, v)
			}

			cfg, err := Load()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if diff := cmp.Diff(ptrTo(certPEM), cfg.Static.TLSCert); diff != "" {
				t.Errorf("TLSCert mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(ptrTo(keyPEM), cfg.Static.TLSKey); diff != "" {
				t.Errorf("TLSKey mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantCA, cfg.Static.TLSCA); diff != "" {
				t.Errorf("TLSCA mismatch (-want +got):\n%s", diff)
			}
			if len(cfg.Static.LegacyTLSEnvVars) != 0 {
				t.Errorf(
					"LegacyTLSEnvVars = %v, want none with TLS_DIR",
					cfg.Static.LegacyTLSEnvVars,
				)
			}
		})
	}
}

// TestLoad_LegacyTLSEnvVars checks the TLS_*_BASE64 variables still load, and
// that Load reports which were set so the connector can warn about them.
func TestLoad_LegacyTLSEnvVars(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	const caPEM = "-----BEGIN CERTIFICATE-----\nMIIBxxx\n-----END CERTIFICATE-----\n"

	tests := []struct {
		name string
		ca   bool
		want []string
	}{
		{name: "cert and key", want: []string{"TLS_CERT_BASE64", "TLS_KEY_BASE64"}},
		{
			name: "cert, key and CA",
			ca:   true,
			want: []string{"TLS_CERT_BASE64", "TLS_KEY_BASE64", "TLS_CA_BASE64"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearEnv()
			defer clearEnv()
			setProductionEnv(t, base64.StdEncoding.EncodeToString([]byte(certPEM)), keyPEM)
			setOTLPEndpoints("https://otlp.example.com:4317")
			if tt.ca {
				_ = os.Setenv("TLS_CA_BASE64", caPEM)
			}

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if diff := cmp.Diff(ptrTo(certPEM), cfg.Static.TLSCert); diff != "" {
				t.Errorf("TLSCert mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(ptrTo(keyPEM), cfg.Static.TLSKey); diff != "" {
				t.Errorf("TLSKey mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.want, cfg.Static.LegacyTLSEnvVars); diff != "" {
				t.Errorf("LegacyTLSEnvVars mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLoad_NoControllerTLSReportsNoLegacyVars(t *testing.T) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("ENV_NAME", "test")
	_ = os.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
	_ = os.Setenv("ENV_LEVEL", "development")
	_ = os.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(cfg.Static.LegacyTLSEnvVars) != 0 {
		t.Errorf("LegacyTLSEnvVars = %v, want none", cfg.Static.LegacyTLSEnvVars)
	}
}

// TestLoad_TLSDirKubeletLayout reads a directory laid out as the kubelet
// projects a Secret: each key a symlink through ..data into a timestamped
// directory that is swapped atomically on update.
func TestLoad_TLSDirKubeletLayout(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	dir := t.TempDir()
	version := filepath.Join(dir, "..2026_10_30_00_00_00.000000001")
	if err := os.Mkdir(version, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	for name, contents := range map[string]string{"tls.crt": certPEM, "tls.key": keyPEM} {
		if err := os.WriteFile(filepath.Join(version, name), []byte(contents), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := os.Symlink(filepath.Base(version), filepath.Join(dir, "..data")); err != nil {
		t.Fatalf("symlink ..data: %v", err)
	}
	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)); err != nil {
			t.Fatalf("symlink %s: %v", name, err)
		}
	}

	clearEnv()
	defer clearEnv()
	setProductionEnv(t, "", "")
	_ = os.Unsetenv("TLS_CERT_BASE64")
	_ = os.Unsetenv("TLS_KEY_BASE64")
	setOTLPEndpoints("https://otlp.example.com:4317")
	_ = os.Setenv("TLS_DIR", dir)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Static.TLSCert == nil || *cfg.Static.TLSCert != certPEM || cfg.Static.TLSKey == nil ||
		*cfg.Static.TLSKey != keyPEM {
		t.Fatal("TLS material not read through the ..data symlinks")
	}
	if cfg.Static.TLSCA != nil {
		t.Fatalf("TLSCA = %q, want unset", *cfg.Static.TLSCA)
	}
}

func TestLoad_TLSDirUnreadableKeyNamesFSGroup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files regardless of mode")
	}
	certPEM, keyPEM := generateTestKeyPair(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), []byte(certPEM), 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), []byte(keyPEM), 0o000); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}

	clearEnv()
	defer clearEnv()
	setProductionEnv(t, "", "")
	_ = os.Unsetenv("TLS_CERT_BASE64")
	_ = os.Unsetenv("TLS_KEY_BASE64")
	_ = os.Setenv("TLS_DIR", dir)

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "fsGroup") {
		t.Fatalf("Load() error = %v, want a permission error naming fsGroup", err)
	}
}

func TestDecodeCertificate(t *testing.T) {
	pemCert := "-----BEGIN CERTIFICATE-----\nMIIBxxx\n-----END CERTIFICATE-----"
	pemKey := "-----BEGIN EC PRIVATE KEY-----\nMIIByyy\n-----END EC PRIVATE KEY-----" //nolint:gosec // test fixture, not a real key
	nonPEM := "some-plain-value"

	b64Cert := base64.StdEncoding.EncodeToString([]byte(pemCert))
	b64Key := base64.StdEncoding.EncodeToString([]byte(pemKey))

	tests := []struct {
		name     string
		input    string
		expected *string
	}{
		{
			name:     "unset returns nil",
			input:    "",
			expected: nil,
		},
		{
			name:     "raw PEM cert is returned as-is",
			input:    pemCert,
			expected: ptrTo(pemCert),
		},
		{
			name:     "raw PEM key is returned as-is",
			input:    pemKey,
			expected: ptrTo(pemKey),
		},
		{
			name:     "base64-encoded PEM cert is decoded",
			input:    b64Cert,
			expected: ptrTo(pemCert),
		},
		{
			name:     "base64-encoded PEM key is decoded",
			input:    b64Key,
			expected: ptrTo(pemKey),
		},
		{
			name:     "non-PEM non-base64 value is returned as-is",
			input:    nonPEM,
			expected: ptrTo(nonPEM),
		},
		{
			name:     "invalid base64 is returned as-is",
			input:    "not!valid!base64!!!",
			expected: ptrTo("not!valid!base64!!!"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decodeCertificate(tt.input)

			if diff := cmp.Diff(tt.expected, got); diff != "" {
				t.Errorf("decodeCertificate() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestBuildClientTLSConfig(t *testing.T) {
	t.Run("nil when no client cert/key", func(t *testing.T) {
		got, err := BuildClientTLSConfig(Static{})
		if err != nil {
			t.Fatalf("BuildClientTLSConfig() error: %v", err)
		}
		if got != nil {
			t.Errorf("expected nil config when certs absent, got %+v", got)
		}
	})

	t.Run("error on malformed cert", func(t *testing.T) {
		_, err := BuildClientTLSConfig(Static{
			TLSCert: ptrTo("not a cert"),
			TLSKey:  ptrTo("not a key"),
		})
		if err == nil {
			t.Error("expected error for malformed cert, got nil")
		}
	})

}

func TestBuildClientTLSConfigUsesDefaultSystemRootsWithoutCustomCA(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	originalSystemCertPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) {
		t.Fatal("systemCertPool must not be called without a custom controller CA")
		return nil, nil
	}
	t.Cleanup(func() { systemCertPool = originalSystemCertPool })

	for _, tc := range []struct {
		name  string
		tlsCA *string
	}{
		{name: "nil", tlsCA: nil},
		{name: "empty", tlsCA: ptrTo("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tlsConfig, err := BuildClientTLSConfig(Static{
				TLSCert: ptrTo(certPEM),
				TLSKey:  ptrTo(keyPEM),
				TLSCA:   tc.tlsCA,
			})
			if err != nil {
				t.Fatalf("BuildClientTLSConfig() failed: %v", err)
			}
			if tlsConfig.RootCAs != nil {
				t.Error("expected nil RootCAs so TLS uses the default system trust store")
			}
		})
	}
}

func TestBuildClientTLSConfigExtendsSystemRootsWithCustomCA(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	systemRoot, _ := newTestRootCA(t, "fake system root", 1)
	customRoot, customPEM := newTestRootCA(t, "custom root", 2)
	systemRoots := x509.NewCertPool()
	systemRoots.AddCert(systemRoot)

	originalSystemCertPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return systemRoots, nil }
	t.Cleanup(func() { systemCertPool = originalSystemCertPool })

	customCA := string(customPEM)
	tlsConfig, err := BuildClientTLSConfig(Static{
		TLSCert: ptrTo(certPEM),
		TLSKey:  ptrTo(keyPEM),
		TLSCA:   &customCA,
	})
	if err != nil {
		t.Fatalf("BuildClientTLSConfig() failed: %v", err)
	}

	assertCertificateTrusted(t, systemRoot, tlsConfig.RootCAs)
	assertCertificateTrusted(t, customRoot, tlsConfig.RootCAs)
}

func TestBuildClientTLSConfigRejectsInvalidCustomCA(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	originalSystemCertPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return x509.NewCertPool(), nil }
	t.Cleanup(func() { systemCertPool = originalSystemCertPool })

	invalidCA := "not a PEM certificate"
	_, err := BuildClientTLSConfig(Static{
		TLSCert: ptrTo(certPEM),
		TLSKey:  ptrTo(keyPEM),
		TLSCA:   &invalidCA,
	})
	if err == nil || err.Error() != "failed to parse controller CA certificate" {
		t.Fatalf("expected invalid custom CA error, got %v", err)
	}
}

func TestBuildClientTLSConfigReturnsSystemCertPoolError(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	wantErr := errors.New("system trust store unavailable")
	originalSystemCertPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return nil, wantErr }
	t.Cleanup(func() { systemCertPool = originalSystemCertPool })

	_, customPEM := newTestRootCA(t, "custom root", 3)
	customCA := string(customPEM)
	_, err := BuildClientTLSConfig(Static{
		TLSCert: ptrTo(certPEM),
		TLSKey:  ptrTo(keyPEM),
		TLSCA:   &customCA,
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected system certificate pool error, got %v", err)
	}
	if got, want := err.Error(), "failed to load system certificate pool for controller TLS: system trust store unavailable"; got != want {
		t.Fatalf("error mismatch: got %q, want %q", got, want)
	}
}

func newTestRootCA(t *testing.T, commonName string, serial int64) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(1<<31, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test CA: %v", err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func assertCertificateTrusted(t *testing.T, cert *x509.Certificate, roots *x509.CertPool) {
	t.Helper()
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Errorf("expected %q to be trusted: %v", cert.Subject.CommonName, err)
	}
}

// clearEnv unsets every variable a setting is read from.
func clearEnv() {
	for _, f := range fields(&Static{}, &Runtime{}) {
		for name := range strings.SplitSeq(f.tag.Get("env"), ",") {
			_ = os.Unsetenv(name)
		}
	}
	_ = os.Unsetenv("TRAVERSAL_CONFIG_ENDPOINT")
}
