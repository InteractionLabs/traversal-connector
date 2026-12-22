// Package settings defines the connector's settings: every one is a field of
// Static or Runtime, below. Derive computes the ones that come from others,
// and Check refuses settings that cannot work. Package config reads them,
// from the environment and Traversal's overrides, and keeps them current.
package settings

import (
	"time"

	"github.com/InteractionLabs/traversal-connector/connector-lib/env"
	"github.com/InteractionLabs/traversal-connector/internal/redact"
)

// The fields of Static and Runtime are the connector's settings. Each one's
// tags say how package config reads and reports it:
//
//   - key: its name in reports, which is the path of its Helm value where it
//     has one, such as pipes.idleTimeout. Keys are a contract with the
//     control plane: renaming one orphans any override set under the old name.
//   - env: the environment variable it is read from; with several, the first
//     one set wins. Without one, only an override sets it.
//   - file:"true": the environment variable names a file, and the file's
//     contents are the value. The file is read again every
//     redaction.reloadInterval, and a change applies as any other would. An
//     override holds the contents.
//   - default: its value when unset. min and max bound it, in its own units.
//     A type with an UnmarshalText method reads its own value, and its
//     MarshalText method writes it for the report.
//   - required: startup fails when it is unset.
//   - ota:"override": Traversal may override it. Without it, it is locked.
//   - show: how it is reported; every setting has one. show:"plain": as it
//     is. show:"secret": only as set or unset. show:"url": without the URL's
//     userinfo, query and fragment, where URLs carry credentials; its path
//     is reported.
//   - invalid:"default": a value that does not parse, or is out of bounds,
//     runs the default, with a warning, and the report showing the local
//     value beside the default it runs.
//
// Without invalid:"default", such a value stops startup, naming the setting.
// The settings that have it ran their default on a bad value before the
// connector reported its config; once reports show no deployment depends on
// that, each can lose the tag.
//
// Untagged fields are computed from tagged ones by Derive and are not
// reported.

// Static settings are read once, at startup. An override to one applies at
// the next restart.
type Static struct {
	// Identity and the connection to Traversal.

	// ConnectorID identifies this deployment to Traversal. It is sent with
	// every tunnel and must match the client certificate.
	ConnectorID string `key:"connectorID"         env:"TRAVERSAL_CONNECTOR_ID"          required:"true" show:"plain"`
	// TraversalControllerURL is the edge controller's URL. Tunnels and the
	// config fetch go there.
	TraversalControllerURL string `key:"controllerURL"       env:"TRAVERSAL_CONTROLLER_URL"        required:"true" show:"url"`
	// TraversalControllerConnectTo is a curl --connect-to-style override that
	// changes only the TCP socket destination for controller connections. The
	// logical URL remains the source of the scheme, HTTP authority, path, TLS
	// SNI, and certificate verification identity.
	TraversalControllerConnectTo string `key:"controllerConnectTo" env:"TRAVERSAL_CONTROLLER_CONNECT_TO"                 show:"plain"`
	// EgressProxyURL is an http:// forward proxy for all egress to Traversal:
	// tunnels, the config fetch and telemetry export. HTTP/2 over a proxy
	// requires TLS, so it needs an https:// controller URL.
	EgressProxyURL string `key:"proxyURL"            env:"EGRESS_PROXY_URL"                                show:"url"`
	// EnvName is the customer's name for this environment, attached to the
	// connector's telemetry.
	EnvName string `key:"envName"             env:"ENV_NAME"                        required:"true" show:"plain" ota:"override"`
	// EnvLevel is production or development. Container images set
	// production; development relaxes production checks.
	EnvLevel env.EnvLevel `key:"envLevel"            env:"ENV_LEVEL"                                       show:"plain"                default:"development"`
	// EnvFile is a KEY=value file loaded into the environment before any
	// other setting is read, such as one Vault Agent writes.
	EnvFile string `key:"envFile"             env:"ENV_FILE"                                        show:"plain"`
	// HTTPPort serves the /healthz and /readyz probes.
	HTTPPort string `key:"httpPort"            env:"HTTP_PORT"                                       show:"plain"                default:"8080"`

	// mTLS to Traversal.

	// TLSDir holds the client certificate (tls.crt), its key (tls.key) and an
	// optional CA (ca.crt), as a kubernetes.io/tls Secret mounts them.
	TLSDir string `key:"controllerTLS.dir"        env:"TLS_DIR"         show:"plain"`
	// TLSCertBase64, TLSKeyBase64 and TLSCABase64 are the legacy way to pass
	// the same material, as raw or base64-encoded PEM. They put the private
	// key in the process environment.
	TLSCertBase64 string `key:"controllerTLS.certBase64" env:"TLS_CERT_BASE64" show:"secret"`
	TLSKeyBase64  string `key:"controllerTLS.keyBase64"  env:"TLS_KEY_BASE64"  show:"secret"`
	TLSCABase64   string `key:"controllerTLS.caBase64"   env:"TLS_CA_BASE64"   show:"secret"`
	// TLSCert, TLSKey and TLSCA are that PEM content, each nil when unset.
	// The CA's roots are added to the system trust store.
	TLSCert, TLSKey, TLSCA *string
	// LegacyTLSEnvVars names the TLS_*_BASE64 variables the material came
	// from, so the connector can warn while any is in use.
	LegacyTLSEnvVars []string

	// Telemetry.

	// DisableTelemetry stops all telemetry export. Traversal then cannot see
	// or support the connector. It is locked: overriding it to false would
	// turn export back on for a customer who opted out.
	DisableTelemetry bool `key:"disableTelemetry"     env:"TRAVERSAL_DISABLE_TELEMETRY"         default:"false"               invalid:"default" show:"plain"`
	// OTELServiceName is the service name on traces, metrics and logs.
	OTELServiceName string `key:"otel.serviceName"     env:"OTEL_SERVICE_NAME"                   default:"traversal-connector"                   show:"plain" ota:"override"`
	// ChartVersion is the version of the Helm chart that deployed the
	// connector, which the chart sets. It is attached to every signal and log
	// line beside the connector's own version. It is locked: it describes the
	// deployment, not a choice.
	ChartVersion string `key:"chartVersion"         env:"TRAVERSAL_CHART_VERSION"                                                             show:"plain"`
	// OTLPProtocol selects the exporters' transport: "grpc" or
	// "http/protobuf" is gRPC; "http/json" or "" is HTTP.
	OTLPProtocol string `key:"otel.protocol"        env:"OTEL_EXPORTER_OTLP_PROTOCOL"                                                         show:"plain" ota:"override"`
	// OTLPMetricsEndpoint, OTLPTracesEndpoint and OTLPLogsEndpoint are where
	// each kind of telemetry goes. Empty skips that export.
	// checkTelemetry decides which values are accepted.
	OTLPMetricsEndpoint string `key:"otel.metricsEndpoint" env:"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"                                                 show:"url"   ota:"override"`
	OTLPTracesEndpoint  string `key:"otel.tracesEndpoint"  env:"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"                                                  show:"url"   ota:"override"`
	OTLPLogsEndpoint    string `key:"otel.logsEndpoint"    env:"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"                                                    show:"url"   ota:"override"`
	// OTLPConnectTo changes only the TCP destination every direct OTLP
	// exporter dials, as TraversalControllerConnectTo does for the controller.
	OTLPConnectTo string `key:"otel.connectTo"       env:"OTEL_EXPORTER_OTLP_CONNECT_TO"                                                       show:"plain" ota:"override"`

	// Requests to customer systems.

	// RequestTimeout bounds one request to a customer system, and how long a
	// response waits for a redaction slot.
	RequestTimeout time.Duration `key:"requestTimeout"       env:"REQUEST_TIMEOUT"        default:"1m"   min:"1ns" ota:"override" invalid:"default" show:"plain"`
	// UpstreamTLSVerify checks customer systems' TLS certificates. false
	// accepts self-signed ones.
	UpstreamTLSVerify bool `key:"upstreamTLS.verify"   env:"UPSTREAM_TLS_VERIFY"    default:"true"                          invalid:"default" show:"plain"`
	// UpstreamTLSCAFile and UpstreamTLSCABase64 are extra CA certificates
	// trusted for customer systems; set at most one.
	UpstreamTLSCAFile   string `key:"upstreamTLS.caFile"   env:"UPSTREAM_TLS_CA_FILE"                                                             show:"plain"`
	UpstreamTLSCABase64 string `key:"upstreamTLS.caBase64" env:"UPSTREAM_TLS_CA_BASE64"                                                           show:"secret"`
	// UpstreamTLSCA is that PEM content, added to the system trust store; nil
	// when unset.
	UpstreamTLSCA *string
	// UpstreamTLSCertFile and UpstreamTLSKeyFile name the PEM client
	// certificate and private key presented for mTLS to customer systems.
	// Both must be set together, or neither.
	UpstreamTLSCertFile string `key:"upstreamTLS.certFile" env:"UPSTREAM_TLS_CERT_FILE"                                                           show:"plain"`
	UpstreamTLSKeyFile  string `key:"upstreamTLS.keyFile"  env:"UPSTREAM_TLS_KEY_FILE"                                                            show:"plain"`
	// UpstreamTLSCert and UpstreamTLSKey are that PEM content; nil when unset.
	UpstreamTLSCert, UpstreamTLSKey *string

	// Tunnels and pipes.

	// TunnelCount is how many tunnels each pod keeps open to Traversal.
	TunnelCount int `key:"pipes.tunnelCount"         env:"TRAVERSAL_TUNNELS_COUNT"               default:"2"   min:"1" max:"8"    ota:"override" show:"plain"`
	// MaxPipes caps the pipes one pod holds open at once, across its tunnels.
	// It also sets each tunnel's HTTP/2 stream limit when the tunnel
	// connects, so a change applies at restart.
	MaxPipes int `key:"pipes.maxPipes"            env:"TRAVERSAL_PIPES_MAX"                   default:"200" min:"1" max:"4096" ota:"override" show:"plain"`
	// TunnelsConnectTo is a host:port tunnels dial instead of the
	// controller's host, such as a private endpoint. It defaults to
	// TraversalControllerConnectTo.
	TunnelsConnectTo string `key:"pipes.tunnelsConnectTo"    env:"TRAVERSAL_TUNNELS_CONNECT_TO"                                                          show:"plain"`
	// ForbiddenCIDRs are comma-separated IP ranges pipes may never reach,
	// beside a built-in list.
	ForbiddenCIDRs string `key:"pipes.forbiddenCIDRs"      env:"TRAVERSAL_PIPES_FORBIDDEN_CIDRS"                                                       show:"plain"`
	// PipesEgressProxy is an http:// forward proxy pipes reach customer
	// systems through.
	PipesEgressProxy string `key:"pipes.egressProxy"         env:"TRAVERSAL_PIPES_EGRESS_PROXY"                                                          show:"url"`
	// PipesEgressProxyResolves, true or false, lets the proxy resolve host
	// names. Unset, it is true for a proxy from HTTPS_PROXY or HTTP_PROXY and
	// false otherwise, so it has no default here.
	PipesEgressProxyResolves string `key:"pipes.egressProxyResolves" env:"TRAVERSAL_PIPES_EGRESS_PROXY_RESOLVES"                                                 show:"plain"`
	// HTTPSProxy, HTTPProxy and NoProxy are the older way to set the pipes'
	// proxy, used only when PipesEgressProxy is unset.
	HTTPSProxy string `key:"httpsProxy"                env:"HTTPS_PROXY,https_proxy"                                                               show:"url"`
	HTTPProxy  string `key:"httpProxy"                 env:"HTTP_PROXY,http_proxy"                                                                 show:"url"`
	NoProxy    string `key:"noProxy"                   env:"NO_PROXY,no_proxy"                                                                     show:"plain"`
	// CapabilityRoots are Traversal's root certificates. A pipe opens only for
	// a capability signed by a key they certify.
	CapabilityRoots string `key:"pipes.trustedRoots"        env:"TRAVERSAL_CAPABILITY_ROOTS"                                                            show:"secret"`
	// CapabilityKeys are public keys that may sign capabilities directly,
	// with CapabilityIssuer the issuer their capabilities must name.
	CapabilityKeys   string `key:"pipes.capabilityKeys"      env:"TRAVERSAL_CAPABILITY_KEYS"                                                             show:"secret"`
	CapabilityIssuer string `key:"pipes.capabilityIssuer"    env:"TRAVERSAL_CAPABILITY_ISSUER"                                                           show:"plain"`

	// Redaction.

	// MaxConcurrentRedactions is how many covered responses one pod buffers
	// and redacts at once. Each may hold the response size limit on the wire
	// and the decoded size limit in memory.
	MaxConcurrentRedactions int64 `key:"redaction.maxConcurrent" env:"TRAVERSAL_REDACTION_MAX_CONCURRENT" default:"8" min:"1" max:"1024" ota:"override" show:"plain"`

	// Config overrides.

	// ConfigEnabled turns on fetching Traversal's overrides of these settings
	// (package config). It is the customer's off switch.
	ConfigEnabled bool `key:"configUpdates.enabled" env:"TRAVERSAL_CONFIG_ENABLED" default:"false" show:"plain"`

	// Kubernetes and the Go runtime.

	// MemoryLimitBytes is the pod's memory limit. Go's garbage collector is
	// told to stay under 90% of it, unless GoMemLimit is set.
	MemoryLimitBytes string `key:"memoryLimitBytes" env:"TRAVERSAL_MEMORY_LIMIT_BYTES" show:"plain"`
	// GoMemLimit is Go's own memory limit, read by the runtime itself.
	GoMemLimit string `key:"goMemLimit"       env:"GOMEMLIMIT"                   show:"plain"`

	// Stopping.

	// TerminationGracePeriodSeconds is the pod's termination grace period,
	// which the chart sets in the pod spec too. The drain is this less 15 s,
	// what a stop needs after the drain, hence the minimum. It is locked: it
	// must match the pod spec.
	TerminationGracePeriodSeconds int `key:"terminationGracePeriodSeconds" env:"TRAVERSAL_TERMINATION_GRACE_PERIOD_SECONDS" min:"16"  max:"86400" show:"plain"`
	// PipesDrainGrace is the longest a stopping connector waits for requests
	// in flight before it ends their pipes; an idle connector stops at once.
	// Unset, it is what TerminationGracePeriodSeconds leaves, or 30s. A longer
	// value is capped to that. It is locked, as the termination grace bounds it.
	PipesDrainGrace time.Duration `key:"pipes.drainGrace"              env:"TRAVERSAL_PIPES_DRAIN_GRACE"                min:"1ns"             show:"plain"`
}

// Runtime settings are read where they are used, such as once per pipe or
// request, so a new value applies to the next one. Every Runtime setting is
// overridable.
type Runtime struct {
	// PipeMaxLifetime closes a pipe after this long, even if it is busy. 0
	// is no limit.
	PipeMaxLifetime time.Duration `key:"pipes.maxLifetime"                    env:"TRAVERSAL_PIPES_MAX_LIFETIME"            default:"4h"   min:"0s"  ota:"override" show:"plain"`
	// PipeIdleTimeout closes a pipe that has carried no request for this
	// long. 0 is no limit.
	PipeIdleTimeout time.Duration `key:"pipes.idleTimeout"                    env:"TRAVERSAL_PIPES_IDLE_TIMEOUT"            default:"15m"  min:"0s"  ota:"override" show:"plain"`
	// PipeMaxStreams is how many requests one pipe carries at once.
	PipeMaxStreams int `key:"pipes.pipeMaxStreams"                 env:"TRAVERSAL_PIPES_MAX_STREAMS"             default:"100"  min:"1"   ota:"override" show:"plain" max:"1000"`
	// PipeStreamWindowKB and PipeConnectionWindowKB are a pipe's HTTP/2 flow
	// control windows, for one request and for the whole pipe. They nest in
	// the tunnel stream's own window, so a larger one only buffers more.
	PipeStreamWindowKB     int `key:"pipes.pipeStreamWindowKB"             env:"TRAVERSAL_PIPES_STREAM_WINDOW_KB"        default:"256"  min:"1"   ota:"override" show:"plain" max:"16384"`
	PipeConnectionWindowKB int `key:"pipes.pipeConnectionWindowKB"         env:"TRAVERSAL_PIPES_CONNECTION_WINDOW_KB"    default:"1024" min:"1"   ota:"override" show:"plain" max:"65536"`
	// MaxRequestBodySizeMB bounds a request body sent to a customer system.
	// 0 or less is no limit.
	MaxRequestBodySizeMB int64 `key:"maxRequestBodySizeMB"                 env:"MAX_REQUEST_BODY_SIZE_MB"                default:"32"             ota:"override" show:"plain"             invalid:"default"`
	// MaxResponseBodySizeMB bounds a response read from a customer system,
	// before decoding, on every path. A buffered response is held whole in
	// memory, so there is always a limit.
	MaxResponseBodySizeMB int64 `key:"maxResponseBodySizeMB"                env:"MAX_RESPONSE_BODY_SIZE_MB"               default:"32"   min:"1"   ota:"override" show:"plain"             invalid:"default"`
	// MaxDecodedResponseBodySizeMB bounds how large a compressed response may
	// grow when decoded to redact. It cannot be derived from the compressed
	// length: gzip's size trailer is modulo 2^32 and written by the same
	// upstream. A gzip body can expand by orders of magnitude, so the default
	// is far above the wire limit's.
	MaxDecodedResponseBodySizeMB int64 `key:"maxDecodedResponseBodySizeMB"         env:"MAX_DECODED_RESPONSE_BODY_SIZE_MB"       default:"256"  min:"1"   ota:"override" show:"plain"             invalid:"default"`
	// UncoveredStreamMaxLifetime ends, while any redaction rules exist, a
	// long-lived response (an event stream, a gRPC stream, an upgraded
	// connection) from a host no rule covers. Coverage is decided when a
	// request is sent, so a rule added later reaches such a stream only once
	// its client reopens it. 0 is no limit.
	UncoveredStreamMaxLifetime time.Duration `key:"redaction.uncoveredStreamMaxLifetime" env:"TRAVERSAL_UNCOVERED_STREAM_MAX_LIFETIME" default:"15m"  min:"0s"  ota:"override" show:"plain"`
	// RedactionRules are the rules responses are redacted by, from the rules
	// file REDACTION_RULES_FILE names (redact.Rules.UnmarshalText).
	RedactionRules redact.Rules `key:"redaction.rules"                      env:"REDACTION_RULES_FILE"                                             ota:"override" show:"plain"                               file:"true"`
	// RedactionReloadInterval is how often files settings are read from, such
	// as the rules file, are read again.
	RedactionReloadInterval time.Duration `key:"redaction.reloadInterval"             env:"REDACTION_RELOAD_INTERVAL"               default:"10s"  min:"1ns" ota:"override" show:"plain"             invalid:"default"`
	// ConfigRefreshInterval is how often overrides are fetched, plus up to
	// 10% random delay. Only Traversal sets it.
	ConfigRefreshInterval time.Duration `key:"configUpdates.refreshInterval"                                                      default:"30s"  min:"1ns" ota:"override" show:"plain" max:"24h"`
}
