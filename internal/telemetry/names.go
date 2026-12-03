// Package telemetry is the connector's own telemetry: its span and metric
// names and how errors are reduced before they reach a span. Exporter
// setup is connector-lib/telemetry.
package telemetry

// Span names emitted by the traversal connector.
const (
	SpanUpstreamHTTP = "executor.upstream_http"
)

// Metric names emitted by the traversal connector.
const (
	MetricConfigRefreshTotal           = "connector.config_refresh_total"
	MetricConfigRefused                = "connector.config_refused"
	MetricConfigRuleCount              = "connector.config_rule_count"
	MetricConfigStaleness              = "connector.config_staleness_seconds"
	MetricUpstreamRequestsTotal        = "connector.upstream_requests_total"
	MetricUpstreamLatency              = "connector.upstream_latency"
	MetricRedactionLatencyPerByte      = "connector.redaction_latency_per_byte"
	MetricRedactionHitsTotal           = "connector.redaction_hits_total"
	MetricResponseContentEncodingTotal = "connector.response_content_encoding_total"
	MetricResponseRefusalsTotal        = "connector.response_refusals_total"
	MetricDecodedResponseBodySize      = "connector.decoded_response_body_size"
	// Raw pipes (internal/pipeserver).
	MetricRawTunnelsUp       = "connector.raw_tunnels_up"
	MetricRawTunnelDialTotal = "connector.raw_tunnel_dial_total"
	MetricRawPipeOpenTotal   = "connector.raw_pipe_open_total"
	MetricRawPipes           = "connector.raw_pipes"
	MetricRawPipeEndTotal    = "connector.raw_pipe_end_total"
	MetricRawPipeBytes       = "connector.raw_pipe_bytes_total"
	MetricCapabilityTrust    = "connector.capability_trust"
	// MetricDrainDuration is how long a stopping connector's drain took, by
	// outcome (complete or timeout); MetricDrainRequestsCutTotal counts the
	// requests still in flight when the drain's grace ran out.
	MetricDrainDuration         = "connector.drain_duration_seconds"
	MetricDrainRequestsCutTotal = "connector.drain_requests_cut_total"
	// MetricEgressProxyUnresolvedDialTotal counts dials handed to the egress
	// proxy, by target_kind: hostname (the proxy resolves it, so the
	// connector's address floor did not see its addresses) or ip.
	MetricEgressProxyUnresolvedDialTotal = "connector.egress_proxy_unresolved_dial_total"
)
