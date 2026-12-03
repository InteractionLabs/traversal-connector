package redact

import (
	"fmt"
	"log/slog"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"

	"github.com/InteractionLabs/traversal-connector/internal/telemetry"
)

const (
	instrumentationName = "traversal-connector/redact"
	attrRuleName        = "redaction_rule"
)

// ruleMetrics are the per-rule instruments, shared by every Rules. Nil when
// they could not be made: redaction then runs without them.
var ruleMetrics = sync.OnceValue(func() *redactorMetrics {
	m, err := initRedactorMetrics()
	if err != nil {
		slog.Warn("failed to initialize redactor metrics, continuing without metrics", "error", err)
	}
	return m
})

type redactorMetrics struct {
	latencyPerByte metric.Float64Histogram
	hitsTotal      metric.Int64Counter
}

func initRedactorMetrics() (*redactorMetrics, error) {
	meter := otel.Meter(instrumentationName)

	latencyPerByte, err := meter.Float64Histogram(
		telemetry.MetricRedactionLatencyPerByte,
		metric.WithDescription("Per-rule redaction latency per input byte"),
		metric.WithUnit("ms/By"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create redaction latency per byte histogram: %w", err)
	}

	hitsTotal, err := meter.Int64Counter(
		telemetry.MetricRedactionHitsTotal,
		metric.WithDescription("Redactions applied, counted per rule"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create redaction hits counter: %w", err)
	}

	return &redactorMetrics{latencyPerByte: latencyPerByte, hitsTotal: hitsTotal}, nil
}
