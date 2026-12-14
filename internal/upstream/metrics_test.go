package upstream

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
)

// TestUpstreamLatencyBucketsCoverRequestTimeout guards against the histogram
// ceiling drifting below the default request timeout, which would collapse
// slow requests into +Inf and flatten p95/p99 on the connector-health dashboard.
func TestUpstreamLatencyBucketsCoverRequestTimeout(t *testing.T) {
	if !slices.IsSorted(upstreamLatencyBucketsMs) {
		t.Fatalf("buckets must be sorted ascending: %v", upstreamLatencyBucketsMs)
	}
	got := upstreamLatencyBucketsMs[len(upstreamLatencyBucketsMs)-1]
	field, _ := reflect.TypeFor[settings.Static]().FieldByName("RequestTimeout")
	timeout, err := time.ParseDuration(field.Tag.Get("default"))
	if err != nil {
		t.Fatal(err)
	}
	want := float64(timeout.Milliseconds())
	if got != want {
		t.Fatalf("highest finite bucket = %vms, want %vms (REQUEST_TIMEOUT's default)", got, want)
	}
}
