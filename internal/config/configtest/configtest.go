// Package configtest builds connector configs for tests.
package configtest

import (
	"time"

	"github.com/InteractionLabs/traversal-connector/internal/config"
)

// New is a Config whose settings the connector's tests rely on start at
// their defaults in settings.go, as edit changes them.
func New(edit func(*config.Static, *config.Runtime)) *config.Config {
	s := config.Static{
		RequestTimeout:          time.Minute,
		UpstreamTLSVerify:       true,
		TunnelCount:             2,
		MaxPipes:                200,
		MaxConcurrentRedactions: 8,
	}
	r := config.Runtime{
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
	edit(&s, &r)
	return config.New(s, r)
}
