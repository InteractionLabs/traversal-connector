// Package configtest builds connector configs for tests.
package configtest

import (
	"testing"
	"time"

	"github.com/InteractionLabs/traversal-connector/internal/config"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
	"github.com/InteractionLabs/traversal-connector/internal/redact"
)

// New is a Config whose settings the connector's tests rely on start at
// their defaults in package settings, as edit changes them.
func New(edit func(*settings.Static, *settings.Runtime)) *config.Config {
	s := settings.Static{
		RequestTimeout:          time.Minute,
		UpstreamTLSVerify:       true,
		TunnelCount:             2,
		MaxPipes:                200,
		MaxConcurrentRedactions: 8,
	}
	r := settings.Runtime{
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

// Rules is rules compiled, as a Runtime's RedactionRules; t fails if they do
// not compile.
func Rules(t testing.TB, rules ...redact.Rule) redact.Rules {
	t.Helper()
	compiled, err := redact.Compile(redact.RulesFile{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}
