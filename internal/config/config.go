// Package config loads the connector's settings, defined in package
// settings, and keeps them current while the connector runs.
package config

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/joho/godotenv"
	"go.opentelemetry.io/otel"

	otlp "github.com/InteractionLabs/traversal-connector/connector-lib/telemetry"
	"github.com/InteractionLabs/traversal-connector/internal/config/overrides"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
	"github.com/InteractionLabs/traversal-connector/internal/telemetry"
)

// instrumentationName names the config package's meter.
const instrumentationName = "traversal-connector/config"

// Config is the connector's settings. The Config Load returns keeps its
// Runtime settings current while the connector runs (sync.go).
//
// Runtime updates apply whole or not at all. Failed updates generate a
// warning and do not kill the connector.
type Config struct {
	// Static settings that never change while the process runs.
	Static settings.Static
	// Runtime settings that may update while the process runs.
	runtime atomic.Pointer[settings.Runtime]

	// getenv reads the environment the settings come from. It is nil in a
	// Config from New, which never syncs.
	getenv func(string) string
	// fetch gets the overrides file; nil with TRAVERSAL_CONFIG_ENABLED off.
	fetch *overrides.Fetcher

	// mu guards syncState after load sets it: the sync goroutine writes it,
	// and the refused gauge and Describe read it. The sync goroutine stores
	// runtime under it too, so a report pairs the Runtime settings with the
	// state they were built from.
	mu sync.Mutex
	// syncState is what sync knows of the settings' inputs.
	syncState syncState
}

// Constructs a Config object. This constructor is exported for tests.
// Use Load to get a Config in production.
func New(s settings.Static, r settings.Runtime) *Config {
	c := &Config{Static: s}
	c.runtime.Store(&r)
	return c
}

// Runtime is a snapshot of the current live runtime settings.
func (c *Config) Runtime() *settings.Runtime { return c.runtime.Load() }

// Loads connector settings from the environment or applies default values,
// then keeps the Runtime settings current until ctx is done.
// If TRAVERSAL_CONFIG_ENABLED is set, it also fetches config overrides from
// the control-plane and applies them. Remote overrides are applied before
// Load returns and are periodically refreshed thereafter.
func Load(ctx context.Context) (*Config, error) {
	if envFile := os.Getenv("ENV_FILE"); envFile != "" {
		if err := godotenv.Load(envFile); err != nil {
			return nil, fmt.Errorf("load ENV_FILE %s: %w", envFile, err)
		}
	}
	// Best-effort load of ./.env for local development. Missing file is fine.
	if err := godotenv.Load(); err != nil {
		slog.Debug("no ./.env file loaded", "error", err)
	}

	cfg, err := load(ctx, os.Getenv)
	if err != nil {
		return nil, err
	}
	go cfg.sync(ctx)
	return cfg, nil
}

// load is the Config the connector starts on, with its settings built from
// getenv. With TRAVERSAL_CONFIG_ENABLED it fetches Traversal's overrides
// first, and fails closed: a failed fetch, a file it cannot read, or
// overrides that do not build stop startup, since starting without them
// could undo a fix or drop redaction rules. It does not start sync.
func load(ctx context.Context, getenv func(string) string) (*Config, error) {
	var (
		fetch     *overrides.Fetcher
		o         overrides.File
		fetchedAt time.Time
	)
	// The local settings must build on their own: the fetch needs some of
	// them, such as the controller URL.
	in := read(getenv, overrides.File{})
	b, err := build(in)
	if err != nil {
		return nil, err
	}
	if b.static.ConfigEnabled {
		if fetch, err = overrides.NewFetcher(b.static); err != nil {
			return nil, fmt.Errorf("config overrides: %w", err)
		}
		if o, _, err = fetch.Fetch(ctx); err != nil {
			return nil, fmt.Errorf("fetch config overrides: %w "+
				"(TRAVERSAL_CONFIG_ENABLED=false starts without them)", err)
		}
		fetchedAt = fetch.LastSuccess()
		logOverrides(ctx, o)
		in = read(getenv, o)
		if b, err = build(in); err != nil {
			return nil, fmt.Errorf("config overrides refused: %w "+
				"(TRAVERSAL_CONFIG_ENABLED=false starts without them)", err)
		}
	}
	logWarnings(ctx, b.warnings)
	c := New(b.static, b.runtime)
	c.getenv, c.fetch = getenv, fetch
	c.syncState = syncState{latest: in, applied: in, overrides: o,
		appliedRevision: o.Revision, pending: b.static, fetchedAt: fetchedAt}

	err = otlp.NewObservableGauge(otel.Meter(instrumentationName), telemetry.MetricConfigRefused,
		func() int64 {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.syncState.refused {
				return 1
			}
			return 0
		})
	if err != nil {
		return nil, fmt.Errorf("config refused metric: %w", err)
	}
	return c, nil
}
