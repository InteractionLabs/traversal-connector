// Package config loads the connector's settings, defined in package
// settings, and keeps them current while the connector runs.
package config

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"

	"github.com/joho/godotenv"

	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
)

// Config is the connector's settings.
type Config struct {
	// Static settings that never change while the process runs.
	Static settings.Static
	// Runtime settings that may update while the process runs.
	runtime atomic.Pointer[settings.Runtime]
	// view is where the settings came from, for Describe, as the syncer last
	// published it; nil for a Config from New.
	view atomic.Pointer[view]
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

// Loads connector settings from the environment or applies default values.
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

	s, err := newSyncer(ctx, os.Getenv)
	if err != nil {
		return nil, err
	}
	go s.run(ctx)
	return s.cfg, nil
}
