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
	// syncState is what sync knows of the settings' inputs. Only load, and
	// then the sync goroutine, use it, so it needs no lock.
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
// getenv. It does not start sync.
func load(ctx context.Context, getenv func(string) string) (*Config, error) {
	in := read(getenv)
	b, err := build(in)
	if err != nil {
		return nil, err
	}
	logWarnings(ctx, b.warnings)
	c := New(b.static, b.runtime)
	c.getenv = getenv
	c.syncState = syncState{latest: in, applied: in}
	return c, nil
}
