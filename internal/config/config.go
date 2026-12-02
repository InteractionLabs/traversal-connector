package config

import (
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"

	"github.com/joho/godotenv"
)

// Config is the connector's settings.
type Config struct {
	// Static settings never change while the process runs.
	Static Static

	runtime atomic.Pointer[Runtime]
}

// New is a Config with these settings. Load is how the connector gets one;
// tests build them with New.
func New(s Static, r Runtime) *Config {
	c := &Config{Static: s}
	c.runtime.Store(&r)
	return c
}

// Defaults is every setting at its default, with required ones left empty.
// It is for tests that build a Config with New; the connector uses Load.
func Defaults() (Static, Runtime) {
	var s Static
	var r Runtime
	_, _ = fill(func(string) string { return "" }, &s, &r) // only required ones fail
	return s, r
}

// Runtime is the current live settings. Read it once at the start of a pipe
// or request and use that snapshot until it ends. Never keep it longer, and
// never modify it: a new value replaces the whole snapshot.
func (c *Config) Runtime() *Runtime { return c.runtime.Load() }

// Load reads the settings from the environment, with defaults for any unset,
// and checks them. It fails when a required setting is missing, any is
// invalid, or the settings conflict. A setting with invalid:"default" runs its
// default instead of failing.
func Load() (*Config, error) {
	// If ENV_FILE is set, load KEY=value pairs from that path into the process
	// environment. Useful for deployments that inject secrets as a dotenv-
	// formatted file (e.g. Vault Agent writing to a mounted path).
	if envFile := os.Getenv("ENV_FILE"); envFile != "" {
		if err := godotenv.Load(envFile); err != nil {
			return nil, fmt.Errorf("load ENV_FILE %s: %w", envFile, err)
		}
	}
	// Best-effort load of ./.env for local development. Missing file is fine.
	if err := godotenv.Load(); err != nil {
		slog.Debug("no ./.env file loaded", "error", err)
	}

	var s Static
	var r Runtime
	ignored, err := fill(os.Getenv, &s, &r)
	if err != nil {
		return nil, err
	}
	if err := derive(&s); err != nil {
		return nil, err
	}
	if err := check(s); err != nil {
		return nil, err
	}
	for _, err := range ignored {
		slog.Warn("invalid setting ignored; running its default", "error", err)
	}
	return New(s, r), nil
}
