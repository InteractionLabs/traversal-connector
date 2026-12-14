package config

import (
	"context"
	"log/slog"
	"maps"
	"time"
)

// syncState is what sync knows of the settings' inputs.
type syncState struct {
	// latest are the inputs last built, applied or refused.
	latest inputs
	// applied are the inputs the running settings were built from.
	applied inputs
	// refused is whether latest were refused.
	refused bool
}

// sync keeps the Runtime settings current until ctx is done. It reads the
// interval from the Runtime settings then current, so a new interval applies
// from the next wait.
func (c *Config) sync(ctx context.Context) {
	reread := time.NewTimer(c.Runtime().RedactionReloadInterval)
	defer reread.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-reread.C:
			c.apply(ctx)
			reread.Reset(c.Runtime().RedactionReloadInterval)
		}
	}
}

// apply reads the settings' inputs again and, if they changed, builds them.
// New settings that build apply. Ones that do not are refused, and the
// running settings stay. Refused inputs are built again at every reread,
// warned about only once, as build also reads files the inputs do not hold,
// such as the TLS certificates.
func (c *Config) apply(ctx context.Context) {
	in := read(c.getenv)
	unchanged := maps.Equal(in, c.syncState.latest)
	if unchanged && !c.syncState.refused {
		return
	}
	c.syncState.latest = in
	next, err := build(in)
	if err != nil {
		if !unchanged {
			slog.WarnContext(ctx, "settings refused; keeping the running ones", "error", err)
		}
		c.syncState.refused = true
		return
	}
	if keys := changed(c.syncState.applied, in); len(keys) > 0 {
		slog.InfoContext(ctx, "settings changed", "keys", keys)
	}
	c.syncState.applied = in
	c.syncState.refused = false
	c.runtime.Store(&next.runtime)
	logWarnings(ctx, next.warnings)
}

// changed are the keys whose inputs differ in a and b.
func changed(a, b inputs) []string {
	var keys []string
	for _, f := range fields(&built{}) {
		if a[f.key()] != b[f.key()] {
			keys = append(keys, f.key())
		}
	}
	return keys
}

// logWarnings logs what build accepted that may not be what was meant.
func logWarnings(ctx context.Context, warnings []error) {
	for _, w := range warnings {
		slog.WarnContext(ctx, "config warning", "warning", w)
	}
}
