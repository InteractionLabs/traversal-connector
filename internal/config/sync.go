package config

import (
	"context"
	"log/slog"
	"maps"
	"time"
)

// syncer reads the settings for Load, then keeps the Config's Runtime
// settings current while the connector runs
//
// runtime updates apply whole or not at all.  Failed updates
// generate a warning and do not kill the connector.
type syncer struct {
	cfg    *Config
	getenv func(string) string

	// latest are the inputs last built, applied or refused, so inputs that
	// have not changed are not built, or warned about, again.
	latest inputs
	// applied are the inputs the running settings were built from.
	applied inputs
}

// newSyncer builds the settings the connector starts on.
func newSyncer(ctx context.Context, getenv func(string) string) (*syncer, error) {
	s := &syncer{getenv: getenv}
	in := read(getenv)
	b, err := build(in)
	if err != nil {
		return nil, err
	}
	logWarnings(ctx, b.warnings)
	s.cfg, s.latest, s.applied = New(b.static, b.runtime), in, in
	return s, nil
}

// run keeps the Runtime settings current until ctx is done. It reads the
// interval from the Runtime settings then current, so a new interval applies
// from the next wait.
func (s *syncer) run(ctx context.Context) {
	reread := time.NewTimer(s.cfg.Runtime().RedactionReloadInterval)
	defer reread.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-reread.C:
			s.apply(ctx)
			reread.Reset(s.cfg.Runtime().RedactionReloadInterval)
		}
	}
}

// apply reads the settings' inputs again and, if they changed, builds them.
// New settings that build apply. Ones that do not are refused, and the
// running settings stay.
func (s *syncer) apply(ctx context.Context) {
	in := read(s.getenv)
	if maps.Equal(in, s.latest) {
		return
	}
	s.latest = in
	next, err := build(in)
	if err != nil {
		slog.WarnContext(ctx, "settings refused; keeping the running ones", "error", err)
		return
	}
	if keys := changed(s.applied, in); len(keys) > 0 {
		slog.InfoContext(ctx, "settings changed", "keys", keys)
	}
	s.applied = in
	s.cfg.runtime.Store(&next.runtime)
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
