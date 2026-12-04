package config

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"time"

	"go.opentelemetry.io/otel"

	otlp "github.com/InteractionLabs/traversal-connector/connector-lib/telemetry"
	"github.com/InteractionLabs/traversal-connector/internal/config/overrides"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
	"github.com/InteractionLabs/traversal-connector/internal/telemetry"
)

// instrumentationName names the config package's meter.
const instrumentationName = "traversal-connector/config"

// syncer reads the settings for Load, then keeps the Config's Runtime
// settings current while the connector runs
//
// runtime updates apply whole or not at all.  Failed updates
// generate a warning and do not kill the connector.
type syncer struct {
	cfg *Config
	// fetch gets the overrides file; nil with TRAVERSAL_CONFIG_ENABLED off.
	fetch *overrides.Fetcher

	// latest are the inputs last built, applied or refused, so inputs that
	// have not changed are not built, or warned about, again.
	latest inputs
	// applied are the inputs the running settings were built from.
	applied inputs

	// view is the rest of its state, which it publishes for Describe.
	view
}

// view is where the running settings came from, and what a restart would
// change, as Describe reports them.
type view struct {
	getenv func(string) string
	// overrides are the last overrides file fetched, applied or refused.
	overrides overrides.File
	// pending are the Static settings applied built: what a restart would run.
	pending settings.Static
	// refused is whether latest were refused.
	refused bool
}

// publish shows Describe and the refused gauge the syncer's view. They run
// on other goroutines, so each gets a copy, as with the Runtime settings. A
// report taken during an update may pair the new Runtime settings with the
// old view; the next one will not.
func (s *syncer) publish() {
	v := s.view
	s.cfg.view.Store(&v)
}

// newSyncer builds the settings the connector starts on. With
// TRAVERSAL_CONFIG_ENABLED it fetches Traversal's overrides first, and fails
// closed: a failed fetch, a file it cannot read, or overrides that do not
// build stop startup, since starting without them could undo a fix or drop
// redaction rules.
func newSyncer(ctx context.Context, getenv func(string) string) (*syncer, error) {
	s := &syncer{view: view{getenv: getenv}}
	// The local settings must build on their own: the fetch needs some of
	// them, such as the controller URL.
	in := read(getenv, overrides.File{})
	b, err := build(in)
	if err != nil {
		return nil, err
	}
	if b.static.ConfigEnabled {
		if s.fetch, err = overrides.NewFetcher(b.static); err != nil {
			return nil, fmt.Errorf("config overrides: %w", err)
		}
		if s.overrides, _, err = s.fetch.Fetch(ctx); err != nil {
			return nil, fmt.Errorf("fetch config overrides: %w "+
				"(TRAVERSAL_CONFIG_ENABLED=false starts without them)", err)
		}
		logOverrides(ctx, s.overrides)
		in = read(getenv, s.overrides)
		if b, err = build(in); err != nil {
			return nil, fmt.Errorf("config overrides refused: %w "+
				"(TRAVERSAL_CONFIG_ENABLED=false starts without them)", err)
		}
	}
	logWarnings(ctx, b.warnings)
	s.cfg, s.latest, s.applied, s.pending = New(b.static, b.runtime), in, in, b.static
	s.publish()

	err = otlp.NewObservableGauge(otel.Meter(instrumentationName), telemetry.MetricConfigRefused,
		func() int64 {
			if s.cfg.view.Load().refused {
				return 1
			}
			return 0
		})
	if err != nil {
		return nil, fmt.Errorf("config refused metric: %w", err)
	}
	return s, nil
}

// run keeps the Runtime settings current until ctx is done. It reads each
// interval from the Runtime settings then current, so a new interval applies
// from the next wait.
func (s *syncer) run(ctx context.Context) {
	reread := time.NewTimer(s.cfg.Runtime().RedactionReloadInterval)
	defer reread.Stop()
	refresh := time.NewTimer(jitter(s.cfg.Runtime().ConfigRefreshInterval))
	defer refresh.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-reread.C:
			s.apply(ctx)
			reread.Reset(s.cfg.Runtime().RedactionReloadInterval)
		case <-refresh.C:
			s.refresh(ctx)
			refresh.Reset(jitter(s.cfg.Runtime().ConfigRefreshInterval))
		}
	}
}

// jitter is d plus up to 10% more, at random, so a fleet of connectors does
// not fetch in step.
func jitter(d time.Duration) time.Duration {
	return d + rand.N(d/10+1) //nolint:gosec // Poll jitter is not a secret.
}

// refresh fetches the overrides and, if they changed, applies them. A failed
// fetch, or a file the connector cannot read, keeps the running settings.
func (s *syncer) refresh(ctx context.Context) {
	if s.fetch == nil {
		return // TRAVERSAL_CONFIG_ENABLED is off.
	}
	o, changed, err := s.fetch.Fetch(ctx)
	if err != nil {
		if ctx.Err() == nil {
			slog.WarnContext(ctx, "config overrides refresh failed; keeping the running settings",
				"error", err)
		}
		return
	}
	if !changed {
		return
	}
	logOverrides(ctx, o)
	s.overrides = o
	s.apply(ctx)
}

// apply reads the settings' inputs again and, if they changed, builds them.
// New settings that build apply: their Runtime part now, their Static part
// at the next restart. Ones that do not are refused, and the running
// settings stay.
func (s *syncer) apply(ctx context.Context) {
	defer s.publish() // even when the inputs have not changed, the overrides may have
	in := read(s.getenv, s.overrides)
	if maps.Equal(in, s.latest) {
		return
	}
	s.latest = in
	next, err := build(in)
	if err == nil {
		// The connector keeps the Static settings it started on until it
		// restarts, so the new Runtime ones must also work beside those.
		_, err = settings.Check(s.cfg.Static, next.runtime)
	}
	if err != nil {
		s.refused = true
		slog.WarnContext(ctx, "settings refused; keeping the running ones", "error", err)
		return
	}
	if now, atRestart := changed(s.applied, in); len(now)+len(atRestart) > 0 {
		slog.InfoContext(ctx, "settings changed", "keys", now, "keys_at_next_restart", atRestart)
	}
	s.applied, s.pending, s.refused = in, next.static, false
	s.cfg.runtime.Store(&next.runtime)
	logWarnings(ctx, next.warnings)
}

// changed are the keys whose inputs differ in a and b: those of Runtime
// settings, which apply now, and those of Static ones, which apply at the
// next restart.
func changed(a, b inputs) (now, atRestart []string) {
	for _, f := range fields(&built{}) {
		switch {
		case a[f.key()] == b[f.key()]:
		case f.runtime:
			now = append(now, f.key())
		default:
			atRestart = append(atRestart, f.key())
		}
	}
	return now, atRestart
}

// logOverrides logs an overrides file just read, and the overrides in it
// that read ignores.
func logOverrides(ctx context.Context, o overrides.File) {
	if o.Values == nil {
		slog.InfoContext(ctx, "no config overrides file")
		return
	}
	slog.InfoContext(ctx, "config overrides file read", "revision", o.Revision,
		"keys", slices.Sorted(maps.Keys(o.Values)))
	for _, err := range skipped(o) {
		slog.WarnContext(ctx, "config override ignored", "error", err)
	}
}

// skipped are o's overrides that read ignores: of settings Traversal may not
// override, or that this connector version does not have, such as ones a
// newer version adds. Skipping them, rather than refusing the file, lets one
// file serve every version.
func skipped(o overrides.File) []error {
	known := map[string]field{}
	for _, f := range fields(&built{}) {
		known[f.key()] = f
	}
	var skipped []error
	for _, key := range slices.Sorted(maps.Keys(o.Values)) {
		switch f, ok := known[key]; {
		case !ok:
			skipped = append(skipped,
				fmt.Errorf("%s: no such setting in this connector version", key))
		case !f.overridable():
			skipped = append(skipped, f.errorf("is locked: Traversal may not override it"))
		}
	}
	return skipped
}

// logWarnings logs what build accepted that may not be what was meant.
func logWarnings(ctx context.Context, warnings []error) {
	for _, w := range warnings {
		slog.WarnContext(ctx, "config warning", "warning", w)
	}
}
