package config

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/InteractionLabs/traversal-connector/internal/config/overrides"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
)

// syncState is what sync knows of the settings' inputs: where the running
// settings came from, and what a restart would change, as Describe reports
// them.
type syncState struct {
	// latest are the inputs last built, applied or refused.
	latest inputs
	// applied are the inputs the running settings were built from.
	applied inputs
	// overrides are the last overrides file fetched and read whole, applied
	// or refused, and appliedRevision the revision of the one the running
	// settings were built from.
	overrides       overrides.File
	appliedRevision int64
	// pending are the Static settings built from applied: what a restart
	// would run.
	pending settings.Static
	// refused is whether latest were refused, for the refused gauge, and
	// refusedReason why, as the refusal was logged.
	refused       bool
	refusedReason string
	// fetchedAt is when a fetch of the overrides last succeeded, and fetchErr
	// why the most recent one failed; "" when it did not.
	fetchedAt time.Time
	fetchErr  string
}

// sync keeps the Runtime settings current until ctx is done. It reads each
// interval from the Runtime settings then current, so a new interval applies
// from the next wait.
func (c *Config) sync(ctx context.Context) {
	reread := time.NewTimer(c.Runtime().RedactionReloadInterval)
	defer reread.Stop()
	refresh := time.NewTimer(jitter(c.Runtime().ConfigRefreshInterval))
	defer refresh.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-reread.C:
			c.apply(ctx)
			reread.Reset(c.Runtime().RedactionReloadInterval)
		case <-refresh.C:
			c.refresh(ctx)
			refresh.Reset(jitter(c.Runtime().ConfigRefreshInterval))
		}
	}
}

// jitter is d plus up to 10% more, at random, so a fleet of connectors does
// not fetch in step.
func jitter(d time.Duration) time.Duration {
	return d + rand.N(d/10+1) //nolint:gosec // Poll jitter is not a secret.
}

// refresh fetches the overrides and, if they changed, applies them. A failed
// fetch, or a file the connector cannot read, keeps the running settings. It
// fetches without c.mu, so no reader of the sync state waits on the network.
func (c *Config) refresh(ctx context.Context) {
	if c.fetch == nil {
		return // TRAVERSAL_CONFIG_ENABLED is off.
	}
	o, changed, err := c.fetch.Fetch(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.syncState.fetchedAt, c.syncState.fetchErr = c.fetch.LastSuccess(), ""
	if err != nil {
		c.syncState.fetchErr = err.Error()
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
	c.syncState.overrides = o
	c.applyLocked(ctx)
}

// apply reads the settings' inputs again and, if they changed, builds them.
// New settings that build apply: their Runtime part now, their Static part
// at the next restart. Ones that do not are refused, and the running
// settings stay. Refused inputs are built again at every reread, warned
// about only once, as build also reads files the inputs do not hold, such
// as the TLS certificates.
func (c *Config) apply(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.applyLocked(ctx)
}

// applyLocked is apply for a caller that holds c.mu.
func (c *Config) applyLocked(ctx context.Context) {
	in := read(c.getenv, c.syncState.overrides)
	unchanged := maps.Equal(in, c.syncState.latest)
	if unchanged && !c.syncState.refused {
		// These are the running settings' inputs, so a new overrides file
		// that changes none, such as a rollback to what runs, is applied.
		c.syncState.appliedRevision = c.syncState.overrides.Revision
		return
	}
	c.syncState.latest = in
	next, err := build(in)
	if err != nil {
		if !unchanged {
			slog.WarnContext(ctx, "settings refused; keeping the running ones", "error", err)
		}
		c.syncState.refused, c.syncState.refusedReason = true, err.Error()
		return
	}
	if now, atRestart := changed(c.syncState.applied, in); len(now)+len(atRestart) > 0 {
		slog.InfoContext(ctx, "settings changed", "keys", now, "keys_at_next_restart", atRestart)
	}
	c.syncState.applied, c.syncState.pending = in, next.static
	c.syncState.refused, c.syncState.refusedReason = false, ""
	c.syncState.appliedRevision = c.syncState.overrides.Revision
	c.runtime.Store(&next.runtime)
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
