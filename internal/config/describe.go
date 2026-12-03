package config

import (
	"encoding"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/InteractionLabs/traversal-connector/internal/config/overrides"
)

// A report is the connector's answer to the edge controller's Describe
// request (rawpipe.DescribeMethod), which Traversal shows as the connector's
// configuration. It says how far the connector got with Traversal's
// overrides file, whether its newest settings were refused and why, and has
// every setting, by key:
//
//	{
//	  "read_revision": 14,
//	  "applied_revision": 13,
//	  "refused": true,
//	  "refused_reason": "TRAVERSAL_TUNNELS_COUNT (pipes.tunnelCount): must be at most 8, got \"12\"",
//	  "fetched_at": "2026-12-07T18:04:11Z",
//	  "fetch_error": "",
//	  "settings": {
//	    "pipes.maxLifetime": {"default": "4h", "local": "2h", "override": "1h",
//	      "active": "1h0m0s", "overridable": true, "live": true},
//	    "pipes.tunnelCount": {"default": "2", "local": "", "override": "12",
//	      "active": "2", "pending": "4", "overridable": true, "live": false},
//	    "redaction.rules": {"default": "",
//	      "local": "[[rules]]\nname = 'token'\n...",
//	      "override": "[[rules]]\nname = 'token'\n...\n[[rules]]\nname = 'card'\n...",
//	      "active": "[[rules]]\nname = 'token'\n...\n[[rules]]\nname = 'card'\n...",
//	      "overridable": true, "live": true},
//	    ...
//	  }
//	}
type report struct {
	// ReadRevision is the revision of the newest overrides file the
	// connector read, applied or refused, and AppliedRevision that of the
	// file its running settings were built from. Each is 0 when there is no
	// file or overrides are off.
	ReadRevision    int64 `json:"read_revision"`
	AppliedRevision int64 `json:"applied_revision"`
	// Refused is whether the newest settings were refused, so the connector
	// runs older ones (connector.config_refused). If they still don't build
	// at restart, the connector fails to start.
	Refused       bool   `json:"refused"`
	RefusedReason string `json:"refused_reason"`
	// FetchedAt is when a fetch of the overrides last succeeded, in RFC 3339
	// UTC; "" before one has.
	FetchedAt  string           `json:"fetched_at"`
	FetchError string           `json:"fetch_error"`
	Settings   map[string]entry `json:"settings"`
}

// entry is one setting in a report.
type entry struct {
	// Default is its value when unset, and Local its environment
	// variable's value, "" for a setting with no environment variable; for a
	// file:"true" setting, the contents of the file that names, read when the
	// report is made ("" if it cannot be read).
	Default string `json:"default"`
	Local   string `json:"local"`
	// Override is Traversal's override of it in the last overrides file the
	// connector read, refused or not; absent when there is none. "" is its
	// default.
	Override *string `json:"override,omitempty"`
	// Active is the value the connector runs.
	Active string `json:"active"`
	// Pending is the value a Static setting changes to at the next restart;
	// absent when that is Active.
	Pending *string `json:"pending,omitempty"`
	// Overridable is whether Traversal may override it, and Live whether a
	// change applies at once rather than at the next restart.
	Overridable bool `json:"overridable"`
	Live        bool `json:"live"`
}

// redacted stands in a report for a secret that is set.
const redacted = "[REDACTED]"

// Describe is the connector's report, as JSON (report). It holds c.mu while
// it reads the sync state and the Runtime settings, so a report is
// consistent: it never pairs one update's Runtime settings with another's
// revisions or refusal. A Config from New reports no local values or
// overrides.
func (c *Config) Describe() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, getenv := c.syncState, c.getenv
	if getenv == nil { // a Config from New, which never syncs
		s.pending, getenv = c.Static, func(string) string { return "" }
	}
	r := report{
		ReadRevision:    s.overrides.Revision,
		AppliedRevision: s.appliedRevision,
		Refused:         s.refused,
		RefusedReason:   s.refusedReason,
		FetchError:      s.fetchErr,
		Settings:        map[string]entry{},
	}
	if !s.fetchedAt.IsZero() {
		r.FetchedAt = s.fetchedAt.UTC().Format(time.RFC3339)
	}
	local := read(getenv, overrides.File{})
	next := fields(&built{static: s.pending})
	for i, f := range fields(&built{static: c.Static, runtime: *c.Runtime()}) {
		e := entry{
			Default:     f.shown(f.tag.Get("default")),
			Local:       f.shown(local[f.key()].text),
			Active:      f.shown(f.text()),
			Overridable: f.overridable(),
			Live:        f.runtime,
		}
		if text, ok := s.overrides.Values[f.key()]; ok && f.overridable() {
			e.Override = new(f.shown(text))
		}
		if pending := next[i].text(); !f.runtime && pending != f.text() {
			e.Pending = new(f.shown(pending))
		}
		r.Settings[f.key()] = e
	}
	data, _ := json.Marshal(r) // strings and bools always marshal
	return data
}

// text is the setting's value as text that set reads back as that value:
// MarshalText's, for a type that reads its own with UnmarshalText. A
// secret's is only whether it is set.
func (f field) text() string {
	if f.tag.Get("show") == "secret" {
		if f.value.IsZero() {
			return ""
		}
		return redacted
	}
	if m, ok := f.value.Interface().(encoding.TextMarshaler); ok {
		text, err := m.MarshalText()
		if err != nil {
			return redacted // set, but it has no text to show
		}
		return string(text)
	}
	return fmt.Sprint(f.value.Interface())
}

// shown is text, a value of the setting, as a report may show it: a
// secret's only as whether it is set, and a URL's without credentials.
func (f field) shown(text string) string {
	switch {
	case text == "":
		return ""
	case f.tag.Get("show") == "secret":
		return redacted
	case f.tag.Get("show") == "url":
		return WithoutCredentials(text)
	}
	return text
}

// WithoutCredentials is a URL as the report and the logs show it: with no
// userinfo, query or fragment, any of which can hold a credential. A URL
// that does not parse with a host, or has an @ outside its userinfo, could
// hide one anywhere, so it is shown only as set. The path is kept, so a
// setting whose URL carries a token in its path needs show:"secret" instead.
func WithoutCredentials(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.User == nil && strings.Contains(raw, "@")) {
		return redacted
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}
