package config

import (
	"encoding"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/InteractionLabs/traversal-connector/internal/config/overrides"
)

// A report is the connector's answer to the edge controller's Describe
// request (rawpipe.DescribeMethod), which Traversal shows as the connector's
// configuration. It has every setting, by key:
//
//	{
//	  "refused": false,
//	  "settings": {
//	    "pipes.maxLifetime": {"default": "4h", "local": "2h", "override": "1h",
//	      "active": "1h0m0s", "overridable": true, "live": true},
//	    "pipes.tunnelCount": {"default": "2", "local": "", "override": "4",
//	      "active": "2", "pending": "4", "overridable": true, "live": false},
//	    "redaction.rules": {"default": "",
//	      "local": "[[rules]]\nname = 'token'\n...",
//	      "override": "[[rules]]\nname = 'token'\n...\n[[rules]]\nname = 'card'\n...",
//	      "active": "[[rules]]\nname = 'token'\n...\n[[rules]]\nname = 'card'\n...",
//	      "overridable": true, "live": true},
//	    ...
//	  }
//	}
//
// Its values are text, as an environment variable, or a file:"true"
// setting's file, holds them; "" is unset. It never holds a secret: a
// show:"secret" setting's values are only "[REDACTED]" when set, and a
// show:"url" setting's have no credentials.
type report struct {
	// Refused is whether the newest settings were refused, so the connector
	// runs older ones (connector.config_refused). A restart then fails to
	// start, if they still do not build.
	Refused  bool             `json:"refused"`
	Settings map[string]entry `json:"settings"`
}

// entry is one setting in a report.
type entry struct {
	// Default is its value when unset, and Local its environment
	// variable's value; for a file:"true" setting, the contents of the file
	// that names, read when the report is made ("" if it cannot be read).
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

// Describe is the connector's report, as JSON (report). A Config from New
// reports no local values or overrides.
func (c *Config) Describe() []byte {
	v := c.view.Load()
	if v == nil {
		v = &view{getenv: func(string) string { return "" }, pending: c.Static}
	}
	r := report{Refused: v.refused, Settings: map[string]entry{}}
	local := read(v.getenv, overrides.File{})
	next := fields(&built{static: v.pending})
	for i, f := range fields(&built{static: c.Static, runtime: *c.Runtime()}) {
		e := entry{
			Default:     f.shown(f.tag.Get("default")),
			Local:       f.shown(local[f.key()].text),
			Active:      f.shown(f.text()),
			Overridable: f.overridable(),
			Live:        f.runtime,
		}
		if text, ok := v.overrides.Values[f.key()]; ok && f.overridable() {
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
		return withoutCredentials(text)
	}
	return text
}

// withoutCredentials is a URL with no userinfo, query or fragment, any of
// which can hold a credential. A URL that does not parse with a host, or has
// an @ outside its userinfo, could hide one anywhere, so it is shown only as
// set. The path is kept, so a setting whose URL carries a token in its path
// needs show:"secret" instead.
func withoutCredentials(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.User == nil && strings.Contains(raw, "@")) {
		return redacted
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}
