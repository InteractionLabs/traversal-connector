package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/pelletier/go-toml/v2"

	"github.com/InteractionLabs/traversal-connector/internal/config/overrides/overridestest"
	"github.com/InteractionLabs/traversal-connector/internal/redact"
)

// TestDescribe: each setting reports its default, local value, override and
// the value it runs, and a Static one the value it takes at the next
// restart; a refused update is reported; no secret ever is.
func TestDescribe(t *testing.T) {
	const canary = "CUSTOMER_CANARY"
	endpoint := "https://u:" + canary + "@collector.example.com/v1/metrics?key=" + canary
	g := overridestest.New(t, testConnectorID)
	g.ServeFile(t, map[string]string{
		"pipes.maxLifetime":    "1h",
		"pipes.tunnelCount":    "4",
		"otel.metricsEndpoint": endpoint,
	})
	setOTAEnv(t, g, map[string]string{
		"TRAVERSAL_PIPES_MAX_LIFETIME": "3h",
		"REQUEST_TIMEOUT":              "soon", // runs its default
		"TRAVERSAL_PIPES_EGRESS_PROXY": "http://proxy:" + canary + "@proxy.example.com:3128",
		"HTTPS_PROXY":                  "proxy:" + canary + "@proxy.example.com:3128",
		"TRAVERSAL_CAPABILITY_KEYS":    canary,
	})
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	g.ServeFile(t, map[string]string{
		"pipes.maxLifetime":    "2h",
		"pipes.tunnelCount":    "6",
		"otel.metricsEndpoint": strings.Replace(endpoint, "collector", "collector2", 1),
	})
	applied := func() bool { return cfg.Runtime().PipeMaxLifetime == 2*time.Hour }
	eventually(t, "the new file", applied)

	got := describe(t, cfg)
	if got.Refused {
		t.Error("refused, with every update applied")
	}
	for key, want := range map[string]entry{
		"pipes.maxLifetime": {Default: "4h", Local: "3h", Override: ptrTo("2h"),
			Active: "2h0m0s", Overridable: true, Live: true},
		"pipes.tunnelCount": {Default: "2", Override: ptrTo("6"), Active: "4",
			Pending: ptrTo("6"), Overridable: true},
		"requestTimeout": {Default: "1m", Local: "soon", Active: "1m0s", Overridable: true},
		"otel.metricsEndpoint": {Override: ptrTo("https://collector2.example.com/v1/metrics"),
			Active:  "https://collector.example.com/v1/metrics",
			Pending: ptrTo("https://collector2.example.com/v1/metrics"), Overridable: true},
		"pipes.egressProxy": {Local: "http://proxy.example.com:3128",
			Active: "http://proxy.example.com:3128"},
		// Without a scheme, the proxy's credentials are not userinfo.
		"httpsProxy":              {Local: redacted, Active: redacted},
		"pipes.capabilityKeys":    {Local: redacted, Active: redacted},
		"controllerTLS.keyBase64": {},
		"connectorID":             {Local: testConnectorID, Active: testConnectorID},
	} {
		if diff := cmp.Diff(want, got.Settings[key]); diff != "" {
			t.Errorf("%s (-want +got):\n%s", key, diff)
		}
	}
	if n := len(got.Settings); n != len(fields(&built{})) {
		t.Errorf("%d settings reported, want every one", n)
	}

	// Refused: the file is reported as read, the running settings stay.
	g.ServeFile(t, map[string]string{"pipes.tunnelCount": "9"})
	eventually(t, "the refusal", func() bool { return describe(t, cfg).Refused })
	got = describe(t, cfg)
	if e := got.Settings["pipes.tunnelCount"]; *e.Override != "9" || e.Active != "4" ||
		*e.Pending != "6" {
		t.Errorf("refused pipes.tunnelCount: %+v", e)
	}
	if got.Settings["pipes.maxLifetime"].Active != "2h0m0s" {
		t.Error("a refused file changed a running setting")
	}
}

// TestDescribe_New: a Config from New reports its settings, with no local
// values, overrides or pending changes.
func TestDescribe_New(t *testing.T) {
	s, r := defaults()
	got := describe(t, New(s, r))
	for key, want := range map[string]entry{
		"pipes.tunnelCount": {Default: "2", Active: "2", Overridable: true},
		"redaction.rules":   {Overridable: true, Live: true},
	} {
		if diff := cmp.Diff(want, got.Settings[key]); diff != "" || got.Refused {
			t.Errorf("%s (-want +got):\n%s", key, diff)
		}
	}
}

// TestDescribe_RedactionRules: the report has the local rules file and the
// running rules in full, and the running rules' text is what an override
// takes: with a rule appended and sent as the override, the connector runs
// the same rules plus that one.
func TestDescribe_RedactionRules(t *testing.T) {
	const local = `default_replacement = "[LOCAL]"

[[rules]]
name = "token"
type = "regex-structured-data"
pattern = 'tok_\w+'
redact_fields = ["body"]
hosts = ['api\.example\.com']
`
	const added = "\n[[rules]]\nname = 'card'\ntype = 'regex'\npattern = '\\d{16}'\nhosts = ['.*']\n"
	path, write := rulesFile(t)
	write(local)
	g := overridestest.New(t, testConnectorID)
	setOTAEnv(t, g, map[string]string{"REDACTION_RULES_FILE": path})
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	e := describe(t, cfg).Settings["redaction.rules"]
	if e.Local != local || e.Active == "" {
		t.Fatalf("redaction.rules: %+v, want the local file's rules", e)
	}

	g.ServeFile(t, map[string]string{"redaction.rules": e.Active + added})
	eventually(t, "the override", func() bool { return cfg.Runtime().RedactionRules.Len() == 2 })
	var want, got redact.RulesFile
	if err := toml.Unmarshal([]byte(local+added), &want); err != nil {
		t.Fatal(err)
	}
	e = describe(t, cfg).Settings["redaction.rules"]
	if err := toml.Unmarshal([]byte(e.Active), &got); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("running rules (-want +got):\n%s", diff)
	}
	if e.Local != local {
		t.Errorf("under the override, local = %q, want the local file's rules", e.Local)
	}
}

// TestWithoutCredentials: a URL loses its userinfo, query and fragment, and
// one that might hide a credential where those cannot be cut out is shown
// only as set.
func TestWithoutCredentials(t *testing.T) {
	for raw, want := range map[string]string{ //nolint:gosec // G101: fake test credentials
		"http://proxy.example.com:3128":                 "http://proxy.example.com:3128",
		"http://user:pw@proxy.example.com:3128":         "http://proxy.example.com:3128",
		"https://c.example.com/v1/metrics?token=x#frag": "https://c.example.com/v1/metrics",
		"http://user:1234/pw@proxy.example.com":         redacted, // a "/" in the password
		"http://user:12?pw@proxy.example.com":           redacted,
		"user:pw@proxy.example.com:3128":                redacted, // no scheme
		"proxy.example.com:3128":                        redacted,
		"http://%zz":                                    redacted,
	} {
		if got := withoutCredentials(raw); got != want {
			t.Errorf("withoutCredentials(%q) = %q, want %q", raw, got, want)
		}
	}
}

// describe is cfg's report, failing t if it is not one or holds the canary.
func describe(t *testing.T, cfg *Config) report {
	t.Helper()
	data := cfg.Describe()
	if strings.Contains(string(data), "CUSTOMER_CANARY") {
		t.Fatalf("the report holds a secret:\n%s", data)
	}
	var r report
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r
}
