package config

import (
	"encoding/json"
	"net/http"
	"os"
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
// restart; a refused update is reported, with why; no secret ever is, in the
// report or the logs, even in why an update was refused or a fetch failed.
func TestDescribe(t *testing.T) {
	const canary = "CUSTOMER_CANARY"
	endpoint := "https://u:" + canary + "@collector.example.com/v1/metrics?key=" + canary
	cert, key := generateTestKeyPair(t)
	g := overridestest.NewTLS(t, testConnectorID)
	// Each file that applies sets the refresh interval, so the connector
	// fetches every millisecond.
	g.ServeFile(t, map[string]string{
		"pipes.maxLifetime":             "1h",
		"pipes.tunnelCount":             "4",
		"otel.metricsEndpoint":          endpoint,
		"configUpdates.refreshInterval": "1ms",
	})
	// In production, so the OTLP endpoints are checked.
	controller := strings.Replace(g.URL(), "//", "//u:"+canary+"@", 1) + "/?key=" + canary
	setOTAEnv(t, g, map[string]string{
		"TRAVERSAL_CONTROLLER_URL":            controller,
		"ENV_LEVEL":                           "production",
		"TLS_CERT_BASE64":                     cert,
		"TLS_KEY_BASE64":                      key,
		"TLS_CA_BASE64":                       g.CA(),
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": endpoint,
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT":  endpoint,
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT":    endpoint,
		"TRAVERSAL_PIPES_MAX_LIFETIME":        "3h",
		"REQUEST_TIMEOUT":                     "soon", // runs its default
		"TRAVERSAL_PIPES_EGRESS_PROXY":        "http://proxy:" + canary + "@proxy.example.com:3128",
		"HTTPS_PROXY":                         "proxy:" + canary + "@proxy.example.com:3128",
		"TRAVERSAL_CAPABILITY_KEYS":           canary,
	})
	logs := captureLogs(t)
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	g.ServeFile(t, map[string]string{
		"pipes.maxLifetime":             "2h",
		"pipes.tunnelCount":             "6",
		"otel.metricsEndpoint":          strings.Replace(endpoint, "collector", "collector2", 1),
		"configUpdates.refreshInterval": "1ms",
	})
	// Waits on the report, which is what it checks.
	eventually(t, "the new file", func() bool {
		pending := describe(t, cfg).Settings["pipes.tunnelCount"].Pending
		return pending != nil && *pending == "6"
	})

	got := describe(t, cfg)
	if got.Refused || got.RefusedReason != "" {
		t.Errorf("refused (%q), with every update applied", got.RefusedReason)
	}
	for key, want := range map[string]entry{
		"pipes.maxLifetime": {Default: "4h", Local: "3h", Override: ptrTo("2h"),
			Active: "2h0m0s", Overridable: true, Live: true},
		"pipes.tunnelCount": {Default: "2", Override: ptrTo("6"), Active: "4",
			Pending: ptrTo("6"), Overridable: true},
		"requestTimeout": {Default: "1m", Local: "soon", Active: "1m0s", Overridable: true},
		"otel.metricsEndpoint": {Local: "https://collector.example.com/v1/metrics",
			Override: ptrTo("https://collector2.example.com/v1/metrics"),
			Active:   "https://collector.example.com/v1/metrics",
			Pending:  ptrTo("https://collector2.example.com/v1/metrics"), Overridable: true},
		"controllerURL": {Local: g.URL() + "/", Active: g.URL() + "/"},
		"pipes.egressProxy": {Local: "http://proxy.example.com:3128",
			Active: "http://proxy.example.com:3128"},
		// Without a scheme, the proxy's credentials are not userinfo.
		"httpsProxy":              {Local: redacted, Active: redacted},
		"pipes.capabilityKeys":    {Local: redacted, Active: redacted},
		"controllerTLS.keyBase64": {Local: redacted, Active: redacted},
		"controllerTLS.caBase64":  {Local: redacted, Active: redacted},
		"connectorID":             {Local: testConnectorID, Active: testConnectorID},
	} {
		if diff := cmp.Diff(want, got.Settings[key]); diff != "" {
			t.Errorf("%s (-want +got):\n%s", key, diff)
		}
	}
	if n := len(got.Settings); n != len(fields(&built{})) {
		t.Errorf("%d settings reported, want every one", n)
	}

	// Refused: the file is reported as read, with why, and the running
	// settings stay.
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
	const tooMany = `TRAVERSAL_TUNNELS_COUNT (pipes.tunnelCount): must be at most 8, got "9"`
	if got.RefusedReason != tooMany {
		t.Errorf("refused_reason = %q, want %q", got.RefusedReason, tooMany)
	}

	// Refused for endpoints with credentials, each in its own way: the
	// reasons hold none of them.
	const variable = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"
	for _, c := range []struct{ value, reason string }{
		{"https://u:" + canary + "@collector.example.com/%zz?key=" + canary,
			"invalid " + variable + ": it does not parse as a URL"},
		{"http://u:" + canary + "@collector.example.com/v1/metrics?key=" + canary,
			variable + " must be an https:// URL; http:// is accepted only on loopback, " +
				"where a colocated telemetry forwarder receives it"},
		{"https://u:" + canary + "@/v1/metrics?key=" + canary,
			variable + " must be an https:// URL including a host"},
	} {
		g.ServeFile(t, map[string]string{"otel.metricsEndpoint": c.value})
		eventually(t, c.reason, func() bool { return describe(t, cfg).RefusedReason == c.reason })
	}

	// Failed fetches, from a controller URL with credentials: why, without
	// them.
	g.ServeStatus(http.StatusBadGateway, false)
	eventually(t, "the fetch error", func() bool {
		return describe(t, cfg).FetchError == "HTTP 502"
	})
	g.Close()
	eventually(t, "the transport error", func() bool {
		e := describe(t, cfg).FetchError
		return e != "" && e != "HTTP 502"
	})

	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, canary) {
			t.Errorf("the logs hold a secret: %s", line)
		}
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
		if diff := cmp.Diff(want, got.Settings[key]); diff != "" {
			t.Errorf("%s (-want +got):\n%s", key, diff)
		}
	}
	got.Settings = nil
	if diff := cmp.Diff(report{}, got); diff != "" {
		t.Errorf("status from New (-want +got):\n%s", diff)
	}
}

// TestDescribe_Overrides: the report has the revision of the newest
// overrides file the pod read and of the one it runs, whether the newest
// settings were refused and why, and how its fetches of the file went.
func TestDescribe_Overrides(t *testing.T) {
	g := overridestest.New(t, testConnectorID)
	g.ServeRevision(t, 1, map[string]string{"pipes.maxLifetime": "1h"})
	setOTAEnv(t, g, nil)
	cfg, err := load(t.Context(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(revision int64, values map[string]string) func() {
		return func() { g.ServeRevision(t, revision, values) }
	}
	runs := map[string]string{"pipes.maxLifetime": "2h"}
	tooMany := map[string]string{"pipes.maxLifetime": "2h", "pipes.tunnelCount": "9"}
	const refusal = `TRAVERSAL_TUNNELS_COUNT (pipes.tunnelCount): must be at most 8, got "9"`
	type state struct {
		read, applied    int64
		reason, fetchErr string
	}
	for _, step := range []struct {
		name  string
		serve func()
		want  state
	}{
		{"started", func() {}, state{read: 1, applied: 1}},
		{"applied", serve(2, runs), state{read: 2, applied: 2}},
		{"refused", serve(3, tooMany), state{read: 3, applied: 2, reason: refusal}},
		{"refused again", serve(4, tooMany), state{read: 4, applied: 2, reason: refusal}},
		// A new revision of the running settings, as a rollback writes.
		{"rolled back", serve(5, runs), state{read: 5, applied: 5}},
		{"rolled back past a refusal never read", serve(7, runs), state{read: 7, applied: 7}},
		{"server error", func() { g.ServeStatus(http.StatusBadGateway, false) },
			state{read: 7, applied: 7, fetchErr: "HTTP 502"}},
		{"unmarked 404", func() { g.ServeStatus(http.StatusNotFound, true) },
			state{read: 7, applied: 7, fetchErr: "HTTP 404 without the gateway's no-overrides " +
				"marker: the edge gateway may not serve config overrides yet"}},
		{"malformed", func() { g.ServeBody(`{"schema_version": 1, "revision": 8, "overrides": {}}`) },
			state{read: 7, applied: 7,
				fetchErr: "malformed overrides file: not JSON in the overrides file format"}},
		{"fetched again", serve(8, map[string]string{"pipes.maxLifetime": "3h"}),
			state{read: 8, applied: 8}},
		{"no file", func() { g.ServeStatus(http.StatusNotFound, false) }, state{}},
	} {
		step.serve()
		cfg.refresh(t.Context())
		r := describe(t, cfg)
		got := state{r.ReadRevision, r.AppliedRevision, r.RefusedReason, r.FetchError}
		if got != step.want || r.Refused != (step.want.reason != "") {
			t.Fatalf("%s: %+v, refused %v; want %+v", step.name, got, r.Refused, step.want)
		}
		fetched, err := time.Parse(time.RFC3339, r.FetchedAt)
		if err != nil || fetched.Location() != time.UTC || time.Since(fetched) > time.Minute {
			t.Fatalf("%s: fetched_at %q, want the last fetch's time in UTC", step.name,
				r.FetchedAt)
		}
	}
}

// TestDescribe_RefusedLocalFile: a local change can be refused too, as a
// broken rules file is. The report says why, and the overrides revision the
// pod runs stays until settings apply again.
func TestDescribe_RefusedLocalFile(t *testing.T) {
	path, write := rulesFile(t)
	write(rule(`a\.example`))
	g := overridestest.New(t, testConnectorID)
	g.ServeRevision(t, 3, map[string]string{"pipes.maxLifetime": "1h"})
	setOTAEnv(t, g, map[string]string{"REDACTION_RULES_FILE": path})
	cfg, err := load(t.Context(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	const broken = "REDACTION_RULES_FILE (redaction.rules): invalid TOML"
	for _, step := range []struct {
		name          string
		do            func()
		read, applied int64
		reason        string
	}{
		{"broken", func() { write("rules = [") }, 3, 3, broken},
		{"a new revision", func() {
			g.ServeRevision(t, 4, map[string]string{"pipes.maxLifetime": "2h"})
		}, 4, 3, broken},
		{"fixed", func() { write(rule(`a\.example`)) }, 4, 4, ""},
	} {
		step.do()
		cfg.refresh(t.Context())
		cfg.apply(t.Context())
		r := describe(t, cfg)
		if r.ReadRevision != step.read || r.AppliedRevision != step.applied ||
			r.Refused != (step.reason != "") || r.RefusedReason != step.reason {
			t.Fatalf("%s: revisions %d/%d, refused %v (%q)", step.name, r.ReadRevision,
				r.AppliedRevision, r.Refused, r.RefusedReason)
		}
	}
}

// TestDescribe_OverridesOff: with overrides off, the report has no
// revisions and no fetches.
func TestDescribe_OverridesOff(t *testing.T) {
	setEnv(t, nil)
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := describe(t, cfg)
	got.Settings = nil
	if diff := cmp.Diff(report{}, got); diff != "" {
		t.Errorf("status with overrides off (-want +got):\n%s", diff)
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
	// Each file sets the refresh interval, so the connector fetches every
	// millisecond.
	g.ServeFile(t, map[string]string{"configUpdates.refreshInterval": "1ms"})
	setOTAEnv(t, g, map[string]string{"REDACTION_RULES_FILE": path})
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	e := describe(t, cfg).Settings["redaction.rules"]
	if e.Local != local || e.Active == "" {
		t.Fatalf("redaction.rules: %+v, want the local file's rules", e)
	}

	g.ServeFile(t, map[string]string{
		"redaction.rules": e.Active + added, "configUpdates.refreshInterval": "1ms",
	})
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
		if got := WithoutCredentials(raw); got != want {
			t.Errorf("WithoutCredentials(%q) = %q, want %q", raw, got, want)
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
