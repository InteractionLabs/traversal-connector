package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/InteractionLabs/traversal-connector/internal/config/overrides"
	"github.com/InteractionLabs/traversal-connector/internal/config/overrides/overridestest"
)

const testConnectorID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

// setOTAEnv is setEnv for a connector fetching its overrides from g.
func setOTAEnv(t *testing.T, g *overridestest.Gateway, vars map[string]string) {
	t.Helper()
	env := map[string]string{
		"TRAVERSAL_CONTROLLER_URL": g.URL(),
		"TRAVERSAL_CONNECTOR_ID":   testConnectorID,
		"TRAVERSAL_CONFIG_ENABLED": "true",
	}
	for k, v := range vars {
		env[k] = v
	}
	setEnv(t, env)
}

// eventually fails t unless ok becomes true within a few seconds.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// rulesFile is a rules file in a test's temporary directory, and write
// replaces its contents through a rename, as a mounted ConfigMap updates.
func rulesFile(t *testing.T) (path string, write func(content string)) {
	path = filepath.Join(t.TempDir(), "rules.toml")
	return path, func(content string) {
		t.Helper()
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
}

// rule is a rules file with one rule for host.
func rule(host string) string {
	return fmt.Sprintf("[[rules]]\nname='r'\ntype='regex'\npattern='x'\nhosts=['%s']\n", host)
}

// covers is whether cfg's running rules cover host.
func covers(cfg *Config, host string) func() bool {
	return func() bool { return cfg.Runtime().RedactionRules.HasRulesForHost(host) }
}

// captureLogs sends slog's output to the returned buffer until the test ends.
func captureLogs(t *testing.T) *syncBuffer {
	var logs syncBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

// TestReload_RulesFile: the rules file is read at startup and again while
// the connector runs; a broken or missing file is refused, warned about once
// per change, and the running rules stay.
func TestReload_RulesFile(t *testing.T) {
	path, write := rulesFile(t)
	write(rule(`a\.example`))
	setEnv(t, map[string]string{
		"REDACTION_RULES_FILE": path, "REDACTION_RELOAD_INTERVAL": "1ms",
	})
	logs := captureLogs(t)
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !covers(cfg, "a.example")() {
		t.Fatal("rules not loaded at startup")
	}

	write(rule(`b\.example`))
	eventually(t, "the changed file", covers(cfg, "b.example"))

	write("rules = [")
	eventually(t, "the refusal", func() bool { return strings.Contains(logs.String(), "refused") })
	time.Sleep(20 * time.Millisecond) // many reread intervals
	if !covers(cfg, "b.example")() {
		t.Fatal("a broken file replaced the running rules")
	}
	if n := strings.Count(logs.String(), "settings refused"); n != 1 {
		t.Fatalf("a broken file warned %d times, want once:\n%s", n, logs.String())
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if !covers(cfg, "b.example")() {
		t.Fatal("a missing file replaced the running rules")
	}
	if n := strings.Count(logs.String(), "settings refused"); n != 2 {
		t.Fatalf("a missing file warned %d times, want once:\n%s", n-1, logs.String())
	}

	write(rule(`c\.example`))
	eventually(t, "the fixed file", covers(cfg, "c.example"))
}

// TestReload_RetriesRefused: settings refused because a file build reads but
// the inputs do not hold, such as a TLS file, was unreadable apply once the
// file is back, though the inputs do not change again. They are warned about
// once.
func TestReload_RetriesRefused(t *testing.T) {
	path, write := rulesFile(t)
	write(rule(`a\.example`))
	certPEM, _ := generateTestKeyPair(t)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	writeCA := func() {
		t.Helper()
		if err := os.WriteFile(ca, []byte(certPEM), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCA()
	setEnv(t, map[string]string{
		"REDACTION_RULES_FILE": path, "REDACTION_RELOAD_INTERVAL": "1ms",
		"UPSTREAM_TLS_CA_FILE": ca,
	})
	logs := captureLogs(t)
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	write(rule(`b\.example`))
	eventually(t, "the refusal", func() bool { return strings.Contains(logs.String(), "refused") })
	writeCA()
	eventually(t, "the refused rules once the CA file is back", covers(cfg, "b.example"))
	if n := strings.Count(logs.String(), "settings refused"); n != 1 {
		t.Fatalf("refused settings warned %d times, want once:\n%s", n, logs.String())
	}
}

// TestReload_LogsWarnings: rules that compile but may not be what was meant
// are logged when they apply, without their contents.
func TestReload_LogsWarnings(t *testing.T) {
	path, write := rulesFile(t)
	write(rule(`a\.example`))
	setEnv(t, map[string]string{
		"REDACTION_RULES_FILE": path, "REDACTION_RELOAD_INTERVAL": "1ms",
	})
	logs := captureLogs(t)
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	write("[[rules]]\nname='everywhere'\ntype='regex'\npattern='CUSTOMER_CANARY'\n")
	eventually(t, "the hostless rule", covers(cfg, "b.example"))
	eventually(t, "its warning", func() bool { return strings.Contains(logs.String(), "no hosts") })
	if strings.Contains(logs.String(), "CUSTOMER_CANARY") {
		t.Fatalf("a warning quoted the rule:\n%s", logs.String())
	}
}

// TestLoad_RulesFileMustLoad: a rules file that cannot be read or does not
// compile stops startup, without quoting its rules.
func TestLoad_RulesFileMustLoad(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.toml")
	if err := os.WriteFile(broken,
		[]byte("[[rules]]\nname='r'\ntype='regex'\npattern='[CUSTOMER_CANARY'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing": filepath.Join(dir, "missing.toml"),
		"broken":  broken,
	} {
		t.Run(name, func(t *testing.T) {
			setEnv(t, map[string]string{"REDACTION_RULES_FILE": path})
			_, err := Load(t.Context())
			if err == nil {
				t.Fatal("Load() started without its rules")
			}
			if !strings.Contains(err.Error(), "REDACTION_RULES_FILE") ||
				strings.Contains(err.Error(), "CUSTOMER_CANARY") {
				t.Fatalf("error = %v; want one naming the setting, not the rules", err)
			}
		})
	}
}

// syncBuffer is a bytes.Buffer safe for the sync goroutine to write
// while a test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestLoad_AppliesOverrides: overrides fetched at startup set every kind of
// setting, the redaction rules included, and an empty override is the
// setting's default.
func TestLoad_AppliesOverrides(t *testing.T) {
	g := overridestest.New(t, testConnectorID)
	g.ServeFile(t, map[string]string{
		"envName":              "remote",
		"pipes.tunnelCount":    "4",
		"pipes.maxLifetime":    "1h",
		"maxRequestBodySizeMB": "",
		"redaction.rules":      rule(`api\.example\.com`),
	})
	setOTAEnv(t, g, map[string]string{"MAX_REQUEST_BODY_SIZE_MB": "16"})
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Static.EnvName != "remote" || cfg.Static.TunnelCount != 4 {
		t.Errorf("Static overrides not applied: %+v", cfg.Static)
	}
	rt := cfg.Runtime()
	if rt.PipeMaxLifetime != time.Hour || rt.MaxRequestBodySizeMB != 32 ||
		!rt.RedactionRules.HasRulesForHost("api.example.com") {
		t.Errorf("Runtime overrides not applied: %+v", rt)
	}
}

// TestLoad_NoOverridesFile: the gateway's "no file" answer starts the
// connector on its local settings.
func TestLoad_NoOverridesFile(t *testing.T) {
	g := overridestest.New(t, testConnectorID)
	setOTAEnv(t, g, map[string]string{"TRAVERSAL_PIPES_MAX_LIFETIME": "2h"})
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Runtime().PipeMaxLifetime != 2*time.Hour {
		t.Fatalf("PipeMaxLifetime = %v, want the local 2h", cfg.Runtime().PipeMaxLifetime)
	}
}

// TestLoad_FailsClosed: with overrides on, a connector that cannot fetch its
// overrides, cannot read the file, or would not run them does not start. A
// 404 without the gateway's marker is a failed fetch: it does not say there
// is no file.
func TestLoad_FailsClosed(t *testing.T) {
	file := func(values map[string]string) func(*testing.T, *overridestest.Gateway) {
		return func(t *testing.T, g *overridestest.Gateway) { g.ServeFile(t, values) }
	}
	body := func(body string) func(*testing.T, *overridestest.Gateway) {
		return func(_ *testing.T, g *overridestest.Gateway) { g.ServeBody(body) }
	}
	for name, serve := range map[string]func(*testing.T, *overridestest.Gateway){
		"unmarked 404": func(_ *testing.T, g *overridestest.Gateway) { g.ServeStatus(http.StatusNotFound, true) },
		"server error": func(_ *testing.T, g *overridestest.Gateway) { g.ServeStatus(http.StatusBadGateway, false) },
		"unreachable":  func(_ *testing.T, g *overridestest.Gateway) { g.Close() },
		"not JSON":     body("CUSTOMER_CANARY"),
		"schema 2":     body(`{"schema_version": 2, "overrides": []}`),
		"not a string": body(`{"schema_version": 1, "overrides": [{"key": "envName", "value": 1}]}`),
		"invalid":      file(map[string]string{"pipes.maxLifetime": "forever", "envName": "x"}),
		"out of range": file(map[string]string{"pipes.tunnelCount": "9"}),
		"required":     file(map[string]string{"envName": ""}),
		"bad rules":    file(map[string]string{"redaction.rules": "rules = ["}),
		"fails check":  file(map[string]string{"otel.connectTo": "not-a-host-port"}),
		// An override is never lenient, even for a setting a bad local value
		// of which runs the default.
		"lenient setting": file(map[string]string{"requestTimeout": "soon"}),
	} {
		t.Run(name, func(t *testing.T) {
			g := overridestest.New(t, testConnectorID)
			serve(t, g)
			setOTAEnv(t, g, nil)
			_, err := Load(t.Context())
			if err == nil {
				t.Fatal("Load() started without its overrides")
			}
			if strings.Contains(err.Error(), "CUSTOMER_CANARY") {
				t.Fatalf("error quotes the file: %v", err)
			}
		})
	}
}

// TestLoad_InvalidRefreshInterval: an override of
// configUpdates.refreshInterval, which has no environment variable, that does
// not parse or is out of bounds stops startup, naming the setting by its key.
func TestLoad_InvalidRefreshInterval(t *testing.T) {
	for _, value := range []string{"often", "0s", "25h"} {
		t.Run(value, func(t *testing.T) {
			g := overridestest.New(t, testConnectorID)
			g.ServeFile(t, map[string]string{"configUpdates.refreshInterval": value})
			setOTAEnv(t, g, nil)
			_, err := Load(t.Context())
			if err == nil || !strings.Contains(err.Error(), ": configUpdates.refreshInterval: ") ||
				!strings.Contains(err.Error(), value) {
				t.Fatalf("Load() = %v, want an error naming configUpdates.refreshInterval and %q",
					err, value)
			}
		})
	}
}

// TestLoad_SkipsLockedAndUnknownOverrides: an override of a locked setting,
// or of one this version does not have, is ignored with a warning, and the
// rest of the file applies.
func TestLoad_SkipsLockedAndUnknownOverrides(t *testing.T) {
	g := overridestest.New(t, testConnectorID)
	g.ServeFile(t, map[string]string{
		"connectorID":          "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee",
		"upstreamTLS.verify":   "false",
		"some.futureSetting":   "1",
		"pipes.pipeMaxStreams": "50",
		"otel.serviceName":     "remote-name",
	})
	setOTAEnv(t, g, nil)
	logs := captureLogs(t)
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantStatic, wantRuntime := defaults()
	wantStatic.TraversalControllerURL, wantStatic.ConnectorID = g.URL(), testConnectorID
	wantStatic.ConfigEnabled = true
	wantStatic.OTELServiceName = "remote-name"
	wantRuntime.PipeMaxStreams = 50
	if diff := cmp.Diff(wantStatic, cfg.Static); diff != "" {
		t.Errorf("Static mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(wantRuntime, *cfg.Runtime(), sameRules); diff != "" {
		t.Errorf("Runtime mismatch (-want +got):\n%s", diff)
	}
	for _, want := range []string{"connectorID): is locked", "upstreamTLS.verify): is locked",
		"some.futureSetting: no such setting"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no warning %q:\n%s", want, logs.String())
		}
	}
}

// TestLoad_OTAOffFetchesNothing: with overrides off the connector never
// fetches them.
func TestLoad_OTAOffFetchesNothing(t *testing.T) {
	g := overridestest.New(t, testConnectorID)
	g.ServeFile(t, map[string]string{"envName": "remote"})
	setOTAEnv(t, g, map[string]string{"TRAVERSAL_CONFIG_ENABLED": "false"})
	cfg, err := load(t.Context(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		cfg.refresh(t.Context())
	}
	if n := g.Fetches(); n != 0 || cfg.Static.EnvName != "test" {
		t.Fatalf("%d fetches with overrides off, EnvName %q", n, cfg.Static.EnvName)
	}
}

// TestRefresh_Overrides: while the connector runs, a changed file applies
// to the Runtime settings; a file that does not build is refused whole and
// the running settings stay; a failed fetch keeps them too; the gateway's
// "no file" restores the local values; and Static settings never change.
func TestRefresh_Overrides(t *testing.T) {
	g := overridestest.New(t, testConnectorID)
	// Each file that applies sets the refresh interval, so the connector
	// fetches every millisecond.
	g.ServeFile(t, map[string]string{
		"pipes.maxLifetime": "1h", "configUpdates.refreshInterval": "1ms",
	})
	setOTAEnv(t, g, map[string]string{"TRAVERSAL_PIPES_MAX_LIFETIME": "3h"})
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	lifetime := func(want time.Duration) func() bool {
		return func() bool { return cfg.Runtime().PipeMaxLifetime == want }
	}
	settle := func() {
		before := g.Fetches()
		eventually(t, "more fetches", func() bool { return g.Fetches() > before+2 })
	}

	g.ServeFile(t, map[string]string{
		"pipes.maxLifetime": "2h", "pipes.tunnelCount": "6", "configUpdates.refreshInterval": "1ms",
	})
	eventually(t, "the changed file", lifetime(2*time.Hour))

	for name, values := range map[string]map[string]string{
		"an invalid value":       {"pipes.maxLifetime": "never", "pipes.idleTimeout": "1m"},
		"a Static value failing": {"pipes.tunnelCount": "9", "pipes.idleTimeout": "1m"},
	} {
		g.ServeFile(t, values)
		settle()
		if rt := cfg.Runtime(); rt.PipeMaxLifetime != 2*time.Hour ||
			rt.PipeIdleTimeout == time.Minute {
			t.Fatalf("%s: the file applied in part: %+v", name, rt)
		}
	}
	g.ServeBody("{")
	settle()
	g.ServeStatus(http.StatusInternalServerError, false)
	settle()
	if !lifetime(2 * time.Hour)() {
		t.Fatalf("a failed fetch changed the settings: %v", cfg.Runtime().PipeMaxLifetime)
	}

	g.ServeStatus(http.StatusNotFound, false)
	eventually(t, "the local value once the file is gone", lifetime(3*time.Hour))
	if cfg.Static.TunnelCount != 2 {
		t.Fatalf("TunnelCount = %d: a Static setting changed while running", cfg.Static.TunnelCount)
	}
}

// TestRefresh_RulesOverride: an override of redaction.rules replaces the
// rules file's rules, and the file's changes do not apply while it does.
func TestRefresh_RulesOverride(t *testing.T) {
	path, write := rulesFile(t)
	write(rule(`a\.example`))
	g := overridestest.New(t, testConnectorID)
	// Each file sets the refresh interval, so the connector fetches every
	// millisecond.
	g.ServeFile(t, map[string]string{"configUpdates.refreshInterval": "1ms"})
	setOTAEnv(t, g, map[string]string{
		"REDACTION_RULES_FILE": path, "REDACTION_RELOAD_INTERVAL": "1ms",
	})
	cfg, err := Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	g.ServeFile(t, map[string]string{
		"redaction.rules": rule(`api\.example\.com`), "configUpdates.refreshInterval": "1ms",
	})
	eventually(t, "the override's rules", covers(cfg, "api.example.com"))
	if covers(cfg, "a.example")() {
		t.Fatal("the override merged with the file's rules instead of replacing them")
	}
	write(rule(`c\.example`))
	time.Sleep(20 * time.Millisecond)
	if covers(cfg, "c.example")() {
		t.Fatal("the file's rules replaced the override's")
	}
	g.ServeStatus(http.StatusNotFound, false)
	eventually(t, "the file's rules once the override is gone", covers(cfg, "c.example"))
}

// TestReload_Refused: the refused gauge is set while the newest settings are
// refused, and cleared once settings apply again, even ones the connector
// built before.
func TestReload_Refused(t *testing.T) {
	path, write := rulesFile(t)
	write(rule(`a\.example`))
	setEnv(t, map[string]string{"REDACTION_RULES_FILE": path})
	cfg, err := load(t.Context(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name    string
		do      func()
		refused bool
	}{
		{"broken", func() { write("rules = [") }, true},
		{"fixed", func() { write(rule(`a\.example`)) }, false},
		{"missing", func() { _ = os.Remove(path) }, true},
		{"back as it was", func() { write(rule(`a\.example`)) }, false},
	} {
		step.do()
		cfg.apply(t.Context())
		cfg.mu.Lock()
		got := cfg.syncState.refused
		cfg.mu.Unlock()
		if got != step.refused {
			t.Fatalf("%s: refused = %v, want %v", step.name, got, step.refused)
		}
	}
}

// TestLoadConfigEnableFlag: overrides are on by default, off with false, and
// an invalid flag stops startup rather than turn them off.
func TestLoadConfigEnableFlag(t *testing.T) {
	g := overridestest.New(t, testConnectorID)
	setOTAEnv(t, g, map[string]string{"TRAVERSAL_CONFIG_ENABLED": ""})
	cfg, err := Load(t.Context())
	if err != nil || !cfg.Static.ConfigEnabled {
		t.Fatalf("OTA should default on: %v", err)
	}
	setOTAEnv(t, g, map[string]string{"TRAVERSAL_CONFIG_ENABLED": "false"})
	cfg, err = Load(t.Context())
	if err != nil || cfg.Static.ConfigEnabled {
		t.Fatalf("OTA should be off: %v", err)
	}
	setOTAEnv(t, g, map[string]string{"TRAVERSAL_CONFIG_ENABLED": "typo"})
	if _, err = Load(t.Context()); err == nil {
		t.Fatal("invalid enable flag silently disabled OTA")
	}
}

// TestSkipped: overrides of locked settings, and of settings this version
// does not have, are skipped, in key order; the rest are not.
func TestSkipped(t *testing.T) {
	o := overrides.File{Values: map[string]string{
		"pipes.maxLifetime": "1h",
		"connectorID":       "x",
		"zzz.unknown":       "x",
		"aaa.unknown":       "x",
	}}
	var got []string
	for _, err := range skipped(o) {
		got = append(got, err.Error())
	}
	want := []string{
		"aaa.unknown: no such setting",
		"TRAVERSAL_CONNECTOR_ID (connectorID): is locked",
		"zzz.unknown: no such setting",
	}
	if len(got) != len(want) {
		t.Fatalf("skipped = %q, want %d", got, len(want))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("skipped[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
