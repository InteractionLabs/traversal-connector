package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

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
