package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadRedactionSource(t *testing.T) {
	for _, tc := range []struct {
		name, file, ota, interval, wantErr string
		wantInterval                       time.Duration
	}{
		{name: "disabled", wantInterval: 10 * time.Second},
		{name: "local", file: "/rules.toml", wantInterval: 10 * time.Second},
		{name: "local explicit OTA off", file: "/rules.toml", ota: "false", wantInterval: 10 * time.Second},
		{name: "local custom interval", file: "/rules.toml", interval: "2s", wantInterval: 2 * time.Second},
		{name: "remote", ota: "true", wantInterval: 10 * time.Second},
		// Both: OTA first, the file as its fallback (startRedaction).
		{name: "both", file: "/rules.toml", ota: "true", wantInterval: 10 * time.Second},
		// An invalid interval runs the default (TestLoad_InvalidValuesRunDefault).
		{name: "zero interval", file: "/rules.toml", interval: "0s", wantInterval: 10 * time.Second},
		{name: "negative interval", file: "/rules.toml", interval: "-1s", wantInterval: 10 * time.Second},
		{name: "malformed interval", file: "/rules.toml", interval: "typo", wantInterval: 10 * time.Second},
		{name: "invalid OTA flag", file: "/rules.toml", ota: "typo", wantErr: "TRAVERSAL_CONFIG_ENABLED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ENV_LEVEL", "development")
			t.Setenv("ENV_NAME", "test")
			t.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")
			// Local files do not require a canonical UUID.
			id := "connector-1"
			if tc.ota == "true" {
				id = configConnectorID
			}
			t.Setenv("TRAVERSAL_CONNECTOR_ID", id)
			t.Setenv("REDACTION_RULES_FILE", tc.file)
			t.Setenv("REDACTION_RELOAD_INTERVAL", tc.interval)
			t.Setenv("TRAVERSAL_CONFIG_ENABLED", tc.ota)
			t.Setenv("TRAVERSAL_CONFIG_ENDPOINT", "")
			t.Setenv("TRAVERSAL_CONFIG_REFRESH_INTERVAL", "30s")
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected %s, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Static.ConfigEnabled != (tc.ota == "true") ||
				cfg.Static.RedactionReloadInterval != tc.wantInterval {
				t.Fatalf(
					"unexpected source settings: OTA=%v interval=%v",
					cfg.Static.ConfigEnabled,
					cfg.Static.RedactionReloadInterval,
				)
			}
			if cfg.Static.RedactionRulesFile != tc.file {
				t.Fatalf("local file %q, want %q", cfg.Static.RedactionRulesFile, tc.file)
			}
		})
	}
}
