package config

import (
	"strings"
	"testing"
)

const configConnectorID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func TestLoadRejectsConfigEndpointOverride(t *testing.T) {
	t.Setenv("ENV_LEVEL", "development")
	t.Setenv("ENV_NAME", "test")
	t.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")
	t.Setenv("TRAVERSAL_CONNECTOR_ID", "connector-1")
	t.Setenv("TRAVERSAL_CONFIG_ENDPOINT", "https://other.example.com/config")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRAVERSAL_CONFIG_ENDPOINT") {
		t.Fatalf("expected endpoint override error, got %v", err)
	}
}

func TestLoadConfigEnableFlag(t *testing.T) {
	t.Setenv("ENV_LEVEL", "development")
	t.Setenv("ENV_NAME", "test")
	t.Setenv("TRAVERSAL_CONTROLLER_URL", "http://localhost:9080")
	t.Setenv("TRAVERSAL_CONNECTOR_ID", configConnectorID)
	t.Setenv("TRAVERSAL_CONFIG_ENABLED", "")
	cfg, err := Load()
	if err != nil || cfg.Static.ConfigEnabled {
		t.Fatalf("polling should default off: %v", err)
	}
	t.Setenv("TRAVERSAL_CONFIG_ENABLED", "true")
	cfg, err = Load()
	if err != nil || !cfg.Static.ConfigEnabled {
		t.Fatalf("polling should be enabled: %v", err)
	}
	t.Setenv("TRAVERSAL_CONFIG_ENABLED", "typo")
	if _, err = Load(); err == nil {
		t.Fatal("invalid enable flag silently disabled redaction")
	}
}
