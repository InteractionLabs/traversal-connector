package settings

import (
	"strings"
	"testing"
	"time"
)

const configConnectorID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func TestConfigURLUsesOnlyControllerOrigin(t *testing.T) {
	for _, tc := range []struct{ controller, origin string }{
		{"https://edge.example.com", "https://edge.example.com"},
		{"https://edge.example.com:443/rpc", "https://edge.example.com:443"},
		{"https://edge.example.com/custom%2Fpath?ignored=1#fragment", "https://edge.example.com"},
		{"https://user:pass@edge.example.com/rpc", "https://edge.example.com"},
		{"http://localhost:9080/base", "http://localhost:9080"},
		{"https://[::1]:9443/base", "https://[::1]:9443"},
	} {
		cfg := Static{TraversalControllerURL: tc.controller, ConfigEnabled: true,
			ConnectorID: configConnectorID, ConfigRefreshInterval: time.Second}
		if err := validateRemoteConfig(cfg); err != nil {
			t.Fatal(err)
		}
		got, err := cfg.ConfigURL()
		if err != nil || got != tc.origin+"/v1/config/"+configConnectorID {
			t.Fatalf("URL: %q, %v", got, err)
		}
	}
}

// TestRemoteConfigInvalidID: OTA needs a canonical UUID to address its
// config. TestLoad_InvalidValues covers the refresh interval.
func TestRemoteConfigInvalidID(t *testing.T) {
	cfg := Static{TraversalControllerURL: "https://edge.example.com",
		ConfigEnabled: true, ConnectorID: "../other",
		ConfigRefreshInterval: time.Second}
	if validateRemoteConfig(cfg) == nil {
		t.Fatal("accepted path traversal")
	}
	cfg.ConnectorID = strings.ToUpper(configConnectorID)
	if validateRemoteConfig(cfg) == nil {
		t.Fatal("accepted noncanonical UUID that would address a different S3 key")
	}
}
