package client

import (
	"bytes"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
)

// TestCheckConnectivity_LogsNoCredentials: the controller and proxy URLs are
// logged as the settings report shows them, without userinfo or query, even
// in why a test failed.
func TestCheckConnectivity_LogsNoCredentials(t *testing.T) {
	const canary = "CUSTOMER_CANARY"
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // every dial is refused at once
	var logs bytes.Buffer
	previous := slog.Default()
	debug := &slog.HandlerOptions{Level: slog.LevelDebug}
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, debug)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	err = CheckConnectivity(settings.Static{
		TraversalControllerURL: "https://u:" + canary + "@" + addr + "/?key=" + canary,
		EgressProxyURL:         "http://u:" + canary + "@" + addr + "/?key=" + canary,
	})
	if err == nil {
		t.Fatal("connectivity to a closed port passed")
	}
	if !strings.Contains(logs.String(), "traversal_controller_url=https://"+addr+"/ ") {
		t.Errorf("the controller URL is not logged as the report shows it:\n%s", logs.String())
	}
	for line := range strings.Lines(logs.String() + err.Error()) {
		if strings.Contains(line, canary) {
			t.Errorf("a credential reached the logs: %s", line)
		}
	}
}
