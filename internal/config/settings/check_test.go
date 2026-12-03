package settings

import (
	"strings"
	"testing"
)

// TestOverridesIDMustBeCanonical: overrides need a canonical UUID to address
// their file.
func TestOverridesIDMustBeCanonical(t *testing.T) {
	const id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	s := Static{TraversalControllerURL: "https://edge.example.com",
		ConfigEnabled: true, ConnectorID: id}
	if err := checkOverridesID(s); err != nil {
		t.Fatalf("refused a canonical UUID: %v", err)
	}
	s.ConnectorID = "../other"
	if checkOverridesID(s) == nil {
		t.Fatal("accepted path traversal")
	}
	s.ConnectorID = strings.ToUpper(id)
	if checkOverridesID(s) == nil {
		t.Fatal("accepted noncanonical UUID that would address a different S3 key")
	}
}
