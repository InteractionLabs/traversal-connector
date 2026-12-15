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

// TestCheck_ErrorsHideURLs: an error about a URL setting never quotes it:
// not its userinfo or query, which the report leaves out, nor any part of a
// URL that does not parse, which the report shows only as set.
func TestCheck_ErrorsHideURLs(t *testing.T) {
	const secret = "hunter2"
	for _, c := range []struct{ endpoint, secret string }{
		{"https://u:" + secret + "@collector.example.com/%zz", secret}, // does not parse
		{"http://" + secret + ":pw@collector.example.com", secret},     // cleartext
		{"http://collector.example.com/v1?key=" + secret, secret},      // cleartext
		{"https://u:pw@/v1?key=" + secret, secret},                     // no host
		// An unescaped "/" in the password: the digits before it parse as
		// the port.
		{"https://u:99999/pw@collector.example.com", "99999"},
	} {
		err := otlpEndpoint{"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", c.endpoint}.validate()
		if err == nil || strings.Contains(err.Error(), c.secret) {
			t.Errorf("endpoint %q: %v", c.endpoint, err)
		}
	}
	for _, controller := range []string{
		"https://u:" + secret + "@controller.example.com/%zz", // does not parse
		secret + ":pw@controller.example.com",                 // the user parses as the scheme
	} {
		err := validateControllerConnection(Static{TraversalControllerURL: controller})
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("controller URL %q: %v", controller, err)
		}
	}
}

func TestValidateUpstreamTLS(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	otherCertPEM, _ := generateTestKeyPair(t)
	const canary = "canary-private-material"

	if err := validateUpstreamTLS(Static{}); err != nil {
		t.Fatalf("unset upstream client TLS: %v", err)
	}
	if err := validateUpstreamTLS(Static{
		UpstreamTLSCert: ptrTo(certPEM),
		UpstreamTLSKey:  ptrTo(keyPEM),
	}); err != nil {
		t.Fatalf("valid upstream client TLS: %v", err)
	}
	if err := validateUpstreamTLS(Static{UpstreamTLSCert: ptrTo(certPEM)}); err == nil {
		t.Fatal("accepted cert without key")
	}
	if err := validateUpstreamTLS(Static{UpstreamTLSKey: ptrTo(keyPEM)}); err == nil {
		t.Fatal("accepted key without cert")
	}
	if err := validateUpstreamTLS(Static{
		UpstreamTLSCert: ptrTo(otherCertPEM),
		UpstreamTLSKey:  ptrTo(keyPEM),
	}); err == nil {
		t.Fatal("accepted mismatched cert and key")
	}
	err := validateUpstreamTLS(Static{
		UpstreamTLSCert: ptrTo(certPEM),
		UpstreamTLSKey:  ptrTo(canary),
	})
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("invalid key error = %v, must fail without leaking key material", err)
	}
}
