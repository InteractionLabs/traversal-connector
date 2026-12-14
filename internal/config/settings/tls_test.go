package settings

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func ptrTo[T any](v T) *T { return &v }

// generateTestKeyPair returns a freshly-generated self-signed cert and key
// as PEM strings. Used by tests that go through Load() with an https://
// controller URL, since validateControllerConnection calls tls.X509KeyPair.
func generateTestKeyPair(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &priv.PublicKey, priv,
	)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: der},
	))
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = string(pem.EncodeToMemory(
		&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER},
	))
	return certPEM, keyPEM
}

func TestDecodeCertificate(t *testing.T) {
	pemCert := "-----BEGIN CERTIFICATE-----\nMIIBxxx\n-----END CERTIFICATE-----"
	pemKey := "-----BEGIN EC PRIVATE KEY-----\nMIIByyy\n-----END EC PRIVATE KEY-----" //nolint:gosec // test fixture, not a real key
	nonPEM := "some-plain-value"

	b64Cert := base64.StdEncoding.EncodeToString([]byte(pemCert))
	b64Key := base64.StdEncoding.EncodeToString([]byte(pemKey))

	tests := []struct {
		name     string
		input    string
		expected *string
	}{
		{
			name:     "unset returns nil",
			input:    "",
			expected: nil,
		},
		{
			name:     "raw PEM cert is returned as-is",
			input:    pemCert,
			expected: ptrTo(pemCert),
		},
		{
			name:     "raw PEM key is returned as-is",
			input:    pemKey,
			expected: ptrTo(pemKey),
		},
		{
			name:     "base64-encoded PEM cert is decoded",
			input:    b64Cert,
			expected: ptrTo(pemCert),
		},
		{
			name:     "base64-encoded PEM key is decoded",
			input:    b64Key,
			expected: ptrTo(pemKey),
		},
		{
			name:     "non-PEM non-base64 value is returned as-is",
			input:    nonPEM,
			expected: ptrTo(nonPEM),
		},
		{
			name:     "invalid base64 is returned as-is",
			input:    "not!valid!base64!!!",
			expected: ptrTo("not!valid!base64!!!"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decodeCertificate(tt.input)

			if diff := cmp.Diff(tt.expected, got); diff != "" {
				t.Errorf("decodeCertificate() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestBuildClientTLSConfig(t *testing.T) {
	t.Run("nil when no client cert/key", func(t *testing.T) {
		got, err := BuildClientTLSConfig(Static{})
		if err != nil {
			t.Fatalf("BuildClientTLSConfig() error: %v", err)
		}
		if got != nil {
			t.Errorf("expected nil config when certs absent, got %+v", got)
		}
	})

	t.Run("error on malformed cert", func(t *testing.T) {
		_, err := BuildClientTLSConfig(Static{
			TLSCert: ptrTo("not a cert"),
			TLSKey:  ptrTo("not a key"),
		})
		if err == nil {
			t.Error("expected error for malformed cert, got nil")
		}
	})

}

func TestBuildClientTLSConfigUsesDefaultSystemRootsWithoutCustomCA(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	originalSystemCertPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) {
		t.Fatal("systemCertPool must not be called without a custom controller CA")
		return nil, nil
	}
	t.Cleanup(func() { systemCertPool = originalSystemCertPool })

	for _, tc := range []struct {
		name  string
		tlsCA *string
	}{
		{name: "nil", tlsCA: nil},
		{name: "empty", tlsCA: ptrTo("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tlsConfig, err := BuildClientTLSConfig(Static{
				TLSCert: ptrTo(certPEM),
				TLSKey:  ptrTo(keyPEM),
				TLSCA:   tc.tlsCA,
			})
			if err != nil {
				t.Fatalf("BuildClientTLSConfig() failed: %v", err)
			}
			if tlsConfig.RootCAs != nil {
				t.Error("expected nil RootCAs so TLS uses the default system trust store")
			}
		})
	}
}

func TestBuildClientTLSConfigExtendsSystemRootsWithCustomCA(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	systemRoot, _ := newTestRootCA(t, "fake system root", 1)
	customRoot, customPEM := newTestRootCA(t, "custom root", 2)
	systemRoots := x509.NewCertPool()
	systemRoots.AddCert(systemRoot)

	originalSystemCertPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return systemRoots, nil }
	t.Cleanup(func() { systemCertPool = originalSystemCertPool })

	customCA := string(customPEM)
	tlsConfig, err := BuildClientTLSConfig(Static{
		TLSCert: ptrTo(certPEM),
		TLSKey:  ptrTo(keyPEM),
		TLSCA:   &customCA,
	})
	if err != nil {
		t.Fatalf("BuildClientTLSConfig() failed: %v", err)
	}

	assertCertificateTrusted(t, systemRoot, tlsConfig.RootCAs)
	assertCertificateTrusted(t, customRoot, tlsConfig.RootCAs)
}

func TestBuildClientTLSConfigRejectsInvalidCustomCA(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	originalSystemCertPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return x509.NewCertPool(), nil }
	t.Cleanup(func() { systemCertPool = originalSystemCertPool })

	invalidCA := "not a PEM certificate"
	_, err := BuildClientTLSConfig(Static{
		TLSCert: ptrTo(certPEM),
		TLSKey:  ptrTo(keyPEM),
		TLSCA:   &invalidCA,
	})
	if err == nil || err.Error() != "failed to parse controller CA certificate" {
		t.Fatalf("expected invalid custom CA error, got %v", err)
	}
}

func TestBuildClientTLSConfigReturnsSystemCertPoolError(t *testing.T) {
	certPEM, keyPEM := generateTestKeyPair(t)
	wantErr := errors.New("system trust store unavailable")
	originalSystemCertPool := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return nil, wantErr }
	t.Cleanup(func() { systemCertPool = originalSystemCertPool })

	_, customPEM := newTestRootCA(t, "custom root", 3)
	customCA := string(customPEM)
	_, err := BuildClientTLSConfig(Static{
		TLSCert: ptrTo(certPEM),
		TLSKey:  ptrTo(keyPEM),
		TLSCA:   &customCA,
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected system certificate pool error, got %v", err)
	}
	if got, want := err.Error(), "failed to load system certificate pool for controller TLS: system trust store unavailable"; got != want {
		t.Fatalf("error mismatch: got %q, want %q", got, want)
	}
}

func newTestRootCA(t *testing.T, commonName string, serial int64) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(1<<31, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test CA: %v", err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func assertCertificateTrusted(t *testing.T, cert *x509.Certificate, roots *x509.CertPool) {
	t.Helper()
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Errorf("expected %q to be trusted: %v", cert.Subject.CommonName, err)
	}
}
