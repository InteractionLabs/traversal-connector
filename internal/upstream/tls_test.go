package upstream

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
	"github.com/InteractionLabs/traversal-connector/internal/config/configtest"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
)

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  string
}

func newTestPKI(t *testing.T, cn string) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return &testPKI{
		caCert: cert,
		caKey:  key,
		caPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}
}

func (p *testPKI) issue(
	t *testing.T, cn string, dnsNames []string, eku x509.ExtKeyUsage,
) (tls.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("parse leaf keypair: %v", err)
	}
	return pair, certPEM, keyPEM
}

func newHTTPSUpstream(
	t *testing.T,
	serverCert tls.Certificate,
	clientAuth tls.ClientAuthType,
	clientCAs *x509.CertPool,
) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				w.Header().Set("X-Client-CN", r.TLS.PeerCertificates[0].Subject.CommonName)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
	)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   clientAuth,
		ClientCAs:    clientCAs,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func forwardHTTPS(t *testing.T, c *Client, host string) *httptest.ResponseRecorder {
	t.Helper()
	target := &url.URL{Scheme: "https", Host: host + ":443"}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+"/", nil)
	req.Host = target.Host
	w := httptest.NewRecorder()
	c.Forward(w, req, target)
	return w
}

func TestUpstreamMTLS(t *testing.T) {
	serverPKI := newTestPKI(t, "upstream-server-ca")
	clientPKI := newTestPKI(t, "upstream-client-ca")
	untrustedPKI := newTestPKI(t, "untrusted-client-ca")

	const host = "upstream.internal"
	serverCert, _, _ := serverPKI.issue(t, host, []string{host}, x509.ExtKeyUsageServerAuth)
	_, clientCertPEM, clientKeyPEM := clientPKI.issue(
		t, "connector-identity", nil, x509.ExtKeyUsageClientAuth,
	)
	_, untrustedCertPEM, untrustedKeyPEM := untrustedPKI.issue(
		t, "stranger", nil, x509.ExtKeyUsageClientAuth,
	)

	clientCAPool := x509.NewCertPool()
	clientCAPool.AddCert(clientPKI.caCert)

	mtlsSrv := newHTTPSUpstream(t, serverCert, tls.RequireAndVerifyClientCert, clientCAPool)
	oneWaySrv := newHTTPSUpstream(t, serverCert, tls.NoClientCert, nil)

	newClient := func(t *testing.T, addr string, certPEM, keyPEM *string) *Client {
		t.Helper()
		ca := serverPKI.caPEM
		cfg := configtest.New(func(s *settings.Static, _ *settings.Runtime) {
			s.UpstreamTLSVerify = true
			s.UpstreamTLSCA = &ca
			s.UpstreamTLSCert = certPEM
			s.UpstreamTLSKey = keyPEM
		})
		c, err := New(cfg, dialTo(addr))
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		return c
	}

	t.Run("presents client cert to mTLS upstream", func(t *testing.T) {
		c := newClient(t, mtlsSrv.Listener.Addr().String(), &clientCertPEM, &clientKeyPEM)
		w := forwardHTTPS(t, c, host)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d (%s), want 200", w.Code, w.Body.String())
		}
		if got := w.Header().Get("X-Client-CN"); got != "connector-identity" {
			t.Fatalf("X-Client-CN = %q, want connector-identity", got)
		}
	})

	t.Run("fails against mTLS upstream without client cert", func(t *testing.T) {
		c := newClient(t, mtlsSrv.Listener.Addr().String(), nil, nil)
		w := forwardHTTPS(t, c, host)
		if w.Code != http.StatusBadGateway ||
			w.Header().Get(rawpipe.HeaderReason) != string(rawpipe.UpstreamFailed) {
			t.Fatalf(
				"got %d reason=%q, want 502 %q",
				w.Code, w.Header().Get(rawpipe.HeaderReason), rawpipe.UpstreamFailed,
			)
		}
	})

	t.Run("fails against mTLS upstream with untrusted client cert", func(t *testing.T) {
		c := newClient(t, mtlsSrv.Listener.Addr().String(), &untrustedCertPEM, &untrustedKeyPEM)
		w := forwardHTTPS(t, c, host)
		if w.Code != http.StatusBadGateway ||
			w.Header().Get(rawpipe.HeaderReason) != string(rawpipe.UpstreamFailed) {
			t.Fatalf(
				"got %d reason=%q, want 502 %q",
				w.Code, w.Header().Get(rawpipe.HeaderReason), rawpipe.UpstreamFailed,
			)
		}
	})

	t.Run("still reaches non-mTLS HTTPS upstream when client cert is set", func(t *testing.T) {
		c := newClient(t, oneWaySrv.Listener.Addr().String(), &clientCertPEM, &clientKeyPEM)
		w := forwardHTTPS(t, c, host)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d (%s), want 200", w.Code, w.Body.String())
		}
		if got := w.Header().Get("X-Client-CN"); got != "" {
			t.Fatalf("X-Client-CN = %q, want empty on non-mTLS server", got)
		}
	})

	t.Run("New rejects partial or invalid client cert config", func(t *testing.T) {
		bad := "not-a-key"
		for _, tc := range []struct {
			name string
			cert *string
			key  *string
		}{
			{name: "cert only", cert: &clientCertPEM},
			{name: "key only", key: &clientKeyPEM},
			{name: "bad key", cert: &clientCertPEM, key: &bad},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := configtest.New(func(s *settings.Static, _ *settings.Runtime) {
					s.UpstreamTLSCert = tc.cert
					s.UpstreamTLSKey = tc.key
				})
				if _, err := New(cfg, dialTo("127.0.0.1:1")); err == nil {
					t.Fatal("New() succeeded, want error")
				}
			})
		}
	})
}
