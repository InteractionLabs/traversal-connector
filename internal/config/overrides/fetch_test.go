package overrides

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/InteractionLabs/traversal-connector/internal/config/overrides/overridestest"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
)

const testConnectorID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func TestOverridesURLUsesOnlyControllerOrigin(t *testing.T) {
	for _, tc := range []struct{ controller, origin string }{
		{"https://edge.example.com", "https://edge.example.com"},
		{"https://edge.example.com:443/rpc", "https://edge.example.com:443"},
		{"https://edge.example.com/custom%2Fpath?ignored=1#fragment", "https://edge.example.com"},
		{"https://user:pass@edge.example.com/rpc", "https://edge.example.com"},
		{"http://localhost:9080/base", "http://localhost:9080"},
		{"https://[::1]:9443/base", "https://[::1]:9443"},
	} {
		s := settings.Static{TraversalControllerURL: tc.controller, ConfigEnabled: true,
			ConnectorID: testConnectorID}
		got, err := overridesURL(s)
		if err != nil || got != tc.origin+"/v1/config-overrides/"+testConnectorID {
			t.Fatalf("URL: %q, %v", got, err)
		}
	}
}

// TestFetch: what each gateway answer means. Only the gateway's marked 404
// means there is no file; an unchanged file, or the same "no file" again,
// is not a change; a file the connector cannot read is errMalformed, and is
// not remembered.
func TestFetch(t *testing.T) {
	g := overridestest.New(t, testConnectorID)
	f, err := NewFetcher(
		settings.Static{TraversalControllerURL: g.URL(), ConnectorID: testConnectorID},
	)
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		changed   bool
		err       bool
		malformed bool
		keys      int
	}
	for _, step := range []struct {
		name  string
		serve func()
		want  want
	}{
		{"no file", func() { g.ServeStatus(http.StatusNotFound, false) }, want{changed: true}},
		{"still no file", func() {}, want{}},
		{"a file", func() { g.ServeFile(t, map[string]string{"envName": "a"}) }, want{changed: true, keys: 1}},
		{"the same file", func() {}, want{}},
		{"a new file", func() { g.ServeFile(t, map[string]string{"envName": "b", "httpPort": "1"}) }, want{changed: true, keys: 2}},
		{"unmarked 404", func() { g.ServeStatus(http.StatusNotFound, true) }, want{err: true}},
		{"server error", func() { g.ServeStatus(http.StatusBadGateway, false) }, want{err: true}},
		{"redirect", func() { g.ServeStatus(http.StatusFound, false) }, want{err: true}},
		{"malformed", func() { g.ServeBody("{") }, want{err: true, malformed: true}},
		{"malformed again", func() {}, want{err: true, malformed: true}},
		{"too large", func() { g.ServeBody(strings.Repeat(" ", maxOverridesBytes+1)) }, want{err: true, malformed: true}},
		{"no file once more", func() { g.ServeStatus(http.StatusNotFound, false) }, want{changed: true}},
	} {
		step.serve()
		o, changed, err := f.Fetch(t.Context())
		got := want{changed: changed, err: err != nil, malformed: errors.Is(err, errMalformed),
			keys: len(o.Values)}
		if got != step.want {
			t.Fatalf("%s: got %+v (%v), want %+v", step.name, got, err, step.want)
		}
	}
}

// TestFetcherMTLSAndRouting: the fetch uses the controller connection's
// client certificate, CA, egress proxy and connect-to routing, over HTTP/2,
// and never follows a redirect.
func TestFetcherMTLSAndRouting(t *testing.T) {
	cert, key := generateTestKeyPair(t)
	for _, mode := range []string{"direct", "proxy", "connect-to"} {
		t.Run(mode, func(t *testing.T) {
			var sawClient, sawProxy atomic.Bool
			server := httptest.NewUnstartedServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					sawClient.Store(len(r.TLS.PeerCertificates) == 1)
					if r.URL.Path != "/v1/config-overrides/"+testConnectorID {
						t.Errorf("unexpected path %s", r.URL.Path)
					}
					if mode == "connect-to" && r.Host != "127.0.0.1:1" {
						t.Errorf("connect-to changed logical authority: %s", r.Host)
					}
					if r.ProtoMajor != 2 {
						t.Errorf("controller connection is %s, want HTTP/2", r.Proto)
					}
					w.Header().Set(noOverridesHeader, "none")
					w.WriteHeader(http.StatusNotFound)
				}),
			)
			server.TLS = &tls.Config{
				ClientAuth: tls.RequireAnyClientCert,
				MinVersion: tls.VersionTLS12,
			}
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			ca := string(pem.EncodeToMemory(
				&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			s := settings.Static{
				TraversalControllerURL: server.URL,
				ConnectorID:            testConnectorID,
				TLSCert:                &cert,
				TLSKey:                 &key,
				TLSCA:                  &ca,
			}
			if mode == "connect-to" {
				s.TraversalControllerURL = "https://127.0.0.1:1"
				s.TraversalControllerConnectTo = server.Listener.Addr().String()
			}
			if mode == "proxy" {
				proxy := httptest.NewServer(
					http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method != http.MethodConnect {
							http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
							return
						}
						sawProxy.Store(true)
						upstream, err := net.Dial("tcp", server.Listener.Addr().String())
						if err != nil {
							t.Error(err)
							return
						}
						defer upstream.Close()
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						defer conn.Close()
						_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
						go func() {
							defer upstream.Close()
							_, _ = io.Copy(upstream, conn)
						}()
						_, _ = io.Copy(conn, upstream)
					}),
				)
				defer proxy.Close()
				s.EgressProxyURL = proxy.URL
			}
			f, err := NewFetcher(s)
			if err != nil {
				t.Fatal(err)
			}
			defer f.client.CloseIdleConnections()
			if _, _, err := f.Fetch(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !sawClient.Load() || (mode == "proxy" && !sawProxy.Load()) {
				t.Fatal("the fetch did not use the expected mTLS/proxy transport")
			}
			if f.client.Timeout <= 0 {
				t.Fatal("the fetch has no timeout")
			}
			if err = f.client.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
				t.Fatal("redirects are followed")
			}
		})
	}
}
