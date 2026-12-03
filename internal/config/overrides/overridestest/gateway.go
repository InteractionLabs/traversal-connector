// Package overridestest stands in for the edge gateway's config overrides
// route, for tests.
package overridestest

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// Gateway serves one connector's overrides file over the h2c an http://
// controller URL speaks, or, from NewTLS, over the TLS an https:// one
// does. It starts with the gateway's answer for a connector with no file.
type Gateway struct {
	server      *httptest.Server
	connectorID string
	fetches     atomic.Int32

	mu sync.Mutex
	// status is the answer: 200 serves body with an ETag, and 404 is the
	// gateway's marked "no file" unless unmarked is set.
	status   int
	body     string
	unmarked bool
}

// New is a Gateway for connectorID, closed when tb ends.
func New(tb testing.TB, connectorID string) *Gateway {
	tb.Helper()
	g := unstarted(connectorID)
	g.server.Config.Protocols = new(http.Protocols)
	g.server.Config.Protocols.SetUnencryptedHTTP2(true)
	g.server.Start()
	tb.Cleanup(g.server.Close)
	return g
}

// NewTLS is New over TLS. It asks for a client certificate, as the edge
// gateway does, but accepts any; CA is the certificate that verifies it.
func NewTLS(tb testing.TB, connectorID string) *Gateway {
	tb.Helper()
	g := unstarted(connectorID)
	g.server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	g.server.EnableHTTP2 = true
	g.server.StartTLS()
	tb.Cleanup(g.server.Close)
	return g
}

func unstarted(connectorID string) *Gateway {
	g := &Gateway{connectorID: connectorID, status: http.StatusNotFound}
	g.server = httptest.NewUnstartedServer(http.HandlerFunc(g.serve))
	return g
}

// URL is the gateway's address, a controller URL.
func (g *Gateway) URL() string { return g.server.URL }

// CA is the PEM certificate that verifies a Gateway from NewTLS.
func (g *Gateway) CA() string {
	return string(pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: g.server.Certificate().Raw}))
}

// Close stops the gateway, so fetches fail.
func (g *Gateway) Close() { g.server.Close() }

// Fetches counts the requests the gateway has had.
func (g *Gateway) Fetches() int32 { return g.fetches.Load() }

// ServeFile answers with an overrides file of these overrides, at revision
// 7.
func (g *Gateway) ServeFile(tb testing.TB, values map[string]string) {
	tb.Helper()
	g.ServeRevision(tb, 7, values)
}

// ServeRevision answers with an overrides file of these overrides, at
// revision.
func (g *Gateway) ServeRevision(tb testing.TB, revision int64, values map[string]string) {
	tb.Helper()
	g.ServeBody(fileJSON(tb, revision, values))
}

// ServeBody answers 200 with body.
func (g *Gateway) ServeBody(body string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status, g.body, g.unmarked = http.StatusOK, body, false
}

// ServeStatus answers with status, and for 404 the gateway's "no file"
// marker unless unmarked.
func (g *Gateway) ServeStatus(status int, unmarked bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status, g.body, g.unmarked = status, "", unmarked
}

func (g *Gateway) serve(w http.ResponseWriter, r *http.Request) {
	g.fetches.Add(1)
	if r.URL.Path != "/v1/config-overrides/"+g.connectorID {
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	status, body, unmarked := g.status, g.body, g.unmarked
	g.mu.Unlock()
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256([]byte(body)))
	switch {
	case status == http.StatusNotFound && !unmarked:
		w.Header().Set("X-Traversal-Config-Overrides", "none")
	case status == http.StatusOK && r.Header.Get("If-None-Match") == etag:
		w.WriteHeader(http.StatusNotModified)
		return
	case status == http.StatusOK:
		w.Header().Set("ETag", etag)
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// fileJSON is an overrides file of these overrides, at revision.
func fileJSON(tb testing.TB, revision int64, values map[string]string) string {
	tb.Helper()
	type entry struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	file := struct {
		SchemaVersion int     `json:"schema_version"`
		Revision      int64   `json:"revision"`
		Overrides     []entry `json:"overrides"`
	}{SchemaVersion: 1, Revision: revision, Overrides: []entry{}}
	for k, v := range values {
		file.Overrides = append(file.Overrides, entry{k, v})
	}
	data, err := json.Marshal(file)
	if err != nil {
		tb.Fatal(err)
	}
	return string(data)
}
