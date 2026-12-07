package rawpipe_test

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/InteractionLabs/traversal-connector/connector-lib/rawpipe"
)

func TestTenantID(t *testing.T) {
	const org, conn = "0b6e5a3c-1d2f-4a5b-8c7d-9e0f1a2b3c4d", "6f1c0a52-8d3e-4b7a-9c21-5e4f3a2b1d00"
	for uri, want := range map[string][2]string{
		"spiffe://traversal.com/tenant/" + org + "/acme":                   {org, ""},
		"spiffe://traversal.com/tenant/" + org + "/acme/connector/" + conn: {org, conn},
		"spiffe://traversal.com/tenant/" + org + "/acme/processor/" + conn: {org, ""},
	} {
		if o, c, ok := rawpipe.TenantID(uri); !ok || o != want[0] || c != want[1] {
			t.Errorf("TenantID(%q) = %q %q %v", uri, o, c, ok)
		}
	}
	for _, uri := range []string{
		"spiffe://traversal.com/processor/x",
		"spiffe://traversal.com/tenant/ORG/acme",
		"spiffe://traversal.com/tenant/" + org + "/acme/connector/c1",
		"spiffe://traversal.com/tenant/" + org + "/acme/other/" + conn,
		"",
	} {
		if _, _, ok := rawpipe.TenantID(uri); ok {
			t.Errorf("TenantID(%q) accepted", uri)
		}
	}
	if rawpipe.IsConnectorID(strings.ToUpper(conn)) || !rawpipe.IsConnectorID(conn) {
		t.Error("IsConnectorID")
	}
}

func TestPreface(t *testing.T) {
	const conn = "6f1c0a52-8d3e-4b7a-9c21-5e4f3a2b1d00"
	root := rawpipe.RootFingerprint([]byte("root DER"))
	if len(root) != 16 {
		t.Fatalf("fingerprint %q", root)
	}
	for _, c := range []struct {
		hello rawpipe.Hello
		want  string
	}{
		{rawpipe.Hello{ConnectorID: conn}, rawpipe.Preface + " " + conn + "\n"},
		{rawpipe.Hello{ConnectorID: conn, Roots: []string{root, "0123456789abcdef"},
			Kids: []string{"k1", "k2"}}, rawpipe.Preface + " " + conn +
			" roots=" + root + ",0123456789abcdef kids=k1,k2\n"},
		{rawpipe.Hello{ConnectorID: conn, Kids: []string{"k1"}, Version: "v0.12.0",
			Commit: "1af101dc3ddf6fa2a731724930a599bca7848762",
			Pod:    "traversal-connector-7d9f8c6b5-x2k4q",
			Boot:   "2f7c3a52-5b8e-4d49-9f1e-8d1c2b0a6e11"}, rawpipe.Preface + " " + conn +
			" kids=k1 version=v0.12.0 commit=1af101dc3ddf6fa2a731724930a599bca7848762" +
			" pod=traversal-connector-7d9f8c6b5-x2k4q boot=2f7c3a52-5b8e-4d49-9f1e-8d1c2b0a6e11\n"},
	} {
		var b strings.Builder
		if err := rawpipe.WritePreface(&b, c.hello); err != nil || b.String() != c.want {
			t.Fatalf("WritePreface = %q, %v; want %q", b.String(), err, c.want)
		}
		if got, ok := rawpipe.ParsePreface(b.String()); !ok || !reflect.DeepEqual(got, c.hello) {
			t.Fatalf("ParsePreface(%q) = %+v %v", b.String(), got, ok)
		}
	}
	for name, kids := range map[string][]string{
		"empty kid": {""}, "comma": {"a,b"}, "space": {"a b"}, "long": {strings.Repeat("k", 512)},
	} {
		if err := rawpipe.WritePreface(io.Discard, rawpipe.Hello{ConnectorID: conn, Kids: kids}); err == nil {
			t.Errorf("WritePreface with %s: accepted", name)
		}
	}
	if err := rawpipe.WritePreface(io.Discard, rawpipe.Hello{ConnectorID: strings.ToUpper(conn)}); err == nil {
		t.Error("WritePreface with an upper-case connector ID: accepted")
	}

	// Unknown fields are ignored, so a connector can report more without a
	// controller release; the tag, the connector ID and known fields are
	// strict.
	if h, ok := rawpipe.ParsePreface(
		rawpipe.Preface + " " + conn + " future=x kids=k1\n"); !ok || h.ConnectorID != conn ||
		len(h.Kids) != 1 {
		t.Errorf("unknown field: %+v %v", h, ok)
	}
	for _, line := range []string{
		rawpipe.Preface + "\n",
		rawpipe.Preface + " " + strings.ToUpper(conn) + "\n",
		"TRAVERSAL-TUNNEL/2 " + conn + "\n",
		rawpipe.Preface + "  " + conn + "\n",
		rawpipe.Preface + " " + conn + " bare\n",
		rawpipe.Preface + " " + conn + " kids=a kids=b\n",
		rawpipe.Preface + " " + conn + " =x\n",
	} {
		if _, ok := rawpipe.ParsePreface(line); ok {
			t.Errorf("ParsePreface(%q) accepted", line)
		}
	}
}

// TestPrefaceOmits: a single-value field that is not a preface value, or
// would push the line over the cap, is left out and named by Omitted, and
// the line is still written; an empty one is simply absent.
func TestPrefaceOmits(t *testing.T) {
	const conn = "6f1c0a52-8d3e-4b7a-9c21-5e4f3a2b1d00"
	const boot = "2f7c3a52-5b8e-4d49-9f1e-8d1c2b0a6e11"
	// A kid that leaves room for boot but not for the longer pod.
	kid := strings.Repeat("k", 400)
	for _, c := range []struct {
		name    string
		hello   rawpipe.Hello
		want    string
		omitted []string
	}{
		{"invalid", rawpipe.Hello{ConnectorID: conn, Version: "v 1", Commit: "",
			Pod: "a,b", Boot: boot}, " boot=" + boot, []string{"version", "pod"}},
		{"over the cap", rawpipe.Hello{ConnectorID: conn, Kids: []string{kid},
			Pod: strings.Repeat("p", 100), Boot: boot}, " kids=" + kid + " boot=" + boot,
			[]string{"pod"}},
	} {
		var b strings.Builder
		if err := rawpipe.WritePreface(&b, c.hello); err != nil {
			t.Fatalf("%s: WritePreface: %v", c.name, err)
		}
		if want := rawpipe.Preface + " " + conn + c.want + "\n"; b.String() != want {
			t.Errorf("%s: WritePreface = %q, want %q", c.name, b.String(), want)
		}
		if got := c.hello.Omitted(); !reflect.DeepEqual(got, c.omitted) {
			t.Errorf("%s: Omitted = %q, want %q", c.name, got, c.omitted)
		}
	}
}

// TestReadPreface: a line at the cap, its newline included, is read and
// what follows it left; one byte more, or a line ParsePreface refuses, is
// ErrPreface; a reader that fails first is not.
func TestReadPreface(t *testing.T) {
	const conn = "6f1c0a52-8d3e-4b7a-9c21-5e4f3a2b1d00"
	line := rawpipe.Preface + " " + conn + " kids=k1\n"
	r := bufio.NewReader(strings.NewReader(line + "rest"))
	if h, err := rawpipe.ReadPreface(r); err != nil || h.ConnectorID != conn ||
		strings.Join(h.Kids, ",") != "k1" {
		t.Fatalf("ReadPreface = %+v %v", h, err)
	}
	if rest, _ := io.ReadAll(r); string(rest) != "rest" {
		t.Fatalf("left %q, want the bytes after the preface", rest)
	}
	prefix := rawpipe.Preface + " " + conn + " pad="
	pad := func(n int) string { return prefix + strings.Repeat("x", n-len(prefix)-1) + "\n" }
	if _, err := rawpipe.ReadPreface(bufio.NewReader(strings.NewReader(
		pad(rawpipe.MaxPrefaceLen)))); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	for name, in := range map[string]string{
		"over the cap": pad(rawpipe.MaxPrefaceLen + 1),
		"bad preface":  rawpipe.Preface + " not-a-connector\n",
	} {
		_, err := rawpipe.ReadPreface(bufio.NewReader(strings.NewReader(in)))
		if !errors.Is(err, rawpipe.ErrPreface) {
			t.Errorf("%s: %v, want ErrPreface", name, err)
		}
	}
	_, err := rawpipe.ReadPreface(bufio.NewReader(strings.NewReader(rawpipe.Preface)))
	if !errors.Is(err, io.EOF) || errors.Is(err, rawpipe.ErrPreface) {
		t.Errorf("cut short: %v, want EOF", err)
	}
}

func TestCheckIdentity(t *testing.T) {
	const org, conn = "0b6e5a3c-1d2f-4a5b-8c7d-9e0f1a2b3c4d", "6f1c0a52-8d3e-4b7a-9c21-5e4f3a2b1d00"
	other := strings.Replace(conn, "6", "7", 1)
	tenant := "spiffe://traversal.com/tenant/" + org + "/acme"
	for _, san := range []string{
		tenant,
		tenant + "/connector/" + conn,
		tenant + "/connector/" + other,
		tenant + "/processor/" + other,
	} {
		if err := rawpipe.CheckIdentity(san, conn); err != nil {
			t.Errorf("CheckIdentity(%q, %q): %v", san, conn, err)
		}
	}
	for name, c := range map[string][2]string{
		"not a tenant":          {"spiffe://traversal.com/processor/x", conn},
		"no SAN":                {"", conn},
		"upper-case connector":  {tenant, strings.ToUpper(conn)},
		"connector ID not UUID": {tenant, "c1"},
	} {
		if err := rawpipe.CheckIdentity(c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestLabel: a known reason labels as itself; anything else, Other included,
// is not Known and labels as Other.
func TestLabel(t *testing.T) {
	for r, want := range map[rawpipe.Reason]rawpipe.Reason{
		rawpipe.DialFailed: rawpipe.DialFailed, "made_up": rawpipe.Other, "": rawpipe.Other,
		rawpipe.Other: rawpipe.Other,
	} {
		if got := r.Label(); got != want {
			t.Errorf("%q.Label() = %q, want %q", r, got, want)
		}
		if known := want != rawpipe.Other; r.Known() != known {
			t.Errorf("%q.Known() = %v, want %v", r, !known, known)
		}
	}
}

func TestIsNoTunnel(t *testing.T) {
	for r, want := range map[*rawpipe.Refusal]bool{
		{Status: http.StatusServiceUnavailable}:                           true,
		{Status: http.StatusServiceUnavailable, Reason: rawpipe.NoTunnel}: false,
		{Status: http.StatusServiceUnavailable, Reason: rawpipe.Capacity}: false,
		{Status: http.StatusBadGateway}:                                   false,
		nil:                                                               false,
	} {
		if got := rawpipe.IsNoTunnel(r); got != want {
			t.Errorf("IsNoTunnel(%+v) = %v", r, got)
		}
	}
}

// TestWireNames pins names other repositories send or match on: the edge
// gateway's Envoy config, the edge controller's requests, and the
// Integration Proxy's probes.
func TestWireNames(t *testing.T) {
	for got, want := range map[string]string{
		rawpipe.HeaderPeerURISAN:             "X-Traversal-Peer-Uri-San",
		rawpipe.DescribeMethod:               "TRAVERSAL-DESCRIBE",
		rawpipe.RestartMethod:                "TRAVERSAL-RESTART",
		rawpipe.ProbeAuthority:               "traversal-connector.internal:443",
		string(rawpipe.RedactionUnsupported): "redaction_unsupported",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
