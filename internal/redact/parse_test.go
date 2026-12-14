package redact

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/pelletier/go-toml/v2"
)

const localRules = `version = "v1"
default_replacement = "[LOCAL]"
[[rules]]
name = "token"
type = "regex"
pattern = 'secret'
hosts = ['.*']
`

// compileTOML is a rules file's rules, as the connector reads them.
func compileTOML(content string) (Rules, error) {
	var r Rules
	err := r.UnmarshalText([]byte(content))
	return r, err
}

// TestUnmarshalText: a rules file is lenient about fields it does not know,
// strict about the rules it runs, and never quotes its contents in an error.
func TestUnmarshalText(t *testing.T) {
	for _, tc := range []struct {
		name, content, want string
		wantErr             bool
	}{
		{name: "rules", content: localRules, want: "[LOCAL]"},
		{name: "explicit empty", content: "rules=[]", want: "secret"},
		{name: "version only", content: `version="v1"`, want: "secret"},
		{name: "invalid TOML", content: "CUSTOMER_CANARY = [", wantErr: true},
		{name: "invalid pattern", content: strings.ReplaceAll(localRules, "'secret'", "'[CUSTOMER_CANARY'"), wantErr: true},
		{name: "invalid host", content: strings.Replace(localRules, "hosts = ['.*']", "hosts=['.*', '[CUSTOMER_CANARY']", 1), wantErr: true},
		// v0.9 rules files: a rule without hosts covers every host.
		{name: "no hosts", content: strings.Replace(localRules, "hosts = ['.*']\n", "", 1), want: "[LOCAL]"},
		{name: "empty hosts", content: strings.Replace(localRules, "['.*']", "[]", 1), want: "[LOCAL]"},
		{name: "unsupported type", content: strings.ReplaceAll(localRules, `"regex"`, `"CUSTOMER_CANARY"`), wantErr: true},
		{name: "omitted type", content: strings.ReplaceAll(localRules, "type = \"regex\"\n", ""), wantErr: true},
		{name: "mixed valid and invalid types", content: localRules + "\n[[rules]]\nname='bad'\ntype='CUSTOMER_CANARY'\npattern='secret'\nhosts=['.*']", wantErr: true},
		{name: "unknown top-level field", content: "owner='security'\n" + localRules, want: "[LOCAL]"},
		{name: "unknown rule field", content: localRules + "\nCUSTOMER_CANARY=true", want: "[LOCAL]"},
		{name: "unknown rule table", content: localRules + "\n[rules.metadata]\nowner='security'", want: "[LOCAL]"},
		{name: "unknown top-level table", content: localRules + "\n[metadata]\nowner='security'", want: "[LOCAL]"},
		{name: "unknown fields without rules", content: "owner='security'\n[metadata]\nnote='empty'", want: "secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := compileTOML(tc.content)
			if tc.wantErr {
				if err == nil {
					t.Fatal("invalid rules accepted")
				}
				if strings.Contains(err.Error(), "CUSTOMER_CANARY") {
					t.Fatalf("rule contents leaked: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := string(applyBytes(r, "", []byte("secret"))); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestMarshalText: the rules' text with a [[rules]] table appended reads as
// the same rules plus that one, however the file spelled them.
func TestMarshalText(t *testing.T) {
	const added = "\n[[rules]]\nname = 'added'\ntype = 'regex'\npattern = 'x'\nhosts = ['.*']\n"
	addedRule := Rule{Name: "added", Type: ruleTypeRegex, Pattern: "x", Hosts: []string{".*"}}
	for name, content := range map[string]string{
		"rules":          localRules,
		"none":           "",
		"explicit empty": "rules=[]",
		"inline rules":   `rules = [{name = "token", type = "regex", pattern = 'secret'}]`,
		"unknown fields": "owner='security'\n" + localRules,
		// An empty field list matches no field; one left out is no filter.
		"empty field list": localRules + "\n[[rules]]\nname = 'fields'\n" +
			"type = 'regex-structured-data'\npattern = 'x'\nredact_fields = []\nhosts = ['.*']\n",
	} {
		t.Run(name, func(t *testing.T) {
			r, err := compileTOML(content)
			if err != nil {
				t.Fatal(err)
			}
			text, err := r.MarshalText()
			if err != nil {
				t.Fatal(err)
			}
			var want, got RulesFile
			if err := toml.Unmarshal([]byte(content), &want); err != nil {
				t.Fatal(err)
			}
			want.Rules = append(want.Rules, addedRule)
			if err := toml.Unmarshal(append(text, added...), &got); err != nil {
				t.Fatalf("appended to %q: %v", text, err)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
	if text, _ := (Rules{}).MarshalText(); len(text) != 0 {
		t.Errorf("no rules written as %q, want nothing", text)
	}
}

// TestCompilePatternsAndHosts: every pattern and every host expression must
// compile, even beside a ".*" that makes the others unnecessary.
func TestCompilePatternsAndHosts(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		hosts   []string
		valid   bool
	}{
		{"x", []string{".*"}, true},
		{"[", []string{".*"}, false},
		{"(?<=a)b", []string{".*"}, false},
		{`\p{Greek}+`, []string{`api\.example\.com`}, true},
		{"x", []string{"["}, false},
		{"x", []string{"(?<=a)b"}, false},
		{"x", []string{".*", "["}, false},
		{"x", []string{"[", ".*"}, false},
		{"x", []string{".*", "api"}, true},
	} {
		t.Run(fmt.Sprint(tc.pattern, tc.hosts), func(t *testing.T) {
			_, err := Compile(RulesFile{Rules: []Rule{{
				Name: "rule", Type: ruleTypeRegex, Pattern: tc.pattern, Hosts: tc.hosts,
			}}})
			if (err == nil) != tc.valid {
				t.Fatalf("Compile() = %v, want valid %v", err, tc.valid)
			}
		})
	}
}

// TestHostlessRuleCoversEveryHost: a v0.9 rules file whose rule has no hosts
// still loads and redacts every host, with one warning for that rule, by its
// name and place only.
func TestHostlessRuleCoversEveryHost(t *testing.T) {
	r, err := compileTOML(strings.Replace(localRules, "hosts = ['.*']\n", "", 1) +
		"\n[[rules]]\nname='scoped'\ntype='regex'\npattern='other'\nhosts=['^api\\.example$']")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.example", "customer.internal", "10.0.0.1"} {
		if !r.HasRulesForHost(host) {
			t.Errorf("%s: no rule covers it", host)
		}
		if got := string(applyBytes(r, host, []byte("secret"))); got != "[LOCAL]" {
			t.Errorf("%s: got %q, want [LOCAL]", host, got)
		}
	}
	warnings := r.Warnings()
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], `rule 1 ("token") has no hosts`) ||
		!strings.Contains(warnings[0], "every response") {
		t.Fatalf("Warnings() = %q, want one for rule 1", warnings)
	}
	for _, content := range []string{"secret", "[LOCAL]"} {
		if strings.Contains(warnings[0], content) {
			t.Errorf("warning leaks rule content %q: %s", content, warnings[0])
		}
	}
}

// TestRegexRuleFiltersWarn: field filters on a "regex" rule are ignored,
// with a warning.
func TestRegexRuleFiltersWarn(t *testing.T) {
	r, err := compileTOML(localRules + "redact_fields = ['body']\n")
	if err != nil {
		t.Fatal(err)
	}
	if w := r.Warnings(); len(w) != 1 || !strings.Contains(w[0], "field filters") {
		t.Fatalf("Warnings() = %q, want one about field filters", w)
	}
}
