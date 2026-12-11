package overrides

import "testing"

// TestParse: a file is read whole or not at all, and each value
// must be a JSON string.
func TestParse(t *testing.T) {
	o, err := parse([]byte(`{"schema_version": 1, "revision": 3,
		"updated_at": "2026-11-23T18:04:11Z", "future_field": true,
		"overrides": [{"key": "envName", "value": "a", "updated_by": "someone"},
			{"key": "maxRequestBodySizeMB", "value": ""}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if o.Revision != 3 || o.Values["envName"] != "a" || len(o.Values) != 2 {
		t.Fatalf("parse = %+v", o)
	}
	for name, bad := range map[string]string{
		"empty":         "",
		"not an object": "[]",
		"no schema":     `{"overrides": []}`,
		"schema 2":      `{"schema_version": 2, "overrides": []}`,
		"no key":        `{"schema_version": 1, "overrides": [{"value": "a"}]}`,
		"no value":      `{"schema_version": 1, "overrides": [{"key": "envName"}]}`,
		"null value":    `{"schema_version": 1, "overrides": [{"key": "envName", "value": null}]}`,
		"a number":      `{"schema_version": 1, "overrides": [{"key": "envName", "value": 1}]}`,
		"an object":     `{"schema_version": 1, "overrides": [{"key": "envName", "value": {}}]}`,
		"twice": `{"schema_version": 1, "overrides": [{"key": "envName", "value": "a"},
			{"key": "envName", "value": "a"}]}`,
		"not a list": `{"schema_version": 1, "overrides": {"envName": "a"}}`,
	} {
		if _, err := parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted %s", name, bad)
		}
	}
}
