package config

import (
	"encoding"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// TestSettingsTable: every setting has a key and, unless Traversal may
// override it, an environment variable, none shared; a default that is
// valid; a show tag; and tags package config knows. Every Runtime setting is
// overridable, and the report can write every value it shows as text
// (field.text).
func TestSettingsTable(t *testing.T) {
	var b built
	keys, envs := map[string]bool{}, map[string]bool{}
	for _, v := range []reflect.Value{reflect.ValueOf(&b.static).Elem(), reflect.ValueOf(&b.runtime).Elem()} {
		for i := range v.NumField() {
			sf := v.Type().Field(i)
			if sf.Tag.Get("key") == "" && sf.Tag.Get("env") != "" {
				t.Errorf("%s: a setting with an env tag needs a key", sf.Name)
			}
		}
	}
	for _, f := range fields(&b) {
		key := f.tag.Get("key")
		if keys[key] {
			t.Errorf("key %s is used twice", key)
		}
		keys[key] = true
		if f.env() == "" && !f.overridable() {
			t.Errorf("%s: a setting with no env tag must be overridable, or nothing sets it", key)
		}
		for _, name := range f.envs() {
			if envs[name] {
				t.Errorf("%s: %s is used twice", key, name)
			}
			envs[name] = true
		}
		if f.runtime && f.tag.Get("ota") != "override" {
			t.Errorf("%s: a Runtime setting must be overridable", key)
		}
		if err := f.set(f.tag.Get("default")); err != nil {
			t.Errorf("%s: default: %v", key, err)
		}
		for _, bound := range []string{"min", "max"} {
			if v := f.tag.Get(bound); v != "" {
				if _, err := f.parseInt(v); err != nil {
					t.Errorf("%s: %s: %v", key, bound, err)
				}
			}
		}
		if show := f.tag.Get("show"); show != "plain" && show != "secret" && show != "url" {
			t.Errorf("%s: show must be plain, secret or url, got %q", key, show)
		}
		_, writes := f.value.Interface().(encoding.TextMarshaler)
		switch f.value.Kind() {
		case reflect.String, reflect.Bool, reflect.Int, reflect.Int64:
		default:
			if !writes && f.tag.Get("show") != "secret" {
				t.Errorf("%s: a report would print its type's insides: give the type a "+
					"MarshalText method, or the setting show:\"secret\"", key)
			}
		}
		if ota := f.tag.Get("ota"); ota != "" && ota != "override" {
			t.Errorf("%s: unknown ota %q", key, ota)
		}
		if invalid := f.tag.Get("invalid"); invalid != "" && invalid != "default" {
			t.Errorf("%s: unknown invalid %q", key, invalid)
		}
		if file := f.tag.Get("file"); file != "" && file != "true" {
			t.Errorf("%s: unknown file %q", key, file)
		}
	}
}

// TestSet_ErrorsShowValuesAsReported: an error about a value shows it only
// as the report would: a secret's as "[REDACTED]", a URL's without
// credentials. For those, a type's own error, which may quote the value, is
// left out.
func TestSet_ErrorsShowValuesAsReported(t *testing.T) {
	const canary = "CUSTOMER_CANARY"
	var (
		n int
		b bool
		d time.Duration
		q quoting
	)
	setting := func(value any, tags string) field {
		return field{tag: reflect.StructTag(`key:"k" env:"K" ` + tags),
			value: reflect.ValueOf(value).Elem()}
	}
	for _, c := range []struct {
		f         field
		raw, want string
	}{
		{setting(&n, `show:"plain"`), "12x", `K (k): must be a whole number, got "12x"`},
		{setting(&n, `show:"secret"`), canary, `K (k): must be a whole number, got "[REDACTED]"`},
		{setting(&n, `show:"secret" max:"8"`), "12", `K (k): must be at most 8, got "[REDACTED]"`},
		{setting(&n, `show:"secret" min:"1"`), "0", `K (k): must be at least 1, got "[REDACTED]"`},
		{setting(&b, `show:"secret"`), canary, `K (k): must be true or false, got "[REDACTED]"`},
		{setting(&d, `show:"secret"`), canary,
			`K (k): must be a duration such as 15m, got "[REDACTED]"`},
		{setting(&n, `show:"url"`), "https://u:" + canary + "@h.example.com/p?key=" + canary,
			`K (k): must be a whole number, got "https://h.example.com/p"`},
		{setting(&q, `show:"plain"`), "x", `K (k): cannot read "x"`},
		{setting(&q, `show:"secret"`), canary, `K (k): is not a valid value`},
		{setting(&q, `show:"url"`), "https://u:" + canary + "@h.example.com",
			`K (k): is not a valid value`},
	} {
		if err := c.f.set(c.raw); err == nil || err.Error() != c.want {
			t.Errorf("%s set to %q: %v, want %s", c.f.tag, c.raw, err, c.want)
		}
	}
}

// quoting is a setting type whose error quotes the text it cannot read, as
// a type's UnmarshalText may.
type quoting struct{}

func (*quoting) UnmarshalText(text []byte) error { return fmt.Errorf("cannot read %q", text) }
