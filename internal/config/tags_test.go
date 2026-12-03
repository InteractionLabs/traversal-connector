package config

import (
	"encoding"
	"reflect"
	"strings"
	"testing"
)

// TestSettingsTable: every setting has a key and an environment variable,
// none shared, a default that is valid, and tags package config knows; every
// Runtime setting is overridable; and the report can write every value it
// shows as text (field.text).
func TestSettingsTable(t *testing.T) {
	var b built
	keys, envs := map[string]bool{}, map[string]bool{}
	for _, v := range []reflect.Value{reflect.ValueOf(&b.static).Elem(), reflect.ValueOf(&b.runtime).Elem()} {
		for i := range v.NumField() {
			sf := v.Type().Field(i)
			if (sf.Tag.Get("key") == "") != (sf.Tag.Get("env") == "") {
				t.Errorf("%s: a setting needs both a key and an env tag", sf.Name)
			}
		}
	}
	for _, f := range fields(&b) {
		key := f.tag.Get("key")
		if keys[key] {
			t.Errorf("key %s is used twice", key)
		}
		keys[key] = true
		for name := range strings.SplitSeq(f.tag.Get("env"), ",") {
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
		if show := f.tag.Get("show"); show != "" && show != "secret" && show != "url" {
			t.Errorf("%s: unknown show %q", key, show)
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
