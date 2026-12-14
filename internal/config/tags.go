package config

import (
	"cmp"
	"encoding"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
)

// field is one setting: a struct field with a key tag.
type field struct {
	tag   reflect.StructTag
	value reflect.Value
	// runtime is whether it is a Runtime setting, rather than a Static one.
	runtime bool
}

// fields are the settings in b, Static then Runtime, in their struct order.
func fields(b *built) []field {
	var all []field
	static, runtime := reflect.ValueOf(&b.static).Elem(), reflect.ValueOf(&b.runtime).Elem()
	for _, v := range []reflect.Value{static, runtime} {
		for i := range v.NumField() {
			if tag := v.Type().Field(i).Tag; tag.Get("key") != "" {
				all = append(all,
					field{tag, v.Field(i), v.Type() == reflect.TypeFor[settings.Runtime]()})
			}
		}
	}
	return all
}

// fill sets every setting in b from its input, or from its default when the
// input is empty. A file that could not be read is an error. So is a value
// that does not parse, unless the setting has invalid:"default" and the value
// is local: it then runs its default, and ignored says why. An override is
// never lenient. A required setting unset is an error.
func fill(b *built, in inputs) (ignored []error, _ error) {
	var errs []error
	for _, f := range fields(b) {
		if fileErr := in[f.key()].fileErr; fileErr != "" {
			errs = append(errs, f.errorf("%s", fileErr))
			continue
		}
		raw := in[f.key()].text
		if raw == "" {
			raw = f.tag.Get("default")
		}
		err := f.set(raw)
		if err != nil && !in[f.key()].override && f.tag.Get("invalid") == "default" {
			ignored = append(ignored, fmt.Errorf("%w; running its default", err))
			err = f.set(f.tag.Get("default"))
		}
		if err != nil {
			errs = append(errs, err)
		} else if f.tag.Get("required") == "true" && raw == "" {
			errs = append(errs, fmt.Errorf("%s is required", cmp.Or(f.env(), f.key())))
		}
	}
	return ignored, errors.Join(errs...)
}

// key is the setting's name in reports and overrides.
func (f field) key() string { return f.tag.Get("key") }

// overridable is whether Traversal may override the setting.
func (f field) overridable() bool { return f.tag.Get("ota") == "override" }

// envs are the setting's environment variables; none for a setting only
// an override sets.
func (f field) envs() []string {
	if f.tag.Get("env") == "" {
		return nil
	}
	return strings.Split(f.tag.Get("env"), ",")
}

// env is the setting's first environment variable, the one documented; ""
// when it has none.
func (f field) env() string {
	name, _, _ := strings.Cut(f.tag.Get("env"), ",")
	return name
}

// local is the first of the setting's environment variables that is set.
func (f field) local(getenv func(string) string) string {
	for _, name := range f.envs() {
		if v := getenv(name); v != "" {
			return v
		}
	}
	return ""
}

// set parses raw into the field; empty is the zero value. Its errors show
// raw only as a report would (field.shown).
func (f field) set(raw string) error {
	v := f.value
	if u, ok := v.Addr().Interface().(encoding.TextUnmarshaler); ok && raw != "" {
		if err := u.UnmarshalText([]byte(raw)); err != nil {
			if f.tag.Get("show") != "plain" {
				return f.errorf("is not a valid value") // the type's error may quote it
			}
			return f.errorf("%v", err)
		}
		return nil
	}
	switch {
	case raw == "":
		v.SetZero()
	case v.Kind() == reflect.String:
		v.SetString(raw)
	case v.Kind() == reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return f.errorf("must be true or false, got %q", f.shown(raw))
		}
		v.SetBool(b)
	default:
		n, err := f.parseInt(raw)
		if err != nil {
			return err
		}
		if limit := f.tag.Get("min"); limit != "" {
			if lo, _ := f.parseInt(limit); n < lo {
				return f.errorf("must be at least %s, got %q", limit, f.shown(raw))
			}
		}
		if limit := f.tag.Get("max"); limit != "" {
			if hi, _ := f.parseInt(limit); n > hi {
				return f.errorf("must be at most %s, got %q", limit, f.shown(raw))
			}
		}
		v.SetInt(n)
	}
	return nil
}

// parseInt reads raw as the field's integer or duration.
func (f field) parseInt(raw string) (int64, error) {
	if f.value.Type() == reflect.TypeFor[time.Duration]() {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return 0, f.errorf("must be a duration such as 15m, got %q", f.shown(raw))
		}
		return int64(d), nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || f.value.OverflowInt(n) {
		return 0, f.errorf("must be a whole number, got %q", f.shown(raw))
	}
	return n, nil
}

// errorf is an error about the setting, naming it by its environment
// variable and key, or by its key alone when it has no environment variable.
// The report and the logs show it, so a value in it must be as the report
// shows it (field.shown).
func (f field) errorf(format string, args ...any) error {
	name := f.key()
	if env := f.env(); env != "" {
		name = env + " (" + name + ")"
	}
	return fmt.Errorf("%s: %s", name, fmt.Sprintf(format, args...))
}
