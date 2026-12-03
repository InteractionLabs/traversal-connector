package redact

import (
	"errors"

	"github.com/pelletier/go-toml/v2"
)

// UnmarshalText sets r to the rules in a rules file: an optional version, a
// default_replacement and [[rules]] tables. It is lenient about what it does
// not run: unknown fields are ignored, and rules may share a name or leave it
// empty. The rules it runs must compile (Compile).
//
// Its errors never quote the file, which can hold customer data.
func (r *Rules) UnmarshalText(text []byte) error {
	var f RulesFile
	if err := toml.Unmarshal(text, &f); err != nil {
		return errors.New("invalid TOML")
	}
	rules, err := Compile(f)
	if err != nil {
		return err
	}
	*r = rules
	return nil
}

// MarshalText is r as a rules file, which UnmarshalText reads back as the
// same rules. A field list set empty, which matches no field, stays apart
// from one left out, which is no filter. With no rules it writes no list, so
// a [[rules]] table appended to its text adds a rule.
func (r Rules) MarshalText() ([]byte, error) {
	f := r.file
	if len(f.Rules) == 0 {
		f.Rules = nil // rules = [] would refuse an appended [[rules]] table
	}
	return toml.Marshal(f)
}
