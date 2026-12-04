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
