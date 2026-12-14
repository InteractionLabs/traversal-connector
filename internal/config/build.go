package config

import (
	"os"

	"github.com/InteractionLabs/traversal-connector/internal/config/overrides"
	"github.com/InteractionLabs/traversal-connector/internal/config/settings"
)

// inputs are the text each setting is read from, by key.
type inputs map[string]input

// input is one setting's text: its override, if Traversal may override it
// and has; else the value of the first of its environment variables that is
// set, or, with file:"true", the contents of the file that names. It is ""
// when none is set.
type input struct {
	text string
	// override is whether the text is an override's.
	override bool
	// fileErr is why the setting's file could not be read. It is a string so
	// that the inputs of a file that stays unreadable compare equal.
	fileErr string
}

// read is the inputs o and getenv give.
func read(getenv func(string) string, o overrides.File) inputs {
	in := inputs{}
	for _, f := range fields(&built{}) {
		if text, ok := o.Values[f.key()]; ok && f.overridable() {
			in[f.key()] = input{text: text, override: true}
			continue
		}
		text := f.local(getenv)
		if f.tag.Get("file") == "true" && text != "" {
			//nolint:gosec // G304: the path is operator-set config.
			data, err := os.ReadFile(text)
			if err != nil {
				in[f.key()] = input{fileErr: err.Error()}
				continue
			}
			text = string(data)
		}
		in[f.key()] = input{text: text}
	}
	return in
}

// built is every setting, as build makes them.
type built struct {
	static  settings.Static
	runtime settings.Runtime
	// warnings are values build accepted that may not be what was meant.
	warnings []error
}

// build is the settings in describes: each one parsed as its tags say
// (tags.go), then the derived ones computed (settings.Derive) and all of them
// checked together (settings.Check). It knows no setting by name, so a new
// setting needs no change here.
func build(in inputs) (built, error) {
	var b built
	ignored, err := fill(&b, in)
	if err != nil {
		return built{}, err
	}
	if err := settings.Derive(&b.static); err != nil {
		return built{}, err
	}
	warnings, err := settings.Check(b.static, b.runtime)
	if err != nil {
		return built{}, err
	}
	b.warnings = append(ignored, warnings...)
	return b, nil
}
