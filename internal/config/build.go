package config

import "github.com/InteractionLabs/traversal-connector/internal/config/settings"

// inputs are the text each setting is read from, by key: the value of the
// first of its environment variables that is set, or "" when none is.
type inputs map[string]string

// read is the inputs getenv gives.
func read(getenv func(string) string) inputs {
	in := inputs{}
	for _, f := range fields(&built{}) {
		in[f.key()] = f.local(getenv)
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
	if err := settings.Check(b.static); err != nil {
		return built{}, err
	}
	b.warnings = ignored
	return b, nil
}
