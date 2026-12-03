package config

// Settings are every setting, the Static and the Runtime ones together.
type Settings struct {
	Static  Static
	Runtime Runtime
}

// inputs are the text each setting is read from, by key: the value of the
// first of its environment variables that is set, or "" when none is.
type inputs map[string]string

// read is the inputs getenv gives.
func read(getenv func(string) string) inputs {
	in := inputs{}
	for _, f := range fields(&Settings{}) {
		in[f.key()] = f.local(getenv)
	}
	return in
}

// build is the settings in describes: each one parsed as its tags say
// (tags.go), the derived ones computed (derived.go), then all of them checked
// together (check.go). It knows no setting by name, so a new setting needs no
// change here. warnings are values it accepted that may not be what was
// meant.
func build(in inputs) (s Settings, warnings []error, err error) {
	if warnings, err = fill(&s, in); err != nil {
		return Settings{}, nil, err
	}
	if err := derive(&s); err != nil {
		return Settings{}, nil, err
	}
	if err := check(s); err != nil {
		return Settings{}, nil, err
	}
	return s, warnings, nil
}
