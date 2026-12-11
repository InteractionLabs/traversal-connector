// Package overrides gets Traversal's overrides of this connector's settings:
// it fetches the connector's overrides file from the edge gateway (fetch.go)
// and reads it (file.go). Package config applies them.
package overrides

import (
	"encoding/json"
	"errors"
	"fmt"
)

// An overrides file is Traversal's overrides for one connector:
//
//	{
//	  "schema_version": 1,
//	  "revision": 14,
//	  "updated_at": "2026-11-23T18:04:11Z",
//	  "overrides": [
//	    {"key": "pipes.maxLifetime", "value": "4h",
//	     "updated_by": "<principal>", "updated_at": "2026-11-23T18:04:11Z"}
//	  ]
//	}
//
// An entry's key is a setting's key tag, and its value is a JSON string: the
// text the setting's environment variable would hold, or, for a setting read
// from a file, the file's contents. So "" is the setting's default, and the
// value of redaction.rules is a rules file. An override replaces the
// setting's local value, and package config checks the result as it would
// any other.
//
// The connector reads only key and value, and the revision for its logs; it
// ignores fields it does not know, so the file can carry more.

// fileJSON is the part of an overrides file the connector reads.
type fileJSON struct {
	SchemaVersion int   `json:"schema_version"`
	Revision      int64 `json:"revision"`
	Overrides     []struct {
		Key   string          `json:"key"`
		Value json.RawMessage `json:"value"`
	} `json:"overrides"`
}

// File is an overrides file's values. The zero File is no file.
type File struct {
	// Revision is the file's revision, for logs.
	Revision int64
	// Values are the overrides by setting key; nil when there is no file.
	Values map[string]string
}

// parse reads an overrides file. A file it cannot read whole is an error:
// the connector then applies none of it, rather than guess which entries
// were meant.
func parse(data []byte) (File, error) {
	var file fileJSON
	if err := json.Unmarshal(data, &file); err != nil {
		return File{}, errors.New("not JSON in the overrides file format")
	}
	if file.SchemaVersion != 1 {
		return File{}, fmt.Errorf("schema_version %d is not 1", file.SchemaVersion)
	}
	o := File{Revision: file.Revision, Values: map[string]string{}}
	for i, entry := range file.Overrides {
		var value *string
		switch {
		case entry.Key == "":
			return File{}, fmt.Errorf("override %d has no key", i+1)
		case json.Unmarshal(entry.Value, &value) != nil || value == nil:
			return File{}, fmt.Errorf(
				"override %s: its value must be a JSON string",
				entry.Key,
			)
		}
		if _, ok := o.Values[entry.Key]; ok {
			return File{}, fmt.Errorf("override %s is set twice", entry.Key)
		}
		o.Values[entry.Key] = *value
	}
	return o, nil
}
