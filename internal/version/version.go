// Package version is the release a connector binary was built as. The
// release workflow sets both values when it builds the image, with
// -ldflags -X (see the Dockerfile); any other build reports the
// placeholders.
package version

var (
	// Version is the release version, such as v0.12.0.
	Version = "dev"
	// Commit is the git commit the binary was built from.
	Commit = "unknown"
)
