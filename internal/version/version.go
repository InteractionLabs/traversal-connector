// Package version is the release a connector binary was built as. Release
// and prerelease image builds set both values with -ldflags -X (see the
// Dockerfile); any other build reports the placeholders.
package version

var (
	// Version is the release version, such as v0.12.0, or a prerelease
	// image tag, such as prerelease-0123456789ab.
	Version = "dev"
	// Commit is the git commit the binary was built from.
	Commit = "unknown"
)
