// Package version holds build identity for the Go rewrite.
package version

var (
	// Version is overridden at release build time via -ldflags.
	Version = "0.1.0"
	// Commit is overridden at release build time via -ldflags.
	Commit = "dev"
	// ReleaseCode is the release identifier for Version.
	ReleaseCode = "R00F01SP00"
)
