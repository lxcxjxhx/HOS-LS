// Package version holds build identity for the Go rewrite.
package version

var (
	// Version is overridden at release build time via -ldflags.
	Version = "0.0.1-dev"
	// Commit is overridden at release build time via -ldflags.
	Commit = "dev"
	// ReleaseCode identifies the R00F00SP01 rewrite work package.
	ReleaseCode = "R00F00SP01"
)
