//go:build ui

// Package web serves the dashboard. Build with -tags ui after `npm run build`
// in this directory, so web/dist exists to embed.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Assets returns the built dashboard, with index.html at the root.
func Assets() (fs.FS, error) {
	return fs.Sub(dist, "dist")
}

// Built reports whether the real dashboard is embedded.
const Built = true
