//go:build !ui

// Package web serves the dashboard. Without the ui build tag only a placeholder
// page is embedded, so the Go code builds and tests run before the frontend exists.
package web

import (
	"io/fs"
	"testing/fstest"
)

// Assets returns a placeholder page that explains how to build the dashboard.
func Assets() (fs.FS, error) {
	return fstest.MapFS{
		"index.html": {Data: []byte(placeholder)},
	}, nil
}

// Built reports whether the real dashboard is embedded.
const Built = false

const placeholder = `<!doctype html><meta charset="utf-8"><title>airlock</title>
<body style="font-family:system-ui;background:#0b0d10;color:#e6e8eb;padding:2rem">
<h1>airlock dashboard not built</h1>
<p>Run <code>npm --prefix web install &amp;&amp; npm --prefix web run build</code>,
then build with <code>go build -tags ui ./cmd/airlock</code>.</p></body>`
