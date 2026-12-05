// Package client embeds the compiled browser client, so a Go server can
// serve it without Node: authroutes.Mount serves it under
// /auth/client/, and a page imports it with
//
//	import { createAuthClient } from '/auth/client/index.js'
//
// and the elements with
//
//	<script type="module" src="/auth/client/elements/index.js"></script>
//
// The TypeScript source is in src/; `just client` rebuilds dist/ and
// fails when it is out of date.
package client

import (
	"embed"
	"io/fs"
)

//go:embed dist/*.js dist/elements/*.js dist/fonts/*.woff2 dist/fonts/*.txt
var dist embed.FS

// FS holds the compiled ES modules: index.js and the files it imports;
// elements/index.js, which defines the elements; and fonts/, the fonts
// the elements use by default, with their licenses.
var FS = must(fs.Sub(dist, "dist"))

func must(f fs.FS, err error) fs.FS {
	if err != nil {
		panic(err) // the embed pattern above guarantees the directory
	}
	return f
}
