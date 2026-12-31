//go:build !unix

package main

import "io/fs"

// keepOwner does nothing: Windows and the browser build keep no owner to copy.
func keepOwner(_ string, _ fs.FileInfo) error { return nil }
