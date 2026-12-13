// Package manualupdate includes the node programs used by ultra-install.
package manualupdate

import _ "embed"

//go:embed stage.py
var Stage string

//go:embed activate.py
var Activate []byte
