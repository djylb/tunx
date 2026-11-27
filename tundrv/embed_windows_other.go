//go:build windows && !amd64 && !arm64 && !386

package tundrv

import "embed"

// wintunFS is empty: no wintun.dll build is embedded for this
// architecture; it is loaded from the executable's directory or System32.
var wintunFS = embed.FS{}

const wintunDir = "wintun/none"
