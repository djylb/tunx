//go:build windows && amd64

package tundrv

import "embed"

// wintunFS holds wintun/amd64: the pinned SHA-256 and, in release builds,
// the signed wintun.dll (scripts/fetch-wintun.sh).
//
//go:embed wintun/amd64
var wintunFS embed.FS

const wintunDir = "wintun/amd64"
