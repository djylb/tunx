//go:build windows && 386

package tundrv

import "embed"

// wintunFS holds wintun/386: the pinned SHA-256 and, in release builds,
// the signed wintun.dll (scripts/fetch-wintun.sh).
//
//go:embed wintun/386
var wintunFS embed.FS

const wintunDir = "wintun/386"
