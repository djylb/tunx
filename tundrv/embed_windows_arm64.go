//go:build windows && arm64

package tundrv

import "embed"

// wintunFS holds wintun/arm64: the pinned SHA-256 and, in release builds,
// the signed wintun.dll (scripts/fetch-wintun.sh).
//
//go:embed wintun/arm64
var wintunFS embed.FS

const wintunDir = "wintun/arm64"
