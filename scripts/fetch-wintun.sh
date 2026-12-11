#!/usr/bin/env bash
# Fetch the signed DLLs for embedding in Windows builds. Ship the copied
# license with binaries that embed them.
set -euo pipefail
cd "$(dirname "$0")/.."
if command -v sha256sum >/dev/null; then
    checksum=(sha256sum)
else
    checksum=(shasum -a 256)
fi
version=0.14.1
zip_sum=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
dst=${1:-tundrv/wintun}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/wintun.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
curl -sSfL --max-time 120 -o "$tmp/wintun.zip" "https://www.wintun.net/builds/wintun-$version.zip"
echo "$zip_sum  $tmp/wintun.zip" | "${checksum[@]}" -c - >/dev/null
if command -v unzip >/dev/null; then
	unzip -q "$tmp/wintun.zip" -d "$tmp"
else
	# Some runner images ship Python but no unzip.
	"$(command -v python3 || command -v python)" -m zipfile -e "$tmp/wintun.zip" "$tmp"
fi
for arch in amd64:amd64 arm64:arm64 386:x86; do
	goarch=${arch%%:*} warch=${arch#*:}
	want=$(cat "$dst/$goarch/wintun.dll.sha256")
	echo "$want  $tmp/wintun/bin/$warch/wintun.dll" | "${checksum[@]}" -c - >/dev/null
	cp "$tmp/wintun/bin/$warch/wintun.dll" "$dst/$goarch/wintun.dll"
done
cp "$tmp/wintun/LICENSE.txt" "$dst/LICENSE-wintun.txt"
echo "wintun $version placed in $dst"
