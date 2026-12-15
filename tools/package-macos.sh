#!/bin/bash
# With no arguments this always requires Developer ID signing and notarization.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Darwin ]] || { echo 'macOS required' >&2; exit 1; }
case "${1:-}" in
  --local) mode=local ;;
  '')
    mode=notarized
    : "${FRBW_SIGN_IDENTITY:?Set FRBW_SIGN_IDENTITY to the exact Developer ID Application certificate name}"
    : "${FRBW_NOTARY_PROFILE:?Set FRBW_NOTARY_PROFILE to the notarytool keychain profile name}"
    identities=$(security find-identity -v -p codesigning)
    if [[ $FRBW_SIGN_IDENTITY != 'Developer ID Application: '* ]] ||
       ! grep -Fq "\"$FRBW_SIGN_IDENTITY\"" <<<"$identities"; then
      echo 'Missing valid Developer ID Application signing identity' >&2
      exit 1
    fi
    xcrun --find notarytool >/dev/null
    ;;
  *) echo "Usage: $0 [--local]" >&2; exit 2 ;;
esac
version=$(cargo metadata --no-deps --format-version 1 | jq -er '.packages[0].version')
arch=$(uname -m)
base="frbw_${version}_macos_${arch}_${mode}"
mkdir -p pkg
stage=$(mktemp -d "$PWD/pkg/.stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT
bundle="$stage/$base"
mkdir -p "$bundle/completion"
cargo build --locked --release --bins --target-dir target
cp target/release/frbw target/release/frbw-agent LICENSE README.md CHANGELOG.md "$bundle/"
for shell in bash zsh fish; do
  "$bundle/frbw" gen-completions "$shell" >"$bundle/completion/$shell"
done
for bin in frbw frbw-agent; do
  lipo "$bundle/$bin" -verify_arch "$arch"
  if [[ $mode == notarized ]]; then
    codesign --force --options runtime --timestamp --sign "$FRBW_SIGN_IDENTITY" \
      --identifier "com.github.mi-skam.$bin" "$bundle/$bin"
    codesign --verify --strict --verbose=2 "$bundle/$bin"
  fi
done
archive="$stage/$base.zip"
ditto -c -k --keepParent "$bundle" "$archive"
if [[ $mode == notarized ]]; then
  xcrun notarytool submit "$archive" --keychain-profile "$FRBW_NOTARY_PROFILE" \
    --wait --output-format json >"$stage/status.json"
  if ! jq -e '.status == "Accepted"' "$stage/status.json" >/dev/null; then
    cat "$stage/status.json" >&2
    exit 1
  fi
  # Standalone Mach-O executables cannot have tickets stapled to them.
  for bin in frbw frbw-agent; do
    spctl --assess --type execute --verbose=2 "$bundle/$bin"
  done
fi
mv "$archive" pkg/
(cd pkg && shasum -a 256 "$base.zip" >"$base.zip.sha256")
echo "pkg/$base.zip"
