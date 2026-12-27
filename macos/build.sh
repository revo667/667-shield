#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
app="$PWD/target/667 Shield.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
cargo build --release --bin shield667
rm -f "$app/Resources/shield667" "$app/MacOS/667 Shield"
cp target/release/shield667 "$app/Resources/"
cp src/webui_index.html "$app/Resources/panel.html"
cp macos/Info.plist "$app/"
cp assets/Shield.icns "$app/Resources/"
swiftc -parse-as-library -O -module-cache-path "$PWD/target/SwiftCache" macos/Shield.swift -o "$app/MacOS/667 Shield"
identity="${SHIELD_MAC_SIGN_IDENTITY:--}"
codesign --force --options runtime --sign "$identity" "$app/Resources/shield667"
codesign --force --options runtime --sign "$identity" "$app/.."
codesign --verify --strict "$app/.."
