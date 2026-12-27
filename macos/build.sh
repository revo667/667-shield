#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
app="$PWD/target/667 Shield.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
cargo build --release --bin shield667
cp target/release/shield667 "$app/Resources/"
cp src/webui_index.html "$app/Resources/panel.html"
cp macos/Info.plist "$app/"
swiftc -parse-as-library -O -module-cache-path "$PWD/target/SwiftCache" macos/Shield.swift -o "$app/MacOS/667 Shield"
codesign --force --sign - "$app/.."
