#!/bin/bash
# Needs an existing local dashboard. Does not start any guards.
set -eu
cd "$(dirname "$0")/.."
app="$PWD/target/Smoke.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
cp macos/Info.plist "$app/"
cargo build --bin shield667
rm -f "$app/Resources/shield667" "$app/MacOS/667 Shield"
cp target/debug/shield667 "$app/Resources/"
cp src/webui_index.html "$app/Resources/panel.html"
swiftc -D SMOKE -parse-as-library -module-cache-path "$PWD/target/SwiftCache" macos/Shield.swift -o "$app/MacOS/667 Shield"
"$app/MacOS/667 Shield"
