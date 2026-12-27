#!/bin/bash
# Needs an existing local dashboard. Does not start any guards.
set -eu
cd "$(dirname "$0")/.."
app="$PWD/target/Smoke.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
cp macos/Info.plist "$app/"
cp src/webui_index.html "$app/Resources/panel.html"
swiftc -D SMOKE -parse-as-library -module-cache-path "$PWD/target/SwiftCache" macos/Shield.swift -o "$app/MacOS/667 Shield"
"$app/MacOS/667 Shield"
