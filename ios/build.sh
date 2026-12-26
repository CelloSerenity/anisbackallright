#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
for target in aarch64-apple-ios aarch64-apple-ios-sim; do
    cargo rustc --locked --lib --release --target "$target" --crate-type staticlib
done
xcodebuild -create-xcframework \
    -library target/aarch64-apple-ios/release/libanisette.a -headers ios/Headers \
    -library target/aarch64-apple-ios-sim/release/libanisette.a -headers ios/Headers \
    -output target/Anisette.xcframework
