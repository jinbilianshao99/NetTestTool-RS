#!/bin/sh
# NetTestTool-RS 本地质量检查：格式、Clippy、测试与发布构建。
set -eu

cd "$(dirname "$0")/.."

cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
