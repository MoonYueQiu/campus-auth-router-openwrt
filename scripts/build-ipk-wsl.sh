#!/bin/sh
# Windows 构建入口已完成交叉编译，WSL 只负责打包。
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
exec sh "$root/scripts/build-ipk-linux.sh" --no-build --target aarch64-unknown-linux-musl --arch aarch64_cortex-a53
