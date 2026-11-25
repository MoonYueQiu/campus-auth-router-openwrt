#!/bin/bash
# 多架构 OpenWrt IPK 打包脚本
# 用法：
#   scripts/build-all.sh              # 构建 ARM 与 x86_64，已有的 MIPS 二进制也会打包
#   scripts/build-all.sh --no-build   # 跳过编译，用已有二进制打包
#   scripts/build-all.sh --arch aarch64_cortex-a53   # 只打一个架构
#   scripts/build-all.sh --arch mipsel_24kc          # MIPS 使用已构建二进制打包
set -eu

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PKG_NAME=campus-auth-router

DO_BUILD=1
FILTER_ARCH=""

while [ $# -gt 0 ]; do
    case "$1" in
        --no-build) DO_BUILD=0 ;;
        --arch)
            if [[ -z "${2:-}" ]]; then echo "--arch 需要架构名" >&2; exit 1; fi
            FILTER_ARCH="$2"
            shift
            ;;
        *)          echo "未知参数: $1" >&2; exit 1 ;;
    esac
    shift
done

# 架构映射：OpenWrt架构 → Rust target
declare -A ARCH_MAP=(
    [aarch64_cortex-a53]=aarch64-unknown-linux-musl
    [aarch64_cortex-a72]=aarch64-unknown-linux-musl
    [x86_64]=x86_64-unknown-linux-musl
    [arm_cortex-a7_neon-vfpv4]=armv7-unknown-linux-musleabihf
    [mipsel_24kc]=mipsel-unknown-linux-musl
)

arches=()
for arch in "${!ARCH_MAP[@]}"; do
    if [[ -n "$FILTER_ARCH" && "$arch" != "$FILTER_ARCH" ]]; then
        continue
    fi
    arches+=("$arch")
done
if (( ${#arches[@]} == 0 )); then
    echo "未知架构: $FILTER_ARCH" >&2
    exit 1
fi

# ── 编译（只对不同的 Rust target 各编一次）────────────
if [ "$DO_BUILD" = "1" ]; then
    declare -A BUILT_TARGETS=()
    for arch in "${arches[@]}"; do
        rust_target="${ARCH_MAP[$arch]}"
        if [ -z "${BUILT_TARGETS[$rust_target]:-}" ]; then
            echo ">>> 编译 $rust_target ..."
            if [ "$rust_target" = "mipsel-unknown-linux-musl" ]; then
                echo "MIPS 复用已编译的二进制。编译入口为 scripts/build-ipk-linux.sh。"
                continue
            fi
            # ring（默认 TLS）需要一个 C 编译器。x86_64 musl 的 ring 汇编不依赖
            # libc，可用主机 gcc 生成对象；其他架构必须由 SDK 提供同架构 CC。
            if [ "$rust_target" = "x86_64-unknown-linux-musl" ] && [ -z "${CC_x86_64_unknown_linux_musl:-}" ]; then
                export CC_x86_64_unknown_linux_musl="${CC:-gcc}"
            fi
            (cd "$REPO" && cargo build --locked --release --target "$rust_target") || { echo "编译失败: $rust_target" >&2; exit 1; }
            BUILT_TARGETS[$rust_target]=1
        fi
    done
fi

count=0
for arch in "${arches[@]}"; do
    binary="$REPO/target/${ARCH_MAP[$arch]}/release/$PKG_NAME"
    if [[ ! -f "$binary" ]]; then
        if [[ -n "$FILTER_ARCH" || ( "$DO_BUILD" == 1 && "$arch" != mipsel_24kc ) ]]; then
            echo "缺少 $arch 二进制: $binary" >&2
            exit 1
        fi
        continue
    fi
    sh "$REPO/scripts/build-ipk-linux.sh" --no-build --target "${ARCH_MAP[$arch]}" --arch "$arch"
    count=$((count + 1))
done

if [[ "$count" == 0 ]]; then
    echo "未找到可打包的二进制。" >&2
    exit 1
fi
echo "已完成 $count 个架构的打包。"
