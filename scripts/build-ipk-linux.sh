#!/bin/sh
#
# build-ipk-linux.sh —— 在 Linux 上交叉编译并打包成 .ipk
#
# 用法：
#   sh scripts/build-ipk-linux.sh                                  # aarch64（上游默认）
#   sh scripts/build-ipk-linux.sh --target mipsel-unknown-linux-musl --arch mipsel_24kc
#   sh scripts/build-ipk-linux.sh --no-build                       # 只打包
#
# mipsel-unknown-linux-musl 在 Rust 里是 **Tier 3**（rustup 没有预编译 std），
# 所以需要 nightly + -Zbuild-std，并且自己指定链接器。本脚本会去做这件事：
#   * 链接器用 OpenWrt 的 mipsel 交叉 gcc（rustc 自带的那套 musl 目标文件
#     只覆盖 Tier 1/2，Tier 3 只能借 C 工具链的 musl）
#   * 加 -C link-self-contained=no，让 rustc 不要去找那套不存在的自包含目标文件
# aarch64 / x86_64 是 Tier 2，有预编译 std，按上游 .cargo/config.toml 用 rust-lld。
#
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PKG_NAME=campus-auth-router
PKG_RELEASE=1

TARGET=aarch64-unknown-linux-musl
ARCH=aarch64_cortex-a53
DO_BUILD=1

while [ $# -gt 0 ]; do
	case $1 in
		--target)   TARGET=$2; shift 2 ;;
		--arch)     ARCH=$2; shift 2 ;;
		--release)  PKG_RELEASE=$2; shift 2 ;;
		--no-build) DO_BUILD=0; shift ;;
		*) echo "未知参数：$1" >&2; exit 2 ;;
	esac
done

# 版本号只有一个源：Cargo.toml
PKG_VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
[ -n "$PKG_VERSION" ] || { echo "无法从 Cargo.toml 读取版本号" >&2; exit 1; }

BIN="$ROOT/target/$TARGET/release/$PKG_NAME"

# ---- 1. 编译 ----
if [ "$DO_BUILD" = 1 ]; then
	echo ">>> 交叉编译（$TARGET）"
	case $TARGET in
		mipsel-unknown-linux-musl)
			# Tier 3：需要 nightly + build-std + 外部链接器
			# 工具链可以直接传入；否则从可配置的 Dr.COM 仓库脚本获取。
			# 默认按工作区布局推断兄弟目录，避免依赖开发机的绝对路径。
			if [ -n "${TOOLCHAIN_ROOT:-}" ]; then
				TC=$TOOLCHAIN_ROOT
			else
				DRCOM_ROOT=${DRCOM_ROOT:-$ROOT/../drcom-openwrt}
				[ -x "$DRCOM_ROOT/tools/get-toolchain.sh" ] || {
					echo "找不到 Dr.COM 工具链脚本：$DRCOM_ROOT/tools/get-toolchain.sh" >&2
					echo "请设置 TOOLCHAIN_ROOT 指向工具链，或 DRCOM_ROOT 指向 drcom-openwrt" >&2
					exit 1; }
				TC=$(cd "$DRCOM_ROOT" && sh tools/get-toolchain.sh mipsel_24kc)
			fi
			[ -x "$TC/bin/mipsel-openwrt-linux-musl-gcc" ] || {
				echo "找不到 mipsel 交叉工具链" >&2; exit 1; }
			export STAGING_DIR=$TC
			export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="$TC/bin/mipsel-openwrt-linux-musl-gcc"
			export CC_mipsel_unknown_linux_musl="$TC/bin/mipsel-openwrt-linux-musl-gcc"
			# 只加 link-self-contained=no，**不要**加 -C link-arg=-static：
			# 那样链接出来的二进制解释器会变成 /usr/lib/libc.so.1，
			# 这个路径在 OpenWrt 上不存在（实测踩过）。用 C 工具链的默认动态
			# 链接即可，解释器是 /lib/ld-musl-mipsel-sf.so.1，与包的
			# Depends: libc, libgcc 一致。
			export RUSTFLAGS="-C link-self-contained=no"
			(cd "$ROOT" && cargo +nightly build --locked --release \
				--target "$TARGET" -Zbuild-std=std,panic_abort \
				-Zbuild-std-features=backtrace,panic-unwind,optimize_for_size)
			;;
		*)
			(cd "$ROOT" && cargo build --locked --release --target "$TARGET")
			;;
	esac
fi

[ -f "$BIN" ] || { echo "找不到二进制：$BIN" >&2; exit 1; }
mkdir -p "$ROOT/dist/bin"
cp "$BIN" "$ROOT/dist/bin/$PKG_NAME-$ARCH"

# ---- 2. 暂存目录 ----
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
DATA="$STAGE/data"; CTRL="$STAGE/control"; INNER="$STAGE/inner"; DIST="$ROOT/dist"
mkdir -p "$DATA" "$CTRL" "$INNER" "$DIST"

mkdir -p "$DATA/usr/bin"
cp "$BIN" "$DATA/usr/bin/$PKG_NAME"
cp -R "$ROOT/openwrt/files/." "$DATA/"
cp "$ROOT/docs/模板制作规范.md" "$DATA/www/luci-static/resources/campus-auth-router/template-guide.md"
printf '%s\n' "$PKG_VERSION" > "$DATA/usr/share/campus-auth-router/VERSION"

gzip -9nc "$ROOT/THIRD-PARTY-NOTICES.txt" > "$DATA/usr/share/campus-auth-router/THIRD-PARTY-NOTICES.txt.gz"

find "$DATA" -type d -exec chmod 0755 {} +
find "$DATA" -type f -exec chmod 0644 {} +
chmod 0755 "$DATA/usr/bin/$PKG_NAME"
chmod 0755 "$DATA/etc/init.d/$PKG_NAME"
chmod 0755 "$DATA/etc/hotplug.d/iface/90-$PKG_NAME"
chmod 0755 "$DATA/usr/libexec/rpcd/$PKG_NAME"
chmod 0600 "$DATA/etc/config/$PKG_NAME"

SIZE=$(du -sk "$DATA" | cut -f1)
sed -e "s|@VERSION@|${PKG_VERSION}-${PKG_RELEASE}|" \
    -e "s|@ARCH@|${ARCH}|" \
    -e "s|@SIZE@|${SIZE}|" \
    -e "s|@MAINTAINER@|campus-auth-router|" \
    "$ROOT/openwrt/control" > "$CTRL/control"
chmod 0644 "$CTRL/control"
cp "$ROOT/openwrt/conffiles" "$CTRL/conffiles"
for s in preinst postinst prerm; do
	[ -f "$ROOT/openwrt/$s" ] && { cp "$ROOT/openwrt/$s" "$CTRL/$s"; chmod 0755 "$CTRL/$s"; }
done

# ---- 3. 打包 ----
# OpenWrt 24.10 的 .ipk 是 gzip(tar)，成员顺序按官方包是
# debian-binary -> data.tar.gz -> control.tar.gz（与 ImmortalWrt 官方包核对过）。
# 外层**不带** --sort=name，否则成员会被重排。
printf '2.0\n' > "$INNER/debian-binary"
(cd "$DATA"  && tar --owner=0 --group=0 --numeric-owner -czf "$INNER/data.tar.gz" .)
(cd "$CTRL"  && tar --owner=0 --group=0 --numeric-owner -czf "$INNER/control.tar.gz" .)

IPK="$DIST/${PKG_NAME}_${PKG_VERSION}-${PKG_RELEASE}_${ARCH}.ipk"
rm -f "$IPK"
(cd "$INNER" && tar --owner=0 --group=0 --numeric-owner \
	-czf "$IPK" ./debian-binary ./data.tar.gz ./control.tar.gz)

echo ">>> $IPK（$(wc -c < "$IPK") 字节）"
