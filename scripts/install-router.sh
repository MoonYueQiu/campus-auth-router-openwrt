#!/bin/sh
#
# 把打好的 ipk 传到路由器并安装。
#
# 用法: sh scripts/install-router.sh <安装包.ipk> [user@router]
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "用法: sh scripts/install-router.sh <安装包.ipk> [user@router]" >&2
    exit 2
fi
IPK=$1
HOST=${2:-root@192.168.1.1}
NAME=$(basename -- "$IPK")
case "$NAME" in
    *[!a-zA-Z0-9._+-]*|.*|-*) echo "无效的安装包文件名" >&2; exit 2 ;;
    campus-auth-router_*.ipk) ;;
    *) echo "请选择 campus-auth-router 的 IPK 安装包" >&2; exit 2 ;;
esac
[ -f "$IPK" ] || { echo "找不到安装包: $IPK" >&2; exit 1; }
case "$HOST" in ""|-*) echo "无效的 SSH 地址" >&2; exit 2 ;; esac

echo ">>> 上传 $NAME 到 $HOST"
scp -O -- "$IPK" "$HOST:/tmp/$NAME"

echo ">>> 安装"
ssh "$HOST" "opkg install --force-reinstall /tmp/$NAME && rm -f /tmp/$NAME"

echo ">>> 等待服务起来"
sleep 3

echo ">>> 服务状态"
ssh "$HOST" "/etc/init.d/campus-auth-router status 2>&1 || true"

echo
echo ">>> 状态"
ssh "$HOST" "/usr/bin/campus-auth-router status 2>&1 || true"

echo
echo ">>> IP 探测（确认认证的是 WAN 口那个地址）"
ssh "$HOST" "/usr/bin/campus-auth-router detect-ip 2>&1 || true"

echo
echo ">>> 配置校验"
ssh "$HOST" "/usr/bin/campus-auth-router validate 2>&1 || true"

cat <<'EOF'

如果「配置校验」报了学号/密码未填写，去 LuCI 填：
  服务 → 校园网认证 → 配置

看实时日志：
  ssh <路由器> 'logread -f | grep campus-auth'
EOF
