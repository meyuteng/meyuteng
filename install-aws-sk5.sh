#!/usr/bin/env bash
# ==============================================================================
# AWS EC2 / 通用单网卡 Linux 高性能 SOCKS5 + FastUDP (省流40%) 1秒极速免编译一键脚本
# - 预编译纯静态二进制 (x86_64 musl static，零动态库依赖，无需 apt/yum，无需安装 gcc，1~2 秒装完！)
# - 默认配置：端口 8888 | 账号 123 | 密码 123 （可通过环境变量 SK5_PORT / SK5_USER / SK5_PASS 覆盖）
# - 绑定 0.0.0.0:8888，完美兼容 AWS换IP.py 开关主网卡“自动分配公网IPv4”秒换 IP，全程免重启！
# ==============================================================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  exec sudo -E bash "$0" "$@"
fi

SK5_PORT="${SK5_PORT:-8888}"
SK5_USER="${SK5_USER:-123}"
SK5_PASS="${SK5_PASS:-123}"
BIN_URL="${BIN_URL:-https://raw.githubusercontent.com/meyuteng/meyuteng/main/aws-sk5d-linux-amd64}"

echo ">>> [1/4] 优化 Linux 内核高并发 UDP 缓冲区与出站防风控规则..."
mkdir -p /etc/sysctl.d /usr/local/sbin
cat <<'SYSCTL' > /etc/sysctl.d/99-aws-fast-sk5.conf
net.core.rmem_default = 4194304
net.core.wmem_default = 4194304
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.netdev_max_backlog = 5000
SYSCTL
sysctl -q --system 2>/dev/null || sysctl -p /etc/sysctl.d/99-aws-fast-sk5.conf >/dev/null 2>&1 || true

if command -v iptables >/dev/null 2>&1; then
  iptables -C OUTPUT -p tcp --dport 25 -j DROP 2>/dev/null || iptables -I OUTPUT 1 -p tcp --dport 25 -j DROP || true
  iptables -C OUTPUT -p tcp --dport 465 -j DROP 2>/dev/null || iptables -I OUTPUT 1 -p tcp --dport 465 -j DROP || true
  iptables -C OUTPUT -p tcp --dport 587 -j DROP 2>/dev/null || iptables -I OUTPUT 1 -p tcp --dport 587 -j DROP || true
fi

# 自动停用可能抢占 8888 端口的旧版代理服务 (xray / danted / sockd / gost 等)
for old_svc in xray danted sockd microsocks gost v2ray sing-box 3proxy; do
  systemctl disable --now "${old_svc}.service" 2>/dev/null || true
done
if command -v fuser >/dev/null 2>&1; then
  fuser -k "${SK5_PORT}/tcp" "${SK5_PORT}/udp" 2>/dev/null || true
fi

echo ">>> [2/4] 下载 GitHub 预编译纯静态零依赖二进制 aws-sk5d..."
ARCH="$(uname -m)"
INSTALLED_PREBUILT=0
if [[ "$ARCH" == "x86_64" || "$ARCH" == "amd64" ]]; then
  rm -f /usr/local/sbin/aws-sk5d.new
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 8 --max-time 30 "$BIN_URL" -o /usr/local/sbin/aws-sk5d.new || true
  elif command -v wget >/dev/null 2>&1; then
    wget -q --timeout=20 "$BIN_URL" -O /usr/local/sbin/aws-sk5d.new || true
  fi
  # 校验 ELF 魔数 (7f 45 4c 46)，确认下载完整有效
  if [[ -s /usr/local/sbin/aws-sk5d.new ]] && [[ "$(head -c 4 /usr/local/sbin/aws-sk5d.new | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]]; then
    chmod 755 /usr/local/sbin/aws-sk5d.new
    mv -f /usr/local/sbin/aws-sk5d.new /usr/local/sbin/aws-sk5d
    INSTALLED_PREBUILT=1
    echo "  [OK] 预编译纯静态二进制部署完成（免编译秒装）"
  fi
fi

if [[ "$INSTALLED_PREBUILT" -ne 1 ]]; then
  echo "  [回退] 非 x86_64 架构或预编译拉取异常，启动本地源码编译..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || true
    apt-get install -y -qq --no-install-recommends gcc libc6-dev zlib1g-dev
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q gcc glibc-devel zlib-devel
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q gcc glibc-devel zlib-devel
  fi
  mkdir -p /usr/local/src
  curl -fsSL "https://raw.githubusercontent.com/meyuteng/meyuteng/main/aws-sk5d.c" -o /usr/local/src/aws-sk5d.c
  gcc -O3 -pthread /usr/local/src/aws-sk5d.c -o /usr/local/sbin/aws-sk5d.new -lz
  chmod 755 /usr/local/sbin/aws-sk5d.new
  mv -f /usr/local/sbin/aws-sk5d.new /usr/local/sbin/aws-sk5d
fi

echo ">>> [3/4] 注册 systemd 开机自启服务并放行本机系统防火墙..."
cat <<UNIT > /etc/systemd/system/aws-sk5d.service
[Unit]
Description=AWS High-Performance SOCKS5 + FastUDP (40%% Egress Saver)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/aws-sk5d 0.0.0.0 ${SK5_PORT} 0 ${SK5_USER} ${SK5_PASS}
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now aws-sk5d.service
systemctl restart aws-sk5d.service

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "${SK5_PORT}/tcp" >/dev/null 2>&1 || true
  ufw allow "${SK5_PORT}/udp" >/dev/null 2>&1 || true
  ufw allow 20000:50000/udp >/dev/null 2>&1 || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
  firewall-cmd --permanent --add-port="${SK5_PORT}/tcp" >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-port="${SK5_PORT}/udp" >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-port=20000-50000/udp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

echo ">>> [4/4] 验证服务运行状态..."
sleep 0.5
if systemctl is-active --quiet aws-sk5d.service; then
  echo "  [OK] aws-sk5d.service 运行正常 (TCP:${SK5_PORT} 标准SK5 + UDP:${SK5_PORT} FastUDP省流40%)"
else
  echo "  [FAIL] 服务启动失败：" >&2
  journalctl -u aws-sk5d.service -n 20 --no-pager >&2
  exit 1
fi
