#!/usr/bin/env bash
# ==============================================================================
# AWS EC2 / 通用单网卡 Linux 纯私有 FastUDP v3 (省流 85%+ · 零 TCP 代理暴露面) 1秒极速一键脚本
# - 预编译纯静态二进制 (x86_64 musl static，零外部依赖，免 apt/yum，免安装 gcc，1~2 秒装完)
# - 彻底移除标准 TCP SOCKS5 监听，仅监听单端口 UDP 8888 (非 0xF5+账密CRC 探测包 100% 静默黑洞丢弃，彻底防扫号)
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

# 自动停用并彻底卸载旧版 L2TP (accel-ppp / l2tp-firewall / xl2tpd / strongswan) 与旧版 SK5 (xray / danted 等)，仅保留纯私有 0xF5 协议
for old_svc in accel-ppp l2tp-firewall xl2tpd strongswan strongswan-starter ipsec pptpd xray danted sockd microsocks gost v2ray sing-box 3proxy; do
  systemctl disable --now "${old_svc}.service" 2>/dev/null || true
done
if [[ -f /usr/local/sbin/l2tp-firewall.sh ]]; then
  L2TP_NET="$(grep -oE '^NET="[^"]+"' /usr/local/sbin/l2tp-firewall.sh 2>/dev/null | cut -d'"' -f2 || true)"
  L2TP_IF="$(grep -oE '^IF="[^"]+"' /usr/local/sbin/l2tp-firewall.sh 2>/dev/null | cut -d'"' -f2 || true)"
  if [[ -n "${L2TP_NET:-}" ]]; then
    iptables -t nat -D POSTROUTING -s "$L2TP_NET" -o "${L2TP_IF:-eth0}" -j MASQUERADE 2>/dev/null || true
    iptables -D FORWARD -s "$L2TP_NET" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -d "$L2TP_NET" -j ACCEPT 2>/dev/null || true
  fi
fi
if command -v iptables >/dev/null 2>&1; then
  iptables -D INPUT -p udp --dport 1701 -j ACCEPT 2>/dev/null || true
  iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
fi
rm -rf /etc/systemd/system/accel-ppp.service /etc/systemd/system/l2tp-firewall.service \
       /etc/systemd/system/xray.service /etc/systemd/system/xray@.service /etc/systemd/system/xray.service.d \
       /usr/local/sbin/l2tp-firewall.sh /usr/sbin/accel-pppd /usr/local/sbin/accel-pppd \
       /usr/bin/accel-cmd /usr/local/bin/accel-cmd /usr/lib64/accel-ppp /usr/lib/accel-ppp /usr/local/lib*/accel-ppp \
       /usr/share/accel-ppp /etc/accel-ppp.conf /etc/accel-ppp /var/log/accel-ppp /var/lib/accel-ppp \
       /etc/logrotate.d/accel-ppp /etc/modules-load.d/l2tp.conf /etc/sysctl.d/99-l2tp.conf \
       /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray /var/log/xray 2>/dev/null || true
modprobe -r l2tp_ppp l2tp_netlink l2tp_core 2>/dev/null || true
sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1 || true
sysctl -p /etc/sysctl.d/99-aws-fast-sk5.conf >/dev/null 2>&1 || true
if command -v fuser >/dev/null 2>&1; then
  fuser -k 1701/udp "${SK5_PORT}/tcp" "${SK5_PORT}/udp" 2>/dev/null || true
fi

echo ">>> [2/4] 下载 GitHub 预编译纯静态零依赖二进制 aws-sk5d (FastUDP v3)..."
ARCH="$(uname -m)"
INSTALLED_PREBUILT=0
if [[ "$ARCH" == "x86_64" || "$ARCH" == "amd64" ]]; then
  rm -f /usr/local/sbin/aws-sk5d.new
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 8 --max-time 30 "$BIN_URL" -o /usr/local/sbin/aws-sk5d.new || true
  elif command -v wget >/dev/null 2>&1; then
    wget -q --timeout=20 "$BIN_URL" -O /usr/local/sbin/aws-sk5d.new || true
  fi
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
  gcc -O3 /usr/local/src/aws-sk5d.c -o /usr/local/sbin/aws-sk5d.new -lz
  chmod 755 /usr/local/sbin/aws-sk5d.new
  mv -f /usr/local/sbin/aws-sk5d.new /usr/local/sbin/aws-sk5d
fi

echo ">>> [3/4] 注册 systemd 开机自启服务并收敛本机系统防火墙为单 UDP 端口..."
cat <<UNIT > /etc/systemd/system/aws-sk5d.service
[Unit]
Description=FastUDP v3 Pure-UDP Zero-Exposure Proxy (85%% Egress Saver)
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
  ufw allow "${SK5_PORT}/udp" >/dev/null 2>&1 || true
  ufw delete allow "${SK5_PORT}/tcp" >/dev/null 2>&1 || true
  ufw delete allow 20000:50000/udp >/dev/null 2>&1 || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
  firewall-cmd --permanent --add-port="${SK5_PORT}/udp" >/dev/null 2>&1 || true
  firewall-cmd --permanent --remove-port="${SK5_PORT}/tcp" >/dev/null 2>&1 || true
  firewall-cmd --permanent --remove-port=20000-50000/udp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

echo ">>> [4/4] 验证服务运行状态..."
sleep 0.4
if systemctl is-active --quiet aws-sk5d.service; then
  echo "  [OK] aws-sk5d.service 运行正常 (仅监听 UDP:${SK5_PORT} 纯私有 FastUDP v3，省流 85%+，0 TCP 暴露)"
else
  echo "  [FAIL] 服务启动失败：" >&2
  journalctl -u aws-sk5d.service -n 20 --no-pager >&2
  exit 1
fi
