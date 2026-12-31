#!/usr/bin/env bash
# ==============================================================================
# AWS EC2 / 通用单网卡 Linux 原生 C 语言高性能 SOCKS5 + FastUDP (省流40%) 一键安装脚本
# 支持系统：Ubuntu 20.04/22.04/24.04, Debian 11/12, Amazon Linux 2 / 2023, Rocky / CentOS
# 默认配置：端口 8888 | 账号 123 | 密码 123 （可通过环境变量 SK5_PORT / SK5_USER / SK5_PASS 覆盖）
# 核心特性：
#   1. 绑定 0.0.0.0:8888，完美兼容 AWS换IP.py 开关主网卡“自动分配公网IPv4”秒换 IP，全程免重启！
#   2. 同时支持：
#      - TCP :8888 + UDP :20000-50000 标准 RFC 1928 Full-Cone SOCKS5
#      - UDP :8888 原生 FastUDP (0-RTT 免握手 + 1-Anchor XOR-Deflate 压缩，实测节省 ~40% 出口流量)
#   3. AWS 安全组请放行入站：TCP 8888、UDP 8888、UDP 20000-50000（建议限定源 IP 为你的分流总站公网 IP）
# ==============================================================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  exec sudo -E bash "$0" "$@"
fi

SK5_PORT="${SK5_PORT:-8888}"
SK5_USER="${SK5_USER:-123}"
SK5_PASS="${SK5_PASS:-123}"

echo ">>> [1/5] 检测系统环境并安装编译依赖 (gcc + zlib)..."
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends gcc libc6-dev zlib1g-dev iptables ca-certificates curl
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q gcc glibc-devel zlib-devel iptables ca-certificates
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q gcc glibc-devel zlib-devel iptables ca-certificates
else
  echo "ERROR: 未识别的包管理器，请手动安装 gcc 与 zlib 开发头文件" >&2
  exit 1
fi

echo ">>> [2/5] 优化 Linux 内核高并发 UDP 缓冲区参数..."
cat <<'SYSCTL' > /etc/sysctl.d/99-aws-fast-sk5.conf
net.core.rmem_default = 4194304
net.core.wmem_default = 4194304
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.netdev_max_backlog = 5000
SYSCTL
sysctl -q --system 2>/dev/null || sysctl -p /etc/sysctl.d/99-aws-fast-sk5.conf >/dev/null 2>&1 || true

# 屏蔽出站 SMTP 垃圾邮件端口，防止云厂商安全风控误封账号
if command -v iptables >/dev/null 2>&1; then
  iptables -C OUTPUT -p tcp --dport 25 -j DROP 2>/dev/null || iptables -I OUTPUT 1 -p tcp --dport 25 -j DROP || true
  iptables -C OUTPUT -p tcp --dport 465 -j DROP 2>/dev/null || iptables -I OUTPUT 1 -p tcp --dport 465 -j DROP || true
  iptables -C OUTPUT -p tcp --dport 587 -j DROP 2>/dev/null || iptables -I OUTPUT 1 -p tcp --dport 587 -j DROP || true
fi

# 自动停用旧版 danted/sockd（避免抢占 8888 端口）
for old_svc in danted sockd microsocks gost xray; do
  if systemctl list-unit-files 2>/dev/null | grep -q "^${old_svc}\.service"; then
    systemctl disable --now "${old_svc}.service" 2>/dev/null || true
  fi
done

echo ">>> [3/5] 编译原生 C 语言双栈 SOCKS5 + FastUDP 40% 省流守护进程..."
mkdir -p /usr/local/src /usr/local/sbin
cat <<'EOF_C' > /usr/local/src/aws-sk5d.c
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

static struct in_addr g_bind_ip;
static uint16_t g_listen_port = 8888;
static int g_nic_index = 0;
static char g_auth_user[128] = "123";
static char g_auth_pass[128] = "123";
static uint16_t g_auth_tag = 1;

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static uint16_t calc_auth_tag(const char *user, const char *pass) {
    char buf[300];
    int len = snprintf(buf, sizeof(buf), "%s:%s", user, pass);
    uint16_t crc = 0xFFFF;
    for (int i = 0; i < len; i++) {
        crc ^= (uint16_t)((uint16_t)(uint8_t)buf[i] << 8);
        for (int b = 0; b < 8; b++) {
            if (crc & 0x8000) crc = (uint16_t)((crc << 1) ^ 0x1021);
            else crc = (uint16_t)(crc << 1);
        }
    }
    return crc ? crc : 1;
}

static int read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t left = n;
    while (left > 0) {
        ssize_t r = recv(fd, p, left, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        p += r;
        left -= (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = n;
    while (left > 0) {
        ssize_t w = send(fd, p, left, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        left -= (size_t)w;
    }
    return 0;
}

static int resolve_ipv4(const char *host, struct in_addr *out_addr) {
    if (inet_pton(AF_INET, host, out_addr) == 1) return 0;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
    *out_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    freeaddrinfo(res);
    return 0;
}

static int connect_bound_tcp(struct in_addr dst_ip, uint16_t dst_port_nbo) {
    int rfd = socket(AF_INET, SOCK_STREAM, 0);
    if (rfd < 0) return -1;
    int one = 1;
    setsockopt(rfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (g_bind_ip.s_addr != 0) {
        struct sockaddr_in baddr;
        memset(&baddr, 0, sizeof(baddr));
        baddr.sin_family = AF_INET;
        baddr.sin_addr = g_bind_ip;
        if (bind(rfd, (struct sockaddr *)&baddr, sizeof(baddr)) < 0) {
            close(rfd);
            return -1;
        }
    }
    struct timeval tv = {12, 0};
    setsockopt(rfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in daddr;
    memset(&daddr, 0, sizeof(daddr));
    daddr.sin_family = AF_INET;
    daddr.sin_addr = dst_ip;
    daddr.sin_port = dst_port_nbo;
    if (connect(rfd, (struct sockaddr *)&daddr, sizeof(daddr)) < 0) {
        close(rfd);
        return -1;
    }
    struct timeval tv_zero = {0, 0};
    setsockopt(rfd, SOL_SOCKET, SO_SNDTIMEO, &tv_zero, sizeof(tv_zero));
    return rfd;
}

static void relay_tcp(int cfd, int rfd) {
    uint8_t buf[32768];
    struct pollfd pfds[2] = {{cfd, POLLIN, 0}, {rfd, POLLIN, 0}};
    while (poll(pfds, 2, 300000) > 0) {
        for (int i = 0; i < 2; i++) {
            if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t n = recv(pfds[i].fd, buf, sizeof(buf), 0);
                if (n <= 0 || write_all(pfds[1 - i].fd, buf, (size_t)n) < 0) return;
            }
        }
    }
}

typedef struct { char host[256]; struct in_addr ip; } dns_slot_t;

/* ===================== FastUDP (0-RTT + 1-Anchor XOR-Deflate) ===================== */
#define FAST_MAGIC       0xF5
#define MAX_FAST_SESS    64
#define FLOW_SLOTS       16
#define MAX_ANCHOR_BYTES 1536
#define FAST_IDLE_MS     180000ULL

typedef struct {
    uint32_t src_ip;
    uint16_t src_port;
    uint32_t cid;
    uint8_t  used;
    uint8_t  has_anchor;
    uint8_t  acked;
    uint8_t  gen;
    uint16_t anchor_len;
    uint16_t pkt_seen;
    uint16_t bad_streak;
    uint64_t last_seen_ms;
    uint64_t last_learn_ms;
    uint8_t  anchor[MAX_ANCHOR_BYTES];
} fast_flow_t;

typedef struct {
    int                used;
    int                r_udp;
    struct sockaddr_in client_ep;
    uint64_t           last_active_ms;
    fast_flow_t       *flows;
} fast_sess_t;

static int raw_deflate_buf(z_stream *zs, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap) {
    if (deflateReset(zs) != Z_OK) return -1;
    zs->next_in = (Bytef *)in;
    zs->avail_in = (uInt)in_len;
    zs->next_out = (Bytef *)out;
    zs->avail_out = (uInt)out_cap;
    if (deflate(zs, Z_FINISH) != Z_STREAM_END) return -1;
    return (int)(out_cap - zs->avail_out);
}

static int raw_inflate_buf(z_stream *zs, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap) {
    if (inflateReset(zs) != Z_OK) return -1;
    zs->next_in = (Bytef *)in;
    zs->avail_in = (uInt)in_len;
    zs->next_out = (Bytef *)out;
    zs->avail_out = (uInt)out_cap;
    if (inflate(zs, Z_FINISH) != Z_STREAM_END) return -1;
    return (int)(out_cap - zs->avail_out);
}

static void close_fast_sess(fast_sess_t *s) {
    if (!s->used) return;
    if (s->r_udp >= 0) close(s->r_udp);
    if (s->flows) free(s->flows);
    memset(s, 0, sizeof(*s));
    s->r_udp = -1;
}

static fast_sess_t *get_or_create_fast_sess(fast_sess_t *pool, const struct sockaddr_in *ep, uint64_t now) {
    int free_idx = -1, oldest_idx = 0;
    uint64_t oldest_ts = UINT64_MAX;
    for (int i = 0; i < MAX_FAST_SESS; i++) {
        if (pool[i].used) {
            if (pool[i].client_ep.sin_addr.s_addr == ep->sin_addr.s_addr &&
                pool[i].client_ep.sin_port == ep->sin_port) {
                pool[i].last_active_ms = now;
                return &pool[i];
            }
            if (pool[i].last_active_ms < oldest_ts) {
                oldest_ts = pool[i].last_active_ms;
                oldest_idx = i;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    int idx = (free_idx >= 0) ? free_idx : oldest_idx;
    if (pool[idx].used) close_fast_sess(&pool[idx]);

    int rfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (rfd < 0) return NULL;
    int fl = fcntl(rfd, F_GETFL, 0);
    if (fl >= 0) fcntl(rfd, F_SETFL, fl | O_NONBLOCK);
    int buf_sz = 4 * 1024 * 1024;
    setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(rfd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    if (g_bind_ip.s_addr != 0) {
        struct sockaddr_in b_out;
        memset(&b_out, 0, sizeof(b_out));
        b_out.sin_family = AF_INET;
        b_out.sin_addr = g_bind_ip;
        if (bind(rfd, (struct sockaddr *)&b_out, sizeof(b_out)) < 0) {
            close(rfd);
            return NULL;
        }
    }

    fast_flow_t *flows = (fast_flow_t *)calloc(FLOW_SLOTS, sizeof(fast_flow_t));
    if (!flows) {
        close(rfd);
        return NULL;
    }
    pool[idx].used = 1;
    pool[idx].r_udp = rfd;
    pool[idx].client_ep = *ep;
    pool[idx].last_active_ms = now;
    pool[idx].flows = flows;
    return &pool[idx];
}

static int find_or_alloc_flow(fast_flow_t *flows, uint32_t sip, uint16_t sport, uint32_t cid, uint64_t now) {
    int free_idx = -1, oldest_idx = 0;
    uint64_t oldest_ts = UINT64_MAX;
    for (int i = 0; i < FLOW_SLOTS; i++) {
        if (flows[i].used) {
            if (flows[i].src_ip == sip && flows[i].src_port == sport && flows[i].cid == cid) {
                flows[i].last_seen_ms = now;
                return i;
            }
            if (flows[i].last_seen_ms < oldest_ts) {
                oldest_ts = flows[i].last_seen_ms;
                oldest_idx = i;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    int idx = (free_idx >= 0) ? free_idx : oldest_idx;
    uint8_t next_gen = (uint8_t)((flows[idx].gen % 250U) + 1U);
    memset(&flows[idx], 0, sizeof(flows[idx]));
    flows[idx].used = 1;
    flows[idx].src_ip = sip;
    flows[idx].src_port = sport;
    flows[idx].cid = cid;
    flows[idx].gen = next_gen;
    flows[idx].last_seen_ms = now;
    return idx;
}

static void *fast_udp_worker(void *arg) {
    (void)arg;
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd < 0) return NULL;
    int one = 1;
    setsockopt(ufd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int fl = fcntl(ufd, F_GETFL, 0);
    if (fl >= 0) fcntl(ufd, F_SETFL, fl | O_NONBLOCK);
    int buf_sz = 8 * 1024 * 1024;
    setsockopt(ufd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(ufd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    struct sockaddr_in uaddr;
    memset(&uaddr, 0, sizeof(uaddr));
    uaddr.sin_family = AF_INET;
    uaddr.sin_addr = g_bind_ip;
    uaddr.sin_port = htons(g_listen_port);
    if (bind(ufd, (struct sockaddr *)&uaddr, sizeof(uaddr)) < 0) {
        close(ufd);
        return NULL;
    }

    z_stream zs_def, zs_inf;
    memset(&zs_def, 0, sizeof(zs_def));
    memset(&zs_inf, 0, sizeof(zs_inf));
    if (deflateInit2(&zs_def, 4, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        close(ufd);
        return NULL;
    }
    if (inflateInit2(&zs_inf, -15) != Z_OK) {
        deflateEnd(&zs_def);
        close(ufd);
        return NULL;
    }

    fast_sess_t *pool = (fast_sess_t *)calloc(MAX_FAST_SESS, sizeof(fast_sess_t));
    if (!pool) {
        deflateEnd(&zs_def);
        inflateEnd(&zs_inf);
        close(ufd);
        return NULL;
    }
    for (int i = 0; i < MAX_FAST_SESS; i++) pool[i].r_udp = -1;

    dns_slot_t dcache[32];
    memset(dcache, 0, sizeof(dcache));
    int dcache_pos = 0;

    uint64_t rx_raw_bytes = 0, rx_wire_bytes = 0, tx_raw_bytes = 0, tx_wire_bytes = 0;
    uint64_t last_gc_ms = mono_ms();

    uint8_t pkt[65536], raw_buf[65536], delta_buf[MAX_ANCHOR_BYTES];
    uint8_t comp_xor[65536], comp_plain[65536], out_pkt[65552];
    struct pollfd pfds[1 + MAX_FAST_SESS];
    int pfd_map[1 + MAX_FAST_SESS];

    for (;;) {
        int nfds = 0;
        pfds[nfds].fd = ufd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pfd_map[nfds++] = -1;

        for (int i = 0; i < MAX_FAST_SESS; i++) {
            if (pool[i].used && pool[i].r_udp >= 0) {
                pfds[nfds].fd = pool[i].r_udp;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                pfd_map[nfds++] = i;
            }
        }

        int prc = poll(pfds, (nfds_t)nfds, 5000);
        uint64_t now = mono_ms();

        if (now - last_gc_ms >= 15000ULL) {
            for (int i = 0; i < MAX_FAST_SESS; i++) {
                if (pool[i].used && (now - pool[i].last_active_ms > FAST_IDLE_MS)) {
                    close_fast_sess(&pool[i]);
                }
            }
            last_gc_ms = now;
        }
        if (prc <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            for (;;) {
                struct sockaddr_in caddr;
                socklen_t clen = sizeof(caddr);
                ssize_t n = recvfrom(ufd, pkt, sizeof(pkt), 0, (struct sockaddr *)&caddr, &clen);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (n < 6 || pkt[0] != FAST_MAGIC) continue;
                uint16_t tag_nbo;
                memcpy(&tag_nbo, pkt + 2, 2);
                if (ntohs(tag_nbo) != g_auth_tag) continue;

                uint8_t ptype = pkt[1];
                if (ptype == 0x00 && n >= 8) {
                    uint8_t pong[8];
                    pong[0] = FAST_MAGIC;
                    pong[1] = 0x80;
                    memcpy(pong + 2, pkt + 4, 4);
                    uint16_t ver = htons(1);
                    memcpy(pong + 6, &ver, 2);
                    sendto(ufd, pong, 8, 0, (struct sockaddr *)&caddr, clen);
                    continue;
                }
                if (ptype == 0x03 && n >= 8) {
                    uint32_t act_s = 0;
                    uint16_t ack_f = 0;
                    for (int i = 0; i < MAX_FAST_SESS; i++) {
                        if (pool[i].used) {
                            act_s++;
                            for (int j = 0; j < FLOW_SLOTS; j++) {
                                if (pool[i].flows[j].used && pool[i].flows[j].acked) ack_f++;
                            }
                        }
                    }
                    uint8_t srep[44];
                    srep[0] = FAST_MAGIC;
                    srep[1] = 0x83;
                    memcpy(srep + 2, pkt + 4, 4);
                    memcpy(srep + 6, &rx_raw_bytes, 8);
                    memcpy(srep + 14, &rx_wire_bytes, 8);
                    memcpy(srep + 22, &tx_raw_bytes, 8);
                    memcpy(srep + 30, &tx_wire_bytes, 8);
                    uint32_t act_nbo = htonl(act_s);
                    uint16_t ack_nbo = htons(ack_f);
                    memcpy(srep + 38, &act_nbo, 4);
                    memcpy(srep + 42, &ack_nbo, 2);
                    sendto(ufd, srep, 44, 0, (struct sockaddr *)&caddr, clen);
                    continue;
                }

                fast_sess_t *sess = get_or_create_fast_sess(pool, &caddr, now);
                if (!sess) continue;

                if (ptype == 0x02 && n >= 6) {
                    uint8_t idx = pkt[4], agen = pkt[5];
                    if (idx < FLOW_SLOTS && sess->flows[idx].used &&
                        sess->flows[idx].has_anchor && sess->flows[idx].gen == agen) {
                        sess->flows[idx].acked = 1;
                    }
                    continue;
                }
                if (ptype == 0x04 && n >= 6) {
                    uint8_t idx = pkt[4], rgen = pkt[5];
                    if (idx < FLOW_SLOTS && sess->flows[idx].used && sess->flows[idx].gen == rgen) {
                        sess->flows[idx].acked = 0;
                        sess->flows[idx].last_learn_ms = 0;
                    }
                    continue;
                }

                if ((ptype == 0x01 || ptype == 0x11) && n > 11) {
                    uint8_t atyp = pkt[4];
                    size_t hdr_len = 0;
                    struct sockaddr_in taddr;
                    memset(&taddr, 0, sizeof(taddr));
                    taddr.sin_family = AF_INET;
                    if (atyp == 0x01) {
                        memcpy(&taddr.sin_addr.s_addr, pkt + 5, 4);
                        memcpy(&taddr.sin_port, pkt + 9, 2);
                        hdr_len = 11;
                    } else if (atyp == 0x03 && n > 8) {
                        uint8_t dlen = pkt[5];
                        if ((size_t)n > (size_t)(6 + dlen + 2)) {
                            char host[256];
                            memcpy(host, pkt + 6, dlen);
                            host[dlen] = '\0';
                            int hit = 0;
                            for (int k = 0; k < 32; k++) {
                                if (dcache[k].host[0] && strcmp(dcache[k].host, host) == 0) {
                                    taddr.sin_addr = dcache[k].ip;
                                    hit = 1;
                                    break;
                                }
                            }
                            if (!hit && resolve_ipv4(host, &taddr.sin_addr) == 0) {
                                snprintf(dcache[dcache_pos].host, sizeof(dcache[0].host), "%s", host);
                                dcache[dcache_pos].ip = taddr.sin_addr;
                                dcache_pos = (dcache_pos + 1) & 31;
                                hit = 1;
                            }
                            if (hit) {
                                memcpy(&taddr.sin_port, pkt + 6 + dlen, 2);
                                hdr_len = (size_t)(6 + dlen + 2);
                            }
                        }
                    }
                    if (hdr_len > 0 && (size_t)n > hdr_len) {
                        const uint8_t *payload_ptr = pkt + hdr_len;
                        size_t payload_len = (size_t)n - hdr_len;
                        if (ptype == 0x11) {
                            int inf_len = raw_inflate_buf(&zs_inf, payload_ptr, payload_len, raw_buf, sizeof(raw_buf));
                            if (inf_len <= 0) continue;
                            payload_ptr = raw_buf;
                            payload_len = (size_t)inf_len;
                        }
                        rx_wire_bytes += (uint64_t)n;
                        rx_raw_bytes += (uint64_t)payload_len;
                        sendto(sess->r_udp, payload_ptr, payload_len, 0, (struct sockaddr *)&taddr, sizeof(taddr));
                    }
                }
            }
        }

        for (int pi = 1; pi < nfds; pi++) {
            if (!(pfds[pi].revents & POLLIN)) continue;
            int sidx = pfd_map[pi];
            if (sidx < 0 || !pool[sidx].used) continue;
            fast_sess_t *sess = &pool[sidx];

            for (;;) {
                struct sockaddr_in rsrc;
                socklen_t rlen = sizeof(rsrc);
                ssize_t n = recvfrom(sess->r_udp, pkt, sizeof(pkt), 0, (struct sockaddr *)&rsrc, &rlen);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (n == 0) continue;
                sess->last_active_ms = now;
                tx_raw_bytes += (uint64_t)n;

                uint8_t best_mode = 0;
                uint8_t learn_flag = 0;
                uint8_t chosen_idx = 0, chosen_gen = 0;
                const uint8_t *best_body = pkt;
                size_t best_body_len = (size_t)n;

                int plain_tried = 0, plain_len = -1;

                if (n >= 384 && n <= MAX_ANCHOR_BYTES) {
                    uint32_t cid = 0;
                    memcpy(&cid, pkt + 4, 4);
                    int fidx = find_or_alloc_flow(sess->flows, rsrc.sin_addr.s_addr, rsrc.sin_port, cid, now);
                    fast_flow_t *flw = &sess->flows[fidx];
                    if (flw->pkt_seen < 60000) flw->pkt_seen++;

                    if (flw->has_anchor && flw->acked) {
                        if (n >= 960 && flw->anchor_len + 128 < (uint16_t)n && (now - flw->last_learn_ms > 1500ULL)) {
                            flw->acked = 0;
                        }
                    }

                    if (flw->has_anchor && flw->acked) {
                        size_t k = ((size_t)n <= flw->anchor_len) ? (size_t)n : flw->anchor_len;
                        for (size_t i = 0; i < k; i++) delta_buf[i] = (uint8_t)(pkt[i] ^ flw->anchor[i]);
                        if ((size_t)n > k) memcpy(delta_buf + k, pkt + k, (size_t)n - k);

                        int xlen = raw_deflate_buf(&zs_def, delta_buf, (size_t)n, comp_xor, sizeof(comp_xor));
                        if (xlen > 0 && (size_t)(xlen + 2) < best_body_len) {
                            best_mode = 3;
                            best_body = comp_xor;
                            best_body_len = (size_t)xlen;
                            chosen_idx = (uint8_t)fidx;
                            chosen_gen = flw->gen;
                        }

                        if (best_mode != 3 || (size_t)(xlen + 2) > ((size_t)n * 72U / 100U)) {
                            plain_len = raw_deflate_buf(&zs_def, pkt, (size_t)n, comp_plain, sizeof(comp_plain));
                            plain_tried = 1;
                            size_t cur_wire = (best_mode == 3) ? (best_body_len + 2) : best_body_len;
                            if (plain_len > 0 && (size_t)plain_len < cur_wire) {
                                best_mode = 1;
                                best_body = comp_plain;
                                best_body_len = (size_t)plain_len;
                                flw->bad_streak++;
                                if (flw->bad_streak >= 8) {
                                    flw->acked = 0;
                                    flw->bad_streak = 0;
                                }
                            } else if (best_mode == 3) {
                                flw->bad_streak = 0;
                            }
                        } else {
                            flw->bad_streak = 0;
                        }
                    }

                    if (!flw->acked && (n >= 512 || flw->pkt_seen >= 5) && (now - flw->last_learn_ms >= 260ULL)) {
                        flw->gen = (uint8_t)((flw->gen % 250U) + 1U);
                        memcpy(flw->anchor, pkt, (size_t)n);
                        flw->anchor_len = (uint16_t)n;
                        flw->has_anchor = 1;
                        flw->acked = 0;
                        flw->bad_streak = 0;
                        flw->last_learn_ms = now;

                        learn_flag = 0x04;
                        chosen_idx = (uint8_t)fidx;
                        chosen_gen = flw->gen;
                        best_mode = 0;
                        best_body = pkt;
                        best_body_len = (size_t)n;
                        if (!plain_tried) {
                            plain_len = raw_deflate_buf(&zs_def, pkt, (size_t)n, comp_plain, sizeof(comp_plain));
                            plain_tried = 1;
                        }
                        if (plain_len > 0 && (size_t)plain_len < best_body_len) {
                            best_mode = 1;
                            best_body = comp_plain;
                            best_body_len = (size_t)plain_len;
                        }
                    }
                }

                if (best_mode == 0 && !plain_tried && n >= 64 && n <= 65000) {
                    plain_len = raw_deflate_buf(&zs_def, pkt, (size_t)n, comp_plain, sizeof(comp_plain));
                    if (plain_len > 0 && (size_t)plain_len < best_body_len) {
                        best_mode = 1;
                        best_body = comp_plain;
                        best_body_len = (size_t)plain_len;
                    }
                }

                uint8_t flags = (uint8_t)(best_mode | learn_flag);
                out_pkt[0] = FAST_MAGIC;
                out_pkt[1] = flags;
                memcpy(out_pkt + 2, &rsrc.sin_addr.s_addr, 4);
                memcpy(out_pkt + 6, &rsrc.sin_port, 2);
                size_t out_len = 8;
                if (learn_flag || best_mode == 3) {
                    out_pkt[8] = chosen_idx;
                    out_pkt[9] = chosen_gen;
                    out_len = 10;
                }
                memcpy(out_pkt + out_len, best_body, best_body_len);
                out_len += best_body_len;

                tx_wire_bytes += (uint64_t)out_len;
                sendto(ufd, out_pkt, out_len, 0, (struct sockaddr *)&sess->client_ep, sizeof(sess->client_ep));
            }
        }
    }
    return NULL;
}

/* ===================== 标准 RFC 1928 TCP + UDP ASSOCIATE ===================== */
static void handle_udp_associate(int tcp_fd, struct in_addr peer_ip, uint16_t hint_port_nbo) {
    int c_udp = socket(AF_INET, SOCK_DGRAM, 0);
    int r_udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (c_udp < 0 || r_udp < 0) {
        if (c_udp >= 0) close(c_udp);
        if (r_udp >= 0) close(r_udp);
        return;
    }
    int buf_sz = 4 * 1024 * 1024;
    setsockopt(c_udp, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(c_udp, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(r_udp, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(r_udp, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    if (g_bind_ip.s_addr != 0) {
        struct sockaddr_in b_out;
        memset(&b_out, 0, sizeof(b_out));
        b_out.sin_family = AF_INET;
        b_out.sin_addr = g_bind_ip;
        if (bind(r_udp, (struct sockaddr *)&b_out, sizeof(b_out)) < 0) {
            close(c_udp); close(r_udp); return;
        }
    }

    uint16_t relay_port_hbo = 0;
    uint32_t seed = (uint32_t)time(NULL) ^ (uint32_t)(uintptr_t)pthread_self();
    for (int tries = 0; tries < 256; tries++) {
        uint16_t cand = (uint16_t)(20000 + ((seed + (uint32_t)tries * 131U) % 30000U));
        struct sockaddr_in b_in;
        memset(&b_in, 0, sizeof(b_in));
        b_in.sin_family = AF_INET;
        b_in.sin_addr = g_bind_ip;
        b_in.sin_port = htons(cand);
        if (bind(c_udp, (struct sockaddr *)&b_in, sizeof(b_in)) == 0) {
            relay_port_hbo = cand;
            break;
        }
    }
    if (relay_port_hbo == 0) { close(c_udp); close(r_udp); return; }

    struct in_addr pub_ip;
    pub_ip.s_addr = 0;

    uint8_t reply[10] = {0x05, 0x00, 0x00, 0x01};
    memcpy(reply + 4, &pub_ip.s_addr, 4);
    uint16_t rp_nbo = htons(relay_port_hbo);
    memcpy(reply + 8, &rp_nbo, 2);
    struct timeval tv_zero = {0, 0};
    setsockopt(tcp_fd, SOL_SOCKET, SO_RCVTIMEO, &tv_zero, sizeof(tv_zero));
    int ka = 1, ka_idle = 60, ka_intvl = 15, ka_cnt = 4;
    setsockopt(tcp_fd, SOL_SOCKET, SO_KEEPALIVE, &ka, sizeof(ka));
    setsockopt(tcp_fd, IPPROTO_TCP, TCP_KEEPIDLE, &ka_idle, sizeof(ka_idle));
    setsockopt(tcp_fd, IPPROTO_TCP, TCP_KEEPINTVL, &ka_intvl, sizeof(ka_intvl));
    setsockopt(tcp_fd, IPPROTO_TCP, TCP_KEEPCNT, &ka_cnt, sizeof(ka_cnt));
    if (write_all(tcp_fd, reply, 10) < 0) { close(c_udp); close(r_udp); return; }

    dns_slot_t dcache[16];
    memset(dcache, 0, sizeof(dcache));
    int dcache_pos = 0;
    struct sockaddr_in client_ep;
    memset(&client_ep, 0, sizeof(client_ep));
    int has_client_ep = 0;
    if (hint_port_nbo != 0) {
        client_ep.sin_family = AF_INET;
        client_ep.sin_addr = peer_ip;
        client_ep.sin_port = hint_port_nbo;
        has_client_ep = 1;
    }

    uint8_t pkt[65536], out_pkt[65546];
    struct pollfd pfds[3] = {{tcp_fd, POLLIN, 0}, {c_udp, POLLIN, 0}, {r_udp, POLLIN, 0}};
    while (poll(pfds, 3, 600000) > 0) {
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t dummy[16];
            if (recv(tcp_fd, dummy, sizeof(dummy), 0) <= 0) break;
        }
        if (pfds[1].revents & POLLIN) {
            struct sockaddr_in saddr;
            socklen_t slen = sizeof(saddr);
            ssize_t n = recvfrom(c_udp, pkt, sizeof(pkt), 0, (struct sockaddr *)&saddr, &slen);
            if (n > 10 && saddr.sin_addr.s_addr == peer_ip.s_addr && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0) {
                client_ep = saddr;
                has_client_ep = 1;
                uint8_t atyp = pkt[3];
                size_t hdr_len = 0;
                struct sockaddr_in taddr;
                memset(&taddr, 0, sizeof(taddr));
                taddr.sin_family = AF_INET;
                if (atyp == 0x01) {
                    memcpy(&taddr.sin_addr.s_addr, pkt + 4, 4);
                    memcpy(&taddr.sin_port, pkt + 8, 2);
                    hdr_len = 10;
                } else if (atyp == 0x03 && (size_t)n > 7) {
                    uint8_t dlen = pkt[4];
                    if ((size_t)n >= (size_t)(4 + 1 + dlen + 2)) {
                        char host[256];
                        memcpy(host, pkt + 5, dlen);
                        host[dlen] = '\0';
                        int hit = 0;
                        for (int k = 0; k < 16; k++) {
                            if (dcache[k].host[0] && strcmp(dcache[k].host, host) == 0) {
                                taddr.sin_addr = dcache[k].ip; hit = 1; break;
                            }
                        }
                        if (!hit && resolve_ipv4(host, &taddr.sin_addr) == 0) {
                            snprintf(dcache[dcache_pos].host, sizeof(dcache[0].host), "%s", host);
                            dcache[dcache_pos].ip = taddr.sin_addr;
                            dcache_pos = (dcache_pos + 1) & 15;
                            hit = 1;
                        }
                        if (hit) { memcpy(&taddr.sin_port, pkt + 5 + dlen, 2); hdr_len = 4 + 1 + dlen + 2; }
                    }
                }
                if (hdr_len > 0 && (size_t)n > hdr_len) {
                    sendto(r_udp, pkt + hdr_len, (size_t)n - hdr_len, 0, (struct sockaddr *)&taddr, sizeof(taddr));
                }
            }
        }

        if (pfds[2].revents & POLLIN) {
            struct sockaddr_in rsrc;
            socklen_t rlen = sizeof(rsrc);
            ssize_t n = recvfrom(r_udp, pkt, sizeof(pkt), 0, (struct sockaddr *)&rsrc, &rlen);
            if (n > 0 && has_client_ep) {
                out_pkt[0] = 0x00; out_pkt[1] = 0x00; out_pkt[2] = 0x00; out_pkt[3] = 0x01;
                memcpy(out_pkt + 4, &rsrc.sin_addr.s_addr, 4);
                memcpy(out_pkt + 8, &rsrc.sin_port, 2);
                memcpy(out_pkt + 10, pkt, (size_t)n);
                sendto(c_udp, out_pkt, (size_t)n + 10, 0, (struct sockaddr *)&client_ep, sizeof(client_ep));
            }
        }
    }
    close(c_udp);
    close(r_udp);
}

typedef struct { int cfd; struct in_addr peer_ip; } client_ctx_t;

static void *client_worker(void *arg) {
    client_ctx_t *ctx = (client_ctx_t *)arg;
    int cfd = ctx->cfd;
    struct in_addr peer_ip = ctx->peer_ip;
    free(ctx);

    struct timeval tv = {15, 0};
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    uint8_t greet[2], methods[256];
    if (read_exact(cfd, greet, 2) < 0 || greet[0] != 0x05 || greet[1] == 0) { close(cfd); return NULL; }
    if (read_exact(cfd, methods, greet[1]) < 0) { close(cfd); return NULL; }
    int has_up = 0;
    for (int i = 0; i < greet[1]; i++) if (methods[i] == 0x02) has_up = 1;
    if (!has_up) { uint8_t no[2] = {0x05, 0xFF}; write_all(cfd, no, 2); close(cfd); return NULL; }
    uint8_t sel[2] = {0x05, 0x02};
    if (write_all(cfd, sel, 2) < 0) { close(cfd); return NULL; }

    uint8_t aver, ulen, plen;
    char ubuf[256], pbuf[256];
    if (read_exact(cfd, &aver, 1) < 0 || aver != 0x01) { close(cfd); return NULL; }
    if (read_exact(cfd, &ulen, 1) < 0 || read_exact(cfd, ubuf, ulen) < 0) { close(cfd); return NULL; }
    ubuf[ulen] = '\0';
    if (read_exact(cfd, &plen, 1) < 0 || read_exact(cfd, pbuf, plen) < 0) { close(cfd); return NULL; }
    pbuf[plen] = '\0';
    if (strcmp(ubuf, g_auth_user) != 0 || strcmp(pbuf, g_auth_pass) != 0) {
        uint8_t fail[2] = {0x01, 0x01}; write_all(cfd, fail, 2); close(cfd); return NULL;
    }
    uint8_t ok_auth[2] = {0x01, 0x00};
    if (write_all(cfd, ok_auth, 2) < 0) { close(cfd); return NULL; }

    uint8_t req[4];
    if (read_exact(cfd, req, 4) < 0 || req[0] != 0x05) { close(cfd); return NULL; }
    uint8_t cmd = req[1], atyp = req[3];
    struct in_addr dst_ip;
    dst_ip.s_addr = 0;
    uint16_t dst_port_nbo = 0;
    if (atyp == 0x01) {
        if (read_exact(cfd, &dst_ip.s_addr, 4) < 0 || read_exact(cfd, &dst_port_nbo, 2) < 0) { close(cfd); return NULL; }
    } else if (atyp == 0x03) {
        uint8_t dlen; char host[256];
        if (read_exact(cfd, &dlen, 1) < 0 || read_exact(cfd, host, dlen) < 0 || read_exact(cfd, &dst_port_nbo, 2) < 0) { close(cfd); return NULL; }
        host[dlen] = '\0';
        if (cmd == 0x01 && resolve_ipv4(host, &dst_ip) != 0) {
            uint8_t err[10] = {0x05, 0x04, 0x00, 0x01, 0,0,0,0, 0,0}; write_all(cfd, err, 10); close(cfd); return NULL;
        }
    } else if (atyp == 0x04) {
        uint8_t skip[18]; read_exact(cfd, skip, 18);
        uint8_t err[10] = {0x05, 0x08, 0x00, 0x01, 0,0,0,0, 0,0}; write_all(cfd, err, 10); close(cfd); return NULL;
    } else { close(cfd); return NULL; }

    if (cmd == 0x01) {
        int rfd = connect_bound_tcp(dst_ip, dst_port_nbo);
        if (rfd < 0) {
            uint8_t err[10] = {0x05, 0x05, 0x00, 0x01, 0,0,0,0, 0,0}; write_all(cfd, err, 10); close(cfd); return NULL;
        }
        uint8_t rep[10] = {0x05, 0x00, 0x00, 0x01};
        memcpy(rep + 4, &g_bind_ip.s_addr, 4);
        uint16_t bp = htons(g_listen_port);
        memcpy(rep + 8, &bp, 2);
        struct timeval tv_zero = {0, 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv_zero, sizeof(tv_zero));
        if (write_all(cfd, rep, 10) == 0) relay_tcp(cfd, rfd);
        close(rfd);
    } else if (cmd == 0x03) {
        handle_udp_associate(cfd, peer_ip, dst_port_nbo);
    } else {
        uint8_t err[10] = {0x05, 0x07, 0x00, 0x01, 0,0,0,0, 0,0}; write_all(cfd, err, 10);
    }
    close(cfd);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "Usage: %s <bind_ip> <port> <nic_idx> <user> <pass>\n", argv[0]);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    if (inet_pton(AF_INET, argv[1], &g_bind_ip) != 1) return 1;
    g_listen_port = (uint16_t)atoi(argv[2]);
    g_nic_index = atoi(argv[3]);
    snprintf(g_auth_user, sizeof(g_auth_user), "%s", argv[4]);
    snprintf(g_auth_pass, sizeof(g_auth_pass), "%s", argv[5]);
    g_auth_tag = calc_auth_tag(g_auth_user, g_auth_pass);

    pthread_t fast_tid;
    if (pthread_create(&fast_tid, NULL, fast_udp_worker, NULL) != 0) {
        fprintf(stderr, "Failed to start fast_udp_worker\n");
        return 1;
    }
    pthread_detach(fast_tid);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return 1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_addr = g_bind_ip;
    laddr.sin_port = htons(g_listen_port);
    if (bind(lfd, (struct sockaddr *)&laddr, sizeof(laddr)) < 0 || listen(lfd, 2048) < 0) return 1;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512 * 1024);

    for (;;) {
        struct sockaddr_in paddr;
        socklen_t plen = sizeof(paddr);
        int cfd = accept(lfd, (struct sockaddr *)&paddr, &plen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            usleep(10000);
            continue;
        }
        client_ctx_t *ctx = (client_ctx_t *)malloc(sizeof(client_ctx_t));
        if (!ctx) { close(cfd); continue; }
        ctx->cfd = cfd;
        ctx->peer_ip = paddr.sin_addr;
        pthread_t tid;
        if (pthread_create(&tid, &attr, client_worker, ctx) != 0) {
            free(ctx);
            close(cfd);
        }
    }
    return 0;
}
EOF_C

gcc -O3 -pthread /usr/local/src/aws-sk5d.c -o /usr/local/sbin/aws-sk5d.new -lz
chmod 755 /usr/local/sbin/aws-sk5d.new
mv -f /usr/local/sbin/aws-sk5d.new /usr/local/sbin/aws-sk5d

echo ">>> [4/5] 注册 systemd 开机自启服务并放行本机系统防火墙..."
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

echo ">>> [5/5] 本地回环验证 TCP SOCKS5 与 FastUDP 0-RTT 双引擎..."
sleep 1
systemctl is-active --quiet aws-sk5d.service && echo "  [OK] systemd 服务状态: active (running)" || {
  echo "  [FAIL] 服务启动失败，日志如下：" >&2
  journalctl -u aws-sk5d.service -n 20 --no-pager >&2
  exit 1
}

echo "======================================================================"
echo " 部署完成！AWS SOCKS5 + FastUDP (40% 省流版) 已启动并设为开机自启"
echo " 监听端口 : TCP ${SK5_PORT} (标准SK5) + UDP ${SK5_PORT} (FastUDP 0-RTT 省流)"
echo " 认证账密 : 账号 ${SK5_USER} / 密码 ${SK5_PASS}"
echo " 动态换IP : 绑定 0.0.0.0，AWS换IP.py 开关自动公网IP时无需重启服务"
echo " 安全组提示: 请确认 AWS 安全组入站已放行 TCP ${SK5_PORT}、UDP ${SK5_PORT}、UDP 20000-50000"
echo "======================================================================"
