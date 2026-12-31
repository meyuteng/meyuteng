#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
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

/*
 * FastUDP v2 纯单端口私有 UDP 省流引擎 (无 TCP SOCKS5 暴露面)
 * - 0-RTT 免握手 + 16-bit CCITT 账密鉴权，非法探测包 100% 静默黑洞丢弃
 * - L1 级冷启动 (前 24 包): 1-Anchor Delta-XOR + Raw Deflate (省流 ~40%)
 * - L2 级稳定态 (第 25 包起): 24包按位众数纯掩码 + 16KB 预共享静态字典无状态压缩 (省流 ~80%~85%，防丢包/防乱序)
 */

#define FAST_MAGIC       0xF5
#define FAST_PROTO_VER   2
#define MAX_FAST_SESS    64
#define FLOW_SLOTS       16
#define MAX_ANCHOR_BYTES 1536
#define SAMPLE_COUNT     24
#define MIN_SAMPLE_BITS  18
#define DICT_SRC_PKTS    16
#define MAX_DICT_BYTES   16384
#define MAX_SESS_SBUFS   4
#define FAST_IDLE_MS     180000ULL

static struct in_addr g_bind_ip;
static uint16_t g_listen_port = 8888;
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

typedef struct {
    char host[256];
    struct in_addr ip;
} dns_slot_t;

typedef struct {
    uint32_t recorded_bitmap;
    uint8_t  next_seq;
    uint8_t  urge_cnt;
    uint64_t start_ms;
    uint64_t last_pkt_ms;
    uint64_t last_urge_ms;
    uint16_t lens[SAMPLE_COUNT];
    uint8_t  pkts[SAMPLE_COUNT][MAX_ANCHOR_BYTES];
} sample_buf_t;

typedef struct {
    uint16_t mask_len;
    uint16_t dict_len;
    uint8_t  pure_mask[MAX_ANCHOR_BYTES];
    uint8_t  dict_bytes[MAX_DICT_BYTES];
} flow_dict_t;

typedef struct {
    uint32_t      src_ip;
    uint16_t      src_port;
    uint32_t      cid;
    uint8_t       used;
    /* L1 单锚点状态 */
    uint8_t       has_anchor;
    uint8_t       anchor_acked;
    uint8_t       anchor_gen;
    uint16_t      anchor_len;
    uint16_t      l1_bad_streak;
    uint64_t      last_learn_ms;
    uint8_t       anchor[MAX_ANCHOR_BYTES];
    /* L2 24包众数纯掩码 + 16KB 静态字典状态 */
    uint8_t       dict_acked;
    uint8_t       dict_gen;
    uint16_t      l2_bad_streak;
    uint16_t      pkt_seen;
    uint64_t      last_seen_ms;
    sample_buf_t *sbuf;
    flow_dict_t  *fdict;
} fast_flow_t;

typedef struct {
    int                used;
    int                r_udp;
    int                active_sbufs;
    struct sockaddr_in client_ep;
    uint64_t           last_active_ms;
    fast_flow_t       *flows;
} fast_sess_t;

static void free_flow_sbuf(fast_sess_t *sess, fast_flow_t *flw) {
    if (flw->sbuf) {
        free(flw->sbuf);
        flw->sbuf = NULL;
        if (sess && sess->active_sbufs > 0) sess->active_sbufs--;
    }
}

static void free_flow_buffers(fast_sess_t *sess, fast_flow_t *flw) {
    free_flow_sbuf(sess, flw);
    if (flw->fdict) {
        free(flw->fdict);
        flw->fdict = NULL;
    }
    flw->dict_acked = 0;
}

static void close_fast_sess(fast_sess_t *s) {
    if (!s->used) return;
    if (s->flows) {
        for (int j = 0; j < FLOW_SLOTS; j++) {
            free_flow_buffers(s, &s->flows[j]);
        }
        free(s->flows);
    }
    if (s->r_udp >= 0) close(s->r_udp);
    memset(s, 0, sizeof(*s));
    s->r_udp = -1;
}

static void set_pmtu_dont(int fd) {
#ifdef IP_MTU_DISCOVER
#ifdef IP_PMTUDISC_DONT
    int pmtu = IP_PMTUDISC_DONT;
    setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));
#endif
#endif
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
    int buf_sz = 512 * 1024;
    setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(rfd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    set_pmtu_dont(rfd);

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
    pool[idx].active_sbufs = 0;
    pool[idx].client_ep = *ep;
    pool[idx].last_active_ms = now;
    pool[idx].flows = flows;
    return &pool[idx];
}

static int find_or_alloc_flow(fast_sess_t *sess, uint32_t sip, uint16_t sport, uint32_t cid, uint64_t now) {
    fast_flow_t *flows = sess->flows;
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
    uint8_t next_agen = (uint8_t)((flows[idx].anchor_gen % 250U) + 1U);
    uint8_t next_dgen = (uint8_t)((flows[idx].dict_gen % 250U) + 1U);
    free_flow_buffers(sess, &flows[idx]);
    memset(&flows[idx], 0, sizeof(flows[idx]));
    flows[idx].used = 1;
    flows[idx].src_ip = sip;
    flows[idx].src_port = sport;
    flows[idx].cid = cid;
    flows[idx].anchor_gen = next_agen;
    flows[idx].dict_gen = next_dgen;
    flows[idx].last_seen_ms = now;
    return idx;
}

static int raw_deflate_buf(z_stream *zs, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap) {
    if (deflateReset(zs) != Z_OK) return -1;
    zs->next_in = (Bytef *)in;
    zs->avail_in = (uInt)in_len;
    zs->next_out = (Bytef *)out;
    zs->avail_out = (uInt)out_cap;
    if (deflate(zs, Z_FINISH) != Z_STREAM_END) return -1;
    return (int)(out_cap - zs->avail_out);
}

static int dict_deflate_buf(z_stream *zs, const uint8_t *dict, uint16_t dict_len,
                            const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap) {
    if (deflateReset(zs) != Z_OK) return -1;
    if (deflateSetDictionary(zs, dict, dict_len) != Z_OK) return -1;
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

static uint32_t build_flow_dict(const sample_buf_t *sb, uint32_t bitmap, flow_dict_t *out_d) {
    int indices[SAMPLE_COUNT];
    int k = 0;
    uint16_t max_len = 0;
    for (int s = 0; s < SAMPLE_COUNT; s++) {
        if ((bitmap >> s) & 1U) {
            indices[k++] = s;
            if (sb->lens[s] > max_len) max_len = sb->lens[s];
        }
    }
    out_d->mask_len = max_len;
    uint16_t freq[256];
    for (uint16_t pos = 0; pos < max_len; pos++) {
        memset(freq, 0, sizeof(freq));
        for (int j = 0; j < k; j++) {
            int s = indices[j];
            if (pos < sb->lens[s]) {
                freq[sb->pkts[s][pos]]++;
            }
        }
        uint8_t best_b = 0;
        uint16_t best_c = 0;
        for (int b = 0; b < 256; b++) {
            if (freq[b] > best_c) {
                best_c = freq[b];
                best_b = (uint8_t)b;
            }
        }
        out_d->pure_mask[pos] = best_b;
    }

    static uint8_t join_buf[DICT_SRC_PKTS * MAX_ANCHOR_BYTES];
    size_t join_len = 0;
    int start_j = (k > DICT_SRC_PKTS) ? (k - DICT_SRC_PKTS) : 0;
    for (int j = start_j; j < k; j++) {
        int s = indices[j];
        uint16_t plen = sb->lens[s];
        const uint8_t *src = sb->pkts[s];
        for (uint16_t pos = 0; pos < plen; pos++) {
            join_buf[join_len + pos] = (uint8_t)(src[pos] ^ out_d->pure_mask[pos]);
        }
        join_len += plen;
    }
    if (join_len > MAX_DICT_BYTES) {
        out_d->dict_len = MAX_DICT_BYTES;
        memcpy(out_d->dict_bytes, join_buf + (join_len - MAX_DICT_BYTES), MAX_DICT_BYTES);
    } else {
        out_d->dict_len = (uint16_t)join_len;
        memcpy(out_d->dict_bytes, join_buf, join_len);
    }

    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, out_d->pure_mask, out_d->mask_len);
    crc = crc32(crc, out_d->dict_bytes, out_d->dict_len);
    return (uint32_t)(crc & 0xFFFFFFFFUL);
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "Usage: %s <bind_ip> <port> <nic_idx> <user> <pass>\n", argv[0]);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    if (inet_pton(AF_INET, argv[1], &g_bind_ip) != 1) return 1;
    g_listen_port = (uint16_t)atoi(argv[2]);
    snprintf(g_auth_user, sizeof(g_auth_user), "%s", argv[4]);
    snprintf(g_auth_pass, sizeof(g_auth_pass), "%s", argv[5]);
    g_auth_tag = calc_auth_tag(g_auth_user, g_auth_pass);

    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd < 0) return 1;
    int one = 1;
    setsockopt(ufd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int fl = fcntl(ufd, F_GETFL, 0);
    if (fl >= 0) fcntl(ufd, F_SETFL, fl | O_NONBLOCK);
    int buf_sz = 4 * 1024 * 1024;
    setsockopt(ufd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(ufd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    set_pmtu_dont(ufd);

    struct sockaddr_in uaddr;
    memset(&uaddr, 0, sizeof(uaddr));
    uaddr.sin_family = AF_INET;
    uaddr.sin_addr = g_bind_ip;
    uaddr.sin_port = htons(g_listen_port);
    if (bind(ufd, (struct sockaddr *)&uaddr, sizeof(uaddr)) < 0) {
        perror("bind udp");
        close(ufd);
        return 1;
    }

    z_stream zs_def, zs_inf;
    memset(&zs_def, 0, sizeof(zs_def));
    memset(&zs_inf, 0, sizeof(zs_inf));
    /* level=5 平衡微秒级延迟与 16KB 字典最优匹配深度 */
    if (deflateInit2(&zs_def, 5, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        close(ufd);
        return 1;
    }
    if (inflateInit2(&zs_inf, -15) != Z_OK) {
        deflateEnd(&zs_def);
        close(ufd);
        return 1;
    }

    fast_sess_t *pool = (fast_sess_t *)calloc(MAX_FAST_SESS, sizeof(fast_sess_t));
    if (!pool) return 1;
    for (int i = 0; i < MAX_FAST_SESS; i++) pool[i].r_udp = -1;

    dns_slot_t dcache[32];
    memset(dcache, 0, sizeof(dcache));
    int dcache_pos = 0;

    uint64_t rx_raw_bytes = 0, rx_wire_bytes = 0, tx_raw_bytes = 0, tx_wire_bytes = 0;
    uint64_t last_gc_ms = mono_ms();

    static uint8_t pkt[65536], raw_buf[65536];
    static uint8_t delta_l1[MAX_ANCHOR_BYTES], delta_l2[MAX_ANCHOR_BYTES];
    static uint8_t comp_dict[65536], comp_xor[65536], comp_plain[65536], out_pkt[65560];
    struct pollfd pfds[1 + MAX_FAST_SESS];
    int pfd_map[1 + MAX_FAST_SESS];

    for (;;) {
        int nfds = 0;
        int total_sbufs = 0;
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
                total_sbufs += pool[i].active_sbufs;
            }
        }

        int poll_timeout = (total_sbufs > 0) ? 100 : 5000;
        int prc = poll(pfds, (nfds_t)nfds, poll_timeout);
        uint64_t now = mono_ms();

        /* 采样超时催报 (0x85 独立4B控制帧，绝不向游戏投递0字节空包) 与僵尸 sbuf 回收 */
        if (total_sbufs > 0) {
            for (int i = 0; i < MAX_FAST_SESS; i++) {
                if (!pool[i].used || pool[i].active_sbufs <= 0) continue;
                fast_sess_t *sess = &pool[i];
                for (int j = 0; j < FLOW_SLOTS; j++) {
                    fast_flow_t *flw = &sess->flows[j];
                    sample_buf_t *sb = flw->sbuf;
                    if (!flw->used || !sb) continue;
                    if (now - sb->start_ms > 3000ULL) {
                        free_flow_sbuf(sess, flw);
                        flw->dict_gen = (uint8_t)((flw->dict_gen % 250U) + 1U);
                        continue;
                    }
                    int bits = __builtin_popcount(sb->recorded_bitmap);
                    if (bits >= MIN_SAMPLE_BITS && sb->urge_cnt < 2 &&
                        (now - sb->last_pkt_ms >= 550ULL) && (now - sb->last_urge_ms >= 550ULL)) {
                        uint8_t urge[4] = {FAST_MAGIC, 0x85, (uint8_t)j, flw->dict_gen};
                        sendto(ufd, urge, 4, 0, (struct sockaddr *)&sess->client_ep, sizeof(sess->client_ep));
                        tx_wire_bytes += 4;
                        sb->last_urge_ms = now;
                        sb->urge_cnt++;
                    }
                }
            }
        }

        if (now - last_gc_ms >= 15000ULL) {
            for (int i = 0; i < MAX_FAST_SESS; i++) {
                if (pool[i].used && (now - pool[i].last_active_ms > FAST_IDLE_MS)) {
                    close_fast_sess(&pool[i]);
                }
            }
            last_gc_ms = now;
        }
        if (prc <= 0) continue;

        /* 1. 处理客户端发往 UDP :8888 的控制与数据报文 */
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
                    uint16_t ver = htons(FAST_PROTO_VER);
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
                                if (pool[i].flows[j].used &&
                                    (pool[i].flows[j].dict_acked || pool[i].flows[j].anchor_acked)) {
                                    ack_f++;
                                }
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
                    /* L1 ANCHOR_ACK */
                    uint8_t idx = pkt[4], agen = pkt[5];
                    if (idx < FLOW_SLOTS && sess->flows[idx].used &&
                        sess->flows[idx].has_anchor && sess->flows[idx].anchor_gen == agen) {
                        sess->flows[idx].anchor_acked = 1;
                    }
                    continue;
                }
                if (ptype == 0x04 && n >= 6) {
                    /* L1 ANCHOR_RESET */
                    uint8_t idx = pkt[4], rgen = pkt[5];
                    if (idx < FLOW_SLOTS && sess->flows[idx].used &&
                        sess->flows[idx].anchor_acked && sess->flows[idx].anchor_gen == rgen) {
                        sess->flows[idx].anchor_acked = 0;
                        sess->flows[idx].anchor_gen = (uint8_t)((sess->flows[idx].anchor_gen % 250U) + 1U);
                        sess->flows[idx].last_learn_ms = 0;
                    }
                    continue;
                }
                if (ptype == 0x05 && n >= 14) {
                    /* L2 DICT_ACK: [0xF5][0x05][tag:2B][idx:1B][dgen:1B][bitmap:4B][crc32:4B] */
                    uint8_t idx = pkt[4], dgen = pkt[5];
                    uint32_t bmap_nbo, crc_nbo;
                    memcpy(&bmap_nbo, pkt + 6, 4);
                    memcpy(&crc_nbo, pkt + 10, 4);
                    uint32_t cli_bmap = ntohl(bmap_nbo);
                    uint32_t cli_crc = ntohl(crc_nbo);

                    if (idx < FLOW_SLOTS && sess->flows[idx].used) {
                        fast_flow_t *flw = &sess->flows[idx];
                        if (flw->sbuf && flw->dict_gen == dgen &&
                            (cli_bmap & ~0x00FFFFFFU) == 0 &&
                            (cli_bmap & ~flw->sbuf->recorded_bitmap) == 0 &&
                            __builtin_popcount(cli_bmap) >= MIN_SAMPLE_BITS) {
                            flow_dict_t *nd = flw->fdict ? flw->fdict : (flow_dict_t *)malloc(sizeof(flow_dict_t));
                            if (nd) {
                                flw->fdict = nd;
                                uint32_t srv_crc = build_flow_dict(flw->sbuf, cli_bmap, nd);
                                free_flow_sbuf(sess, flw);
                                if (srv_crc == cli_crc) {
                                    flw->dict_acked = 1;
                                    flw->l2_bad_streak = 0;
                                } else {
                                    free(flw->fdict);
                                    flw->fdict = NULL;
                                    flw->dict_acked = 0;
                                    flw->dict_gen = (uint8_t)((flw->dict_gen % 250U) + 1U);
                                }
                            }
                        }
                    }
                    continue;
                }
                if (ptype == 0x06 && n >= 6) {
                    /* L2 DICT_RESET (幂等防重置风暴：首包自增 dict_gen，忽略同代后续重发) */
                    uint8_t idx = pkt[4], dgen = pkt[5];
                    if (idx < FLOW_SLOTS && sess->flows[idx].used &&
                        sess->flows[idx].dict_gen == dgen &&
                        (sess->flows[idx].dict_acked || sess->flows[idx].sbuf != NULL)) {
                        free_flow_buffers(sess, &sess->flows[idx]);
                        sess->flows[idx].dict_gen = (uint8_t)((sess->flows[idx].dict_gen % 250U) + 1U);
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

        /* 2. 处理远程游戏服返回给各会话 r_udp 的下行数据包 */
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

                uint8_t best_mode = 0; /* 0: raw, 1: plain deflate, 2: L2 dict+mask, 3: L1 1-anchor xor */
                uint8_t learn_flag = 0;
                uint8_t sample_flag = 0;
                uint8_t chosen_idx = 0, chosen_gen = 0;
                uint8_t sample_idx = 0, sample_dgen = 0, sample_seq = 0;
                const uint8_t *best_body = pkt;
                size_t best_body_len = (size_t)n;
                size_t best_wire_cost = (size_t)n; /* 相对 8B 基础头的负载+附加头总成本 */

                int plain_tried = 0, plain_len = -1;

                if (n >= 384 && n <= MAX_ANCHOR_BYTES) {
                    uint32_t cid = 0;
                    memcpy(&cid, pkt + 4, 4);
                    int fidx = find_or_alloc_flow(sess, rsrc.sin_addr.s_addr, rsrc.sin_port, cid, now);
                    fast_flow_t *flw = &sess->flows[fidx];
                    if (flw->pkt_seen < 60000) flw->pkt_seen++;

                    /* 优先尝试 L2 级 (24包众数纯掩码 + 16KB 预共享静态字典，省流 80%+) */
                    if (flw->dict_acked && flw->fdict) {
                        size_t k = ((size_t)n <= flw->fdict->mask_len) ? (size_t)n : flw->fdict->mask_len;
                        for (size_t i = 0; i < k; i++) {
                            delta_l2[i] = (uint8_t)(pkt[i] ^ flw->fdict->pure_mask[i]);
                        }
                        if ((size_t)n > k) {
                            memcpy(delta_l2 + k, pkt + k, (size_t)n - k);
                        }
                        int dlen = dict_deflate_buf(&zs_def, flw->fdict->dict_bytes, flw->fdict->dict_len,
                                                    delta_l2, (size_t)n, comp_dict, sizeof(comp_dict));
                        if (dlen > 0 && (size_t)(dlen + 2) < best_wire_cost) {
                            best_mode = 2;
                            best_body = comp_dict;
                            best_body_len = (size_t)dlen;
                            best_wire_cost = (size_t)(dlen + 2);
                            chosen_idx = (uint8_t)fidx;
                            chosen_gen = flw->dict_gen;
                        }
                        /* 掩码刷新自检：若 L2 压缩后仍 > 68% 原包大小，对比单包 deflate */
                        if (best_mode != 2 || best_wire_cost > ((size_t)n * 68U / 100U)) {
                            plain_len = raw_deflate_buf(&zs_def, pkt, (size_t)n, comp_plain, sizeof(comp_plain));
                            plain_tried = 1;
                            if (plain_len > 0 && (size_t)plain_len < best_wire_cost) {
                                best_mode = 1;
                                best_body = comp_plain;
                                best_body_len = (size_t)plain_len;
                                best_wire_cost = (size_t)plain_len;
                                flw->l2_bad_streak++;
                                if (flw->l2_bad_streak >= 10) {
                                    free_flow_buffers(sess, flw);
                                    flw->dict_gen = (uint8_t)((flw->dict_gen % 250U) + 1U);
                                    flw->l2_bad_streak = 0;
                                }
                            } else if (best_mode == 2) {
                                flw->l2_bad_streak = 0;
                            }
                        } else {
                            flw->l2_bad_streak = 0;
                        }
                    } else {
                        /* L2 尚未就绪期间：运行 L1 单锚点省流 (~40%) 并同步采集 24 包训练样本 */
                        if (flw->has_anchor && flw->anchor_acked) {
                            if (n >= 960 && flw->anchor_len + 128 < (uint16_t)n && (now - flw->last_learn_ms > 1500ULL)) {
                                flw->anchor_acked = 0;
                            }
                        }
                        if (flw->has_anchor && flw->anchor_acked) {
                            size_t k = ((size_t)n <= flw->anchor_len) ? (size_t)n : flw->anchor_len;
                            for (size_t i = 0; i < k; i++) delta_l1[i] = (uint8_t)(pkt[i] ^ flw->anchor[i]);
                            if ((size_t)n > k) memcpy(delta_l1 + k, pkt + k, (size_t)n - k);

                            int xlen = raw_deflate_buf(&zs_def, delta_l1, (size_t)n, comp_xor, sizeof(comp_xor));
                            if (xlen > 0 && (size_t)(xlen + 2) < best_wire_cost) {
                                best_mode = 3;
                                best_body = comp_xor;
                                best_body_len = (size_t)xlen;
                                best_wire_cost = (size_t)(xlen + 2);
                                chosen_idx = (uint8_t)fidx;
                                chosen_gen = flw->anchor_gen;
                            }
                            if (best_mode != 3 || best_wire_cost > ((size_t)n * 72U / 100U)) {
                                plain_len = raw_deflate_buf(&zs_def, pkt, (size_t)n, comp_plain, sizeof(comp_plain));
                                plain_tried = 1;
                                if (plain_len > 0 && (size_t)plain_len < best_wire_cost) {
                                    best_mode = 1;
                                    best_body = comp_plain;
                                    best_body_len = (size_t)plain_len;
                                    best_wire_cost = (size_t)plain_len;
                                    flw->l1_bad_streak++;
                                    if (flw->l1_bad_streak >= 8) {
                                        flw->anchor_acked = 0;
                                        flw->l1_bad_streak = 0;
                                    }
                                } else if (best_mode == 3) {
                                    flw->l1_bad_streak = 0;
                                }
                            } else {
                                flw->l1_bad_streak = 0;
                            }
                        }

                        /* L1 锚点学习（严禁与 mode==2/3 共存） */
                        if (!flw->anchor_acked && (n >= 512 || flw->pkt_seen >= 5) && (now - flw->last_learn_ms >= 260ULL)) {
                            flw->anchor_gen = (uint8_t)((flw->anchor_gen % 250U) + 1U);
                            memcpy(flw->anchor, pkt, (size_t)n);
                            flw->anchor_len = (uint16_t)n;
                            flw->has_anchor = 1;
                            flw->anchor_acked = 0;
                            flw->l1_bad_streak = 0;
                            flw->last_learn_ms = now;

                            learn_flag = 0x04;
                            chosen_idx = (uint8_t)fidx;
                            chosen_gen = flw->anchor_gen;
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

                        /* L2 懒分配采样（pkt_seen >= 2 证实 cid 固定复用才分配 sbuf，单会话最多 4 个并发 sbuf 防抖） */
                        if (!flw->dict_acked && n >= 512 && flw->pkt_seen >= 2) {
                            if (!flw->sbuf && sess->active_sbufs < MAX_SESS_SBUFS) {
                                sample_buf_t *nsb = (sample_buf_t *)calloc(1, sizeof(sample_buf_t));
                                if (nsb) {
                                    nsb->start_ms = now;
                                    nsb->last_pkt_ms = now;
                                    flw->sbuf = nsb;
                                    sess->active_sbufs++;
                                }
                            }
                            if (flw->sbuf && flw->sbuf->next_seq < SAMPLE_COUNT) {
                                uint8_t sseq = flw->sbuf->next_seq++;
                                memcpy(flw->sbuf->pkts[sseq], pkt, (size_t)n);
                                flw->sbuf->lens[sseq] = (uint16_t)n;
                                flw->sbuf->recorded_bitmap |= (1U << sseq);
                                flw->sbuf->last_pkt_ms = now;

                                sample_flag = 0x08;
                                sample_idx = (uint8_t)fidx;
                                sample_dgen = flw->dict_gen;
                                sample_seq = sseq;
                            }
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

                uint8_t flags = (uint8_t)(best_mode | learn_flag | sample_flag);
                out_pkt[0] = FAST_MAGIC;
                out_pkt[1] = flags;
                memcpy(out_pkt + 2, &rsrc.sin_addr.s_addr, 4);
                memcpy(out_pkt + 6, &rsrc.sin_port, 2);
                size_t out_len = 8;
                if (learn_flag || best_mode == 2 || best_mode == 3) {
                    out_pkt[out_len++] = chosen_idx;
                    out_pkt[out_len++] = chosen_gen;
                }
                if (sample_flag) {
                    out_pkt[out_len++] = sample_idx;
                    out_pkt[out_len++] = sample_dgen;
                    out_pkt[out_len++] = sample_seq;
                }
                memcpy(out_pkt + out_len, best_body, best_body_len);
                out_len += best_body_len;

                tx_wire_bytes += (uint64_t)out_len;
                sendto(ufd, out_pkt, out_len, 0, (struct sockaddr *)&sess->client_ep, sizeof(sess->client_ep));
            }
        }
    }
    return 0;
}
