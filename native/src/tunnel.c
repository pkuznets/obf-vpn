#include "tunnel.h"
#include "tun.h"
#include "shaper.h"
#include "setup.h"
#include "handshake.h"
#include "obf_ctrl.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>

#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>

#define MAX_PKT           65536
#define STAT_INTERVAL_SEC          5
#define NET_REFRESH_INTERVAL_SEC  12 /* client: re-check uplink / routes (Wi‑Fi roam) */
#define TX_SPIN_MAX       48 /* sendto/tun_write retries on EAGAIN (≈48 µs max wait) */

#define SRV_EP_MAX 256

/*
 * Полный лог каждого wire-кадра на stderr: OBF_WIRE_LOG=1
 * Выключить: OBF_WIRE_LOG=0 или unset (по умолчанию выключено).
 */
static int obf_wire_pkt_log_enabled(void)
{
    static int v = -1;

    if (v >= 0)
        return v;
    {
        const char *e = getenv("OBF_WIRE_LOG");

        if (!e || !e[0])
            v = 0;
        else if (e[0] == '0' && e[1] == '\0')
            v = 0;
        else
            v = 1;
    }
    return v;
}

static void obf_wire_hex_prefix(const uint8_t *d, size_t n, char *buf, size_t buflen)
{
    size_t k = n > 24 ? 24 : n;
    size_t o = 0;

    for (size_t i = 0; i < k && o + 3 < buflen; i++)
        o += (size_t)snprintf(buf + o, buflen - o, "%02x", d[i]);
}

typedef struct {
    uint32_t           inner_ip_host;
    struct sockaddr_in udp;
} srv_ep_slot_t;

typedef struct {
    srv_ep_slot_t slots[SRV_EP_MAX];
} srv_ep_map_t;

static int ipv4_hdr_ok(const uint8_t *b, int len, int *ihl_out)
{
    int ihl;

    if (len < 20)
        return 0;
    if ((b[0] >> 4) != 4)
        return 0;
    ihl = (int)(b[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len)
        return 0;
    *ihl_out = ihl;
    return 1;
}

static uint32_t ipv4_addr_host(const uint8_t *b, int off)
{
    uint32_t n;

    memcpy(&n, b + off, 4);
    return ntohl(n);
}

#define ipv4_src_host_pkt(b) ipv4_addr_host((b), 12)
#define ipv4_dst_host_pkt(b) ipv4_addr_host((b), 16)

static void srv_ep_learn(srv_ep_map_t *m, const uint8_t *pkt, int len,
                         const struct sockaddr_in *udp)
{
    int      ihl;
    uint32_t src;
    int      i;

    if (!ipv4_hdr_ok(pkt, len, &ihl))
        return;
    src = ipv4_src_host_pkt(pkt);
    if (src == 0)
        return;

    for (i = 0; i < SRV_EP_MAX; i++) {
        if (m->slots[i].inner_ip_host == src) {
            m->slots[i].udp = *udp;
            return;
        }
    }
    for (i = 0; i < SRV_EP_MAX; i++) {
        if (m->slots[i].inner_ip_host == 0) {
            m->slots[i].inner_ip_host = src;
            m->slots[i].udp         = *udp;
            return;
        }
    }
    obf_log_warn("server: inner IP→UDP map full (%d) — drop learn", SRV_EP_MAX);
}

static int srv_ep_lookup(const srv_ep_map_t *m, uint32_t dst_host,
                         struct sockaddr_in *out)
{
    int i;

    for (i = 0; i < SRV_EP_MAX; i++) {
        if (m->slots[i].inner_ip_host == dst_host) {
            *out = m->slots[i].udp;
            return 1;
        }
    }
    return 0;
}

/*
 * Client: histogram of UDP datagram sizes on the wire (what recvfrom / sendto
 * actually carry). fixed|sequence: expect 100%% at (4+packet_size).
 * random: lengths spread from (4+payload) to (4+packet_size).
 */
#define CLIENT_HIST_INTERVAL_SEC 15
#define CLIENT_WIRE_HIST_SIZE    2048

typedef struct {
    uint64_t bin[CLIENT_WIRE_HIST_SIZE];
    uint64_t pkts;
    uint64_t bytes;
} client_wire_hist_t;

static void client_wire_hist_record(client_wire_hist_t *h, int nbytes)
{
    int idx = nbytes;

    if (idx < 0)
        idx = 0;
    if (idx >= CLIENT_WIRE_HIST_SIZE)
        idx = CLIENT_WIRE_HIST_SIZE - 1;
    h->bin[idx]++;
    h->pkts++;
    h->bytes += (uint64_t)(unsigned)nbytes;
}

#define CLIENT_WIRE_BAR_MAX 40

static void client_wire_hist_log(const char *tag, client_wire_hist_t *h,
                                  int expect_wire, int hist_window_sec)
{
    int      i;
    uint64_t mx;
    char     bar[CLIENT_WIRE_BAR_MAX + 8];
    unsigned j;
    int      shown;

    obf_log_info("hist  +-----------------------------------------------------------------+");
    obf_log_info("hist  |  %s", tag);
    if (expect_wire >= 0)
        obf_log_info("hist  |  expect UDP payload: %d B (= 4 + packet_size, fixed/seq)",
                     expect_wire);
    else
        obf_log_info("hist  |  pad_mode=random: UDP len in [4+IPpayload .. 4+packet_size]");
    obf_log_info("hist  +-----------------------------------------------------------------+");

    if (h->pkts == 0) {
        obf_log_info("hist  |  (no packets in this %ds window)", hist_window_sec);
        obf_log_info("hist  +-----------------------------------------------------------------+");
        memset(h, 0, sizeof(*h));
        return;
    }

    obf_log_info("hist  |  datagrams: %-10" PRIu64 "  UDP bytes: %-12" PRIu64
                 "  mean: %" PRIu64 " B",
                 h->pkts, h->bytes, h->bytes / h->pkts);
    obf_log_info("hist  +----------+-----------+------------------------------------------+");
    obf_log_info("hist  | UDP octets |   count | bar (vs max count)          share |");
    obf_log_info("hist  +----------+-----------+------------------------------------------+");

    mx = 1;
    for (i = 0; i < CLIENT_WIRE_HIST_SIZE; i++) {
        if (h->bin[i] > mx)
            mx = h->bin[i];
    }

    shown = 0;
    for (i = 0; i < CLIENT_WIRE_HIST_SIZE; i++) {
        int          barlen;
        double       pct;
        const char *mark;

        if (h->bin[i] == 0)
            continue;
        pct = 100.0 * (double)h->bin[i] / (double)h->pkts;
        if (expect_wire < 0)
            mark = " ";
        else
            mark = (i == expect_wire) ? " " : "!";

        barlen = (int)((uint64_t)CLIENT_WIRE_BAR_MAX * h->bin[i] / mx);
        if (h->bin[i] > 0 && barlen == 0)
            barlen = 1;

        memset(bar, '.', (size_t)CLIENT_WIRE_BAR_MAX);
        bar[CLIENT_WIRE_BAR_MAX] = '\0';
        for (j = 0; j < (unsigned int)barlen && j < CLIENT_WIRE_BAR_MAX; j++)
            bar[j] = '#';

        obf_log_info("hist  |%s %6d | %9" PRIu64 " | %-40s %6.2f%% |",
                     mark, i, h->bin[i], bar, pct);
        shown++;
    }

    if (shown == 0)
        obf_log_info("hist  |  (internal: no bin counts — should not happen)");

    obf_log_info("hist  +----------+-----------+------------------------------------------+");
    if (expect_wire >= 0)
        obf_log_info("hist  |  ! = UDP size != 4+packet_size (mismatch or stray datagram)");
    else
        obf_log_info("hist  |  (random mode: no single expected size)");
    obf_log_info("hist  +-----------------------------------------------------------------+");
    memset(h, 0, sizeof(*h));
}

/* ---------------------------------------------------------------- globals  */

static volatile sig_atomic_t g_running = 1;

/* Pointer to cleanup state — set before entering the loop */
static setup_state_t *g_cleanup_state   = NULL;
static int            g_cleanup_server  = 0;
static char           g_cleanup_tun_if[16];

static void sig_handler(int sig)
{
    (void)sig;
    g_running = 0;
}

static void nanosleep_1us(void)
{
    const struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000L };
    (void)nanosleep(&ts, NULL);
}

static ssize_t udp_sendto_retry(int fd, const void *buf, size_t len, int flags,
                                const struct sockaddr *addr, socklen_t addrlen)
{
    for (int spin = 0; spin < TX_SPIN_MAX; spin++) {
        ssize_t s = sendto(fd, buf, len, flags, addr, addrlen);
        if (s >= 0) return s;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;
        nanosleep_1us();
    }
    errno = EAGAIN;
    return -1;
}

static int tun_write_retry(int tun_fd, const uint8_t *buf, int len)
{
    for (int spin = 0; spin < TX_SPIN_MAX; spin++) {
        int w = tun_write(tun_fd, buf, len);
        if (w >= 0) return w;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;
        nanosleep_1us();
    }
    errno = EAGAIN;
    return -1;
}

/* ---------------------------------------------------------------- udp open */

static int udp_bind(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        obf_log_warn("socket UDP: %s", strerror(errno));
        return -1;
    }

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        obf_log_warn("bind UDP: %s", strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

/* Larger RX/TX reduces kernel drops when ICMP/TCP bursts arrive in one poll. */
#define UDP_SOCK_BUF_BYTES (8 * 1024 * 1024)

static void udp_sock_tune(int fd)
{
    int sz = UDP_SOCK_BUF_BYTES;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) != 0)
        obf_log_warn("setsockopt SO_RCVBUF: %s", strerror(errno));
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) != 0)
        obf_log_warn("setsockopt SO_SNDBUF: %s", strerror(errno));
}

static int fd_set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) {
        obf_log_warn("fcntl F_GETFL: %s", strerror(errno));
        return -1;
    }
    if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        obf_log_warn("fcntl O_NONBLOCK: %s", strerror(errno));
        return -1;
    }
    return 0;
}

/*
 * Server: read text lines from control FIFO, pack control PDUs, send to client.
 */
static void tunnel_server_drain_ctrl_fifo(
    int ctrl_fd, char *acc, size_t *acc_len, size_t acc_max, int udp_fd,
    const profile_t *p, struct sockaddr_in *remote, int have_remote,
    int server_hs_done, uint16_t *seq, uint8_t *wire_buf, uint8_t *pdu_buf,
    size_t pdu_cap, srv_ep_map_t *epmap)
{
    for (;;) {
        ssize_t nr;
        char    chunk[256];
        char   *nl;
        int     pdu_len;

        nr = read(ctrl_fd, chunk, sizeof(chunk));
        if (nr < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            obf_log_warn("control: read fifo: %s", strerror(errno));
            break;
        }
        if (nr == 0)
            break;

        if (*acc_len + (size_t)nr + 1 > acc_max) {
            obf_log_warn("control: fifo line buffer overflow — reset");
            *acc_len = 0;
            acc[0]   = '\0';
            continue;
        }
        memcpy(acc + *acc_len, chunk, (size_t)nr);
        *acc_len += (size_t)nr;
        acc[*acc_len] = '\0';

        for (;;) {
            nl = memchr(acc, '\n', *acc_len);
            if (!nl)
                break;
            *nl = '\0';
            if (!have_remote || !server_hs_done) {
                obf_log_warn("control: fifo line ignored (no client session yet): "
                             "%s",
                             acc[0] ? acc : "(empty)");
            } else {
                pdu_len = obf_ctrl_pack_from_line(p, acc, pdu_buf, pdu_cap);
                if (pdu_len > 0) {
                    int wn = shaper_wrap(p, (*seq)++, pdu_buf, (uint16_t)pdu_len,
                                         wire_buf);
                    if (wn > 0) {
                        int j, n_ep = 0;

                        if (epmap) {
                            for (j = 0; j < SRV_EP_MAX; j++) {
                                if (epmap->slots[j].inner_ip_host == 0)
                                    continue;
                                n_ep++;
                                if (sendto(udp_fd, wire_buf, (size_t)wn, 0,
                                           (struct sockaddr *)&epmap->slots[j]
                                               .udp,
                                           sizeof(epmap->slots[j].udp))
                                    < 0)
                                    obf_log_warn("control: sendto client: %s",
                                                 strerror(errno));
                            }
                        }
                        if (!n_ep && have_remote) {
                            if (sendto(udp_fd, wire_buf, (size_t)wn, 0,
                                       (struct sockaddr *)remote,
                                       sizeof(*remote))
                                < 0)
                                obf_log_warn("control: sendto client: %s",
                                             strerror(errno));
                        }
                    }
                }
            }
            {
                size_t rest = (size_t)((acc + *acc_len) - (nl + 1));

                memmove(acc, nl + 1, rest);
                *acc_len = rest;
                acc[*acc_len] = '\0';
            }
        }
    }
}

/* --------------------------------------------------------------- main loop */

int tunnel_run(const tunnel_cfg_t *cfg)
{
    profile_t         run;
    const profile_t *cfgp = cfg->profile;

    memcpy(&run, cfgp, sizeof(run));
    profile_t *p = &run;

    /*
     * Strict server (JSON had packet_size): HELLO is accepted only in the main
     * loop until hs_done. Negotiate server (packet_size was 0 at start): HELLO
     * is finished in bootstrap — must NOT re-use p->packet_size here (it becomes
     * >0 after adoption and would wrongly set hs_done=0 → all 304 B frames dropped
     * as "waiting HELLO").
     */
    const int server_hs_wait_in_loop =
        (cfg->is_server && cfgp->packet_size > 0);

    obf_log_init(cfg->is_server);
    if (cfg->is_server) {
        if (p->packet_size == 0) {
            obf_log_info("tunnel start  mode=server  listen_udp=:%u  "
                         "wire_shape=negotiate-on-HELLO",
                         (unsigned)p->port);
        } else {
            obf_log_info("tunnel start  mode=server  listen_udp=:%u  "
                         "packet_size=%u (fixed profile)",
                         (unsigned)p->port, (unsigned)p->packet_size);
        }
    } else {
        obf_log_info("tunnel start  mode=client  remote=%s:%u  packet_size=%u",
                     p->server[0] ? p->server : "(unset)",
                     (unsigned)p->port, (unsigned)p->packet_size);
    }

    int wire_size = 0;

    const int stat_iv =
        p->stats_interval_sec > 0 ? p->stats_interval_sec : STAT_INTERVAL_SEC;
    const int net_iv = p->net_refresh_interval_sec > 0
                         ? p->net_refresh_interval_sec
                         : NET_REFRESH_INTERVAL_SEC;
    const int hist_iv =
        p->hist_interval_sec > 0 ? p->hist_interval_sec : CLIENT_HIST_INTERVAL_SEC;

    /* ---- signals ---- */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    char             ifname[16];
    int              tun_fd = -1;
    int              udp_fd = -1;
    struct sockaddr_in remote_addr;
    int                have_remote = 0;
    int                ctrl_fifo_fd = -1;
    char               fifo_acc[512];
    size_t             fifo_acc_len = 0;
    setup_state_t      state;
    srv_ep_map_t       epmap;
    int                tun_pf = (p->tun_prefix_len > 0) ? p->tun_prefix_len : 0;
    int                tunnel_exit_rc = 0;

    memset(&remote_addr, 0, sizeof(remote_addr));
    memset(&state, 0, sizeof(state));
    memset(&epmap, 0, sizeof(epmap));

    if (cfg->is_server && p->packet_size == 0) {
        /* UDP first: learn wire shape from client HELLO, then TUN + NAT. */
        udp_fd = udp_bind(p->port);
        if (udp_fd < 0)
            return -1;
        udp_sock_tune(udp_fd);
        obf_log_info("tunnel: server listening on UDP port %u (waiting HELLO…)",
                     (unsigned)p->port);

        if (p->control_fifo[0]) {
            struct stat st;

            if (stat(p->control_fifo, &st) == 0 && !S_ISFIFO(st.st_mode)) {
                obf_log_warn("control: %s exists but is not a FIFO — skip",
                             p->control_fifo);
            } else {
                if (mkfifo(p->control_fifo, 0600) != 0 && errno != EEXIST)
                    obf_log_warn("control: mkfifo %s: %s", p->control_fifo,
                                 strerror(errno));
                else {
                    ctrl_fifo_fd = open(p->control_fifo, O_RDWR | O_NONBLOCK);
                    if (ctrl_fifo_fd < 0)
                        obf_log_warn("control: open fifo %s: %s", p->control_fifo,
                                     strerror(errno));
                    else
                        obf_log_info("control: fifo %s — ADD|del CIDR|FLUSH → client",
                                     p->control_fifo);
                }
            }
        }

        {
            int hs_done = 0;

            if (handshake_server_bootstrap_negotiate(
                    udp_fd, p, &remote_addr, &have_remote, &hs_done, &g_running)
                < 0) {
                obf_log_warn("tunnel: negotiate HELLO failed — exiting");
                close(udp_fd);
                if (ctrl_fifo_fd >= 0) {
                    close(ctrl_fifo_fd);
                    ctrl_fifo_fd = -1;
                }
                return -1;
            }
            (void)hs_done;
        }

        wire_size = shaper_wire_size(p);
        shaper_seed_rng((uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^
                        (uint64_t)p->port ^ (uint64_t)p->packet_size);

        if (p->packet_size > 1280) {
            obf_log_warn("tunnel: packet_size=%u → UDP payload ≈ %d B; on LTE/PPPoE path MTU "
                         "is often ≤1492 and TCP may hang — use ≤1200 on client and server",
                         (unsigned)p->packet_size, wire_size);
        }

        tun_fd = tun_open(p->local_ip, p->peer_ip, p->packet_size, ifname, tun_pf);
        if (tun_fd < 0) {
            close(udp_fd);
            if (ctrl_fifo_fd >= 0)
                close(ctrl_fifo_fd);
            return -1;
        }
        if (fd_set_nonblock(tun_fd) < 0)
            obf_log_warn("tunnel: TUN non-blocking failed (continuing)");

        snprintf(g_cleanup_tun_if, sizeof(g_cleanup_tun_if), "%s", ifname);
        obf_log_info("tunnel: TUN interface %s  local_ip=%s  peer_ip=%s",
                     ifname, p->local_ip, p->peer_ip);

        setup_server(ifname);
        g_cleanup_server = 1;

        if (fd_set_nonblock(udp_fd) < 0)
            obf_log_warn("tunnel: UDP non-blocking failed (continuing)");
    } else if (cfg->is_server) {
        wire_size = shaper_wire_size(p);
        shaper_seed_rng((uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^
                        (uint64_t)p->port ^ (uint64_t)p->packet_size);

        if (p->packet_size > 1280) {
            obf_log_warn("tunnel: packet_size=%u → UDP payload ≈ %d B; on LTE/PPPoE path MTU "
                         "is often ≤1492 and TCP may hang — use ≤1200 on client and server",
                         (unsigned)p->packet_size, wire_size);
        }

        tun_fd = tun_open(p->local_ip, p->peer_ip, p->packet_size, ifname, tun_pf);
        if (tun_fd < 0)
            return -1;

        if (fd_set_nonblock(tun_fd) < 0)
            obf_log_warn("tunnel: TUN non-blocking failed (continuing)");

        snprintf(g_cleanup_tun_if, sizeof(g_cleanup_tun_if), "%s", ifname);
        obf_log_info("tunnel: TUN interface %s  local_ip=%s  peer_ip=%s",
                     ifname, p->local_ip, p->peer_ip);

        setup_server(ifname);
        g_cleanup_server = 1;

        udp_fd = udp_bind(p->port);
        if (udp_fd < 0) {
            tunnel_exit_rc = -1;
            goto cleanup;
        }
        udp_sock_tune(udp_fd);
        obf_log_info("tunnel: server listening on UDP port %u", (unsigned)p->port);

        if (p->control_fifo[0]) {
            struct stat st;

            if (stat(p->control_fifo, &st) == 0 && !S_ISFIFO(st.st_mode)) {
                obf_log_warn("control: %s exists but is not a FIFO — skip",
                             p->control_fifo);
            } else {
                if (mkfifo(p->control_fifo, 0600) != 0 && errno != EEXIST)
                    obf_log_warn("control: mkfifo %s: %s", p->control_fifo,
                                 strerror(errno));
                else {
                    ctrl_fifo_fd = open(p->control_fifo, O_RDWR | O_NONBLOCK);
                    if (ctrl_fifo_fd < 0)
                        obf_log_warn("control: open fifo %s: %s", p->control_fifo,
                                     strerror(errno));
                    else
                        obf_log_info("control: fifo %s — ADD|del CIDR|FLUSH → client",
                                     p->control_fifo);
                }
            }
        }

        if (fd_set_nonblock(udp_fd) < 0)
            obf_log_warn("tunnel: UDP non-blocking failed (continuing)");
    } else {
        const int client_hs_before_tun =
            (p->local_ip[0] == '\0' || strcmp(p->local_ip, "0.0.0.0") == 0
             || p->peer_ip[0] == '\0' || strcmp(p->peer_ip, "0.0.0.0") == 0);

        wire_size = shaper_wire_size(p);
        shaper_seed_rng((uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^
                        (uint64_t)p->port ^ (uint64_t)p->packet_size);

        if (p->packet_size > 1280) {
            obf_log_warn("tunnel: packet_size=%u → UDP payload ≈ %d B; on LTE/PPPoE path MTU "
                         "is often ≤1492 and TCP may hang — use ≤1200 on client and server",
                         (unsigned)p->packet_size, wire_size);
        }

        if (!p->server[0]) {
            obf_log_warn("tunnel: 'server' field required in profile for client mode");
            tunnel_exit_rc = -1;
            goto cleanup;
        }

        udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (udp_fd < 0) {
            obf_log_warn("socket UDP: %s", strerror(errno));
            tunnel_exit_rc = -1;
            goto cleanup;
        }

        remote_addr.sin_family = AF_INET;
        remote_addr.sin_port   = htons(p->port);
        if (inet_pton(AF_INET, p->server, &remote_addr.sin_addr) != 1) {
            obf_log_warn("tunnel: invalid server address '%s'", p->server);
            close(udp_fd);
            udp_fd = -1;
            tunnel_exit_rc = -1;
            goto cleanup;
        }
        have_remote = 1;
        obf_log_info("tunnel: client will send to %s:%u", p->server, (unsigned)p->port);

        udp_sock_tune(udp_fd);

        if (client_hs_before_tun) {
            if (handshake_client_run(udp_fd, &remote_addr, p, &g_running) < 0) {
                obf_log_warn("tunnel: profile handshake failed — exiting");
                close(udp_fd);
                udp_fd = -1;
                tunnel_exit_rc = -1;
                goto cleanup;
            }
            obf_log_info("tunnel: tunnel IPv4 from handshake: local_ip=%s peer_ip=%s",
                         p->local_ip, p->peer_ip);
        }

        tun_fd = tun_open(p->local_ip, p->peer_ip, p->packet_size, ifname, tun_pf);
        if (tun_fd < 0) {
            if (client_hs_before_tun) {
                close(udp_fd);
                udp_fd = -1;
            }
            tunnel_exit_rc = -1;
            goto cleanup;
        }

        if (fd_set_nonblock(tun_fd) < 0)
            obf_log_warn("tunnel: TUN non-blocking failed (continuing)");

        snprintf(g_cleanup_tun_if, sizeof(g_cleanup_tun_if), "%s", ifname);
        obf_log_info("tunnel: TUN interface %s  local_ip=%s  peer_ip=%s",
                     ifname, p->local_ip, p->peer_ip);

        if (setup_client(p, ifname, p->peer_ip, &state) < 0) {
            obf_log_warn("tunnel: routing setup failed (continuing anyway)");
        }
        g_cleanup_state = &state;

        if (!client_hs_before_tun) {
            if (handshake_client_run(udp_fd, &remote_addr, p, &g_running) < 0) {
                obf_log_warn("tunnel: profile handshake failed — exiting");
                close(udp_fd);
                udp_fd = -1;
                tunnel_exit_rc = -1;
                goto cleanup;
            }
        }

        if (fd_set_nonblock(udp_fd) < 0)
            obf_log_warn("tunnel: UDP non-blocking failed (continuing)");
    }

    uint8_t raw_buf[MAX_PKT];
    uint8_t wire_buf[MAX_PKT + 4];
    uint16_t seq = 0;

    int maxfd = (tun_fd > udp_fd) ? tun_fd : udp_fd;
    if (ctrl_fifo_fd > maxfd)
        maxfd = ctrl_fifo_fd;

    uint64_t st_tun_udp_pkts   = 0;
    uint64_t st_tun_udp_bytes  = 0;
    uint64_t st_udp_tun_pkts   = 0;
    uint64_t st_udp_tun_bytes  = 0;
    time_t   st_last           = time(NULL);
    time_t   net_rf_last       = time(NULL);
    time_t   hist_last         = time(NULL);
    int      client_got_udp_rx = 0;
    int hist_expect_wire =
        (p->pad_mode == PAD_FIXED || p->pad_mode == PAD_SEQUENCE) ? wire_size : -1;
    client_wire_hist_t hist_wire_rx; /* recvfrom UDP length (VPN → you) */
    client_wire_hist_t hist_wire_tx; /* sendto UDP length (you → VPN)   */

    memset(&hist_wire_rx, 0, sizeof(hist_wire_rx));
    memset(&hist_wire_tx, 0, sizeof(hist_wire_tx));

    int server_hs_done = server_hs_wait_in_loop ? 0 : 1;

    uint64_t wire_trace_rx_n = 0;
    uint64_t wire_trace_tx_n = 0;
    const int wire_trace = obf_wire_pkt_log_enabled();

    if (wire_trace)
        obf_log_info("tunnel: OBF_WIRE_LOG=1 — logging each UDP wire frame");

    obf_log_info("tunnel: main loop  pad_mode=%d  wire_size=%d  stats every %ds",
                 (int)p->pad_mode, wire_size, stat_iv);

    /* ---------------------------------------------------------------- loop */
    while (g_running) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(tun_fd, &fds);
        FD_SET(udp_fd, &fds);
        if (ctrl_fifo_fd >= 0)
            FD_SET(ctrl_fifo_fd, &fds);

        /* 1-second timeout so we can check g_running after signals */
        struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
        int ret = select(maxfd + 1, &fds, NULL, NULL, &tv);
        if (ret < 0) {
            if (errno == EINTR) continue;
            obf_log_warn("select: %s", strerror(errno));
            break;
        }

        /*
         * Drain UDP first: the kernel may queue many datagrams per select
         * wakeup; reading once used to drop the rest → bursty ping loss.
         */
        if (FD_ISSET(udp_fd, &fds)) {
            for (;;) {
                struct sockaddr_in src;
                socklen_t          src_len = sizeof(src);

                ssize_t n = recvfrom(udp_fd, wire_buf, sizeof(wire_buf), 0,
                                     (struct sockaddr *)&src, &src_len);
                if (n < 0) {
                    if (errno == EINTR)
                        continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        break;
                    obf_log_warn("recvfrom: %s", strerror(errno));
                    break;
                }

                if (cfg->is_server
                    && handshake_server_try(udp_fd, wire_buf, (size_t)n, &src, p,
                                            &server_hs_done, &remote_addr,
                                            &have_remote))
                    continue;

                if (!shaper_recv_datagram_ok(p, wire_buf, (int)n)) {
                    if (p->pad_mode == PAD_FIXED || p->pad_mode == PAD_SEQUENCE) {
                        obf_log_warn("tunnel: bad UDP len %zd (need exactly %d B for "
                                     "fixed/seq) — check server uses same profile "
                                     "(packet_size=%u pad_mode)",
                                     n, wire_size, (unsigned)p->packet_size);
                    } else {
                        obf_log_warn("tunnel: bad UDP len %zd (random: need "
                                     "4+payload..%d B; pad_mode=%d packet_size=%u)",
                                     n, wire_size, (int)p->pad_mode,
                                     (unsigned)p->packet_size);
                    }
                    continue;
                }

                if (!cfg->is_server)
                    client_wire_hist_record(&hist_wire_rx, (int)n);

                uint16_t rx_seq = 0;
                int real_len = shaper_unwrap(p, wire_buf, (int)n,
                                             raw_buf, &rx_seq);
                if (real_len < 0) continue;

                if (wire_trace) {
                    char hxw[80];
                    char hxr[80];
                    uint16_t wseq = ((uint16_t)wire_buf[0] << 8) | wire_buf[1];
                    uint16_t hdr_real =
                        ((uint16_t)wire_buf[2] << 8) | wire_buf[3];

                    obf_wire_hex_prefix(wire_buf,
                                        (size_t)n > 32 ? 32 : (size_t)n, hxw,
                                        sizeof hxw);
                    obf_wire_hex_prefix(
                        raw_buf,
                        (size_t)real_len > 24 ? 24 : (size_t)real_len, hxr,
                        sizeof hxr);
                    obf_log_info("wire UDP→TUN #%llu wire_len=%zd seq=%u "
                                 "hdr_real=%u ip_payload=%d hex_wire=%s hex_ip=%s",
                                 (unsigned long long)++wire_trace_rx_n, n,
                                 (unsigned)wseq, (unsigned)hdr_real, real_len,
                                 hxw, hxr);
                }

                if (cfg->is_server)
                    srv_ep_learn(&epmap, raw_buf, real_len, &src);

                if (!cfg->is_server
                    && obf_ctrl_client_dispatch(raw_buf, real_len, p, ifname,
                                                p->peer_ip, &state))
                    continue;

                /*
                 * Server: always refresh UDP peer after a valid frame.
                 * If we only captured the first source port, client reconnect
                 * (new ephemeral port / NAT) receives nothing on return path.
                 */
                if (cfg->is_server) {
                    int first   = !have_remote;
                    int rebind  = have_remote &&
                        (remote_addr.sin_addr.s_addr != src.sin_addr.s_addr ||
                         remote_addr.sin_port != src.sin_port);
                    remote_addr = src;
                    have_remote = 1;
                    if (first) {
                        obf_log_info("tunnel: first UDP packet from client %s:%u — session active",
                                     inet_ntoa(src.sin_addr),
                                     (unsigned)ntohs(src.sin_port));
                    } else if (rebind) {
                        obf_log_info("tunnel: client UDP endpoint changed to %s:%u — rebind",
                                     inet_ntoa(src.sin_addr),
                                     (unsigned)ntohs(src.sin_port));
                    }
                }

                int w = tun_write_retry(tun_fd, raw_buf, real_len);
                if (w >= 0) {
                    st_udp_tun_pkts++;
                    st_udp_tun_bytes += (uint64_t)real_len;
                    if (!cfg->is_server && !client_got_udp_rx) {
                        client_got_udp_rx = 1;
                        obf_log_info("tunnel: first UDP reply from %s:%u — return path OK",
                                     inet_ntoa(src.sin_addr),
                                     (unsigned)ntohs(src.sin_port));
                    }
                } else if (cfg->is_server) {
                    obf_log_warn("tunnel: tun_write failed len=%d (UDP→TUN) — "
                                 "check tun interface / routes; client traffic will not forward",
                                 real_len);
                }
            }
        }

        if (ctrl_fifo_fd >= 0 && FD_ISSET(ctrl_fifo_fd, &fds)) {
            tunnel_server_drain_ctrl_fifo(
                ctrl_fifo_fd, fifo_acc, &fifo_acc_len, sizeof(fifo_acc), udp_fd, p,
                &remote_addr, have_remote, server_hs_done, &seq, wire_buf, raw_buf,
                sizeof(raw_buf), &epmap);
        }

        /* ---- TUN → UDP (drain while readable) ---- */
        if (FD_ISSET(tun_fd, &fds)) {
            for (;;) {
                int n = tun_read(tun_fd, raw_buf, sizeof(raw_buf));
                if (n < 0) {
                    if (errno == EINTR)
                        continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        break;
                    break;
                }
                if (n == 0)
                    break;

                if (n > p->packet_size) {
                    obf_log_warn("tunnel: packet too large (%d > %u), dropping "
                                 "(MTU misconfigured?)", n, p->packet_size);
                    continue;
                }

                if (!have_remote) break;

                int wn = shaper_wrap(p, seq++, raw_buf, (uint16_t)n, wire_buf);
                if (wn < 0) continue;

                {
                    struct sockaddr_in dest_sa = remote_addr;
                    const void        *dest_ptr = &dest_sa;
                    socklen_t          dest_len = sizeof(dest_sa);

                    if (cfg->is_server) {
                        int ihl;

                        if (ipv4_hdr_ok(raw_buf, n, &ihl)) {
                            uint32_t dst = ipv4_dst_host_pkt(raw_buf);

                            if (!srv_ep_lookup(&epmap, dst, &dest_sa))
                                dest_sa = remote_addr;
                        }
                    }

                    ssize_t ss =
                        udp_sendto_retry(udp_fd, wire_buf, (size_t)wn, 0,
                                         (const struct sockaddr *)dest_ptr,
                                         dest_len);
                    if (ss < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            obf_log_warn(
                                "sendto: UDP TX still full after short retry, "
                                "dropping one TUN pkt");
                            continue;
                        }
                        obf_log_warn("sendto: %s", strerror(errno));
                    } else {
                        if (wire_trace) {
                            char hxw[80];
                            char hxr[80];
                            uint16_t wseq = ((uint16_t)wire_buf[0] << 8) | wire_buf[1];
                            uint16_t hdr_real =
                                ((uint16_t)wire_buf[2] << 8) | wire_buf[3];

                            obf_wire_hex_prefix(
                                wire_buf,
                                (size_t)wn > 32 ? 32 : (size_t)wn, hxw,
                                sizeof hxw);
                            obf_wire_hex_prefix(
                                raw_buf,
                                (size_t)n > 24 ? 24 : (size_t)n, hxr,
                                sizeof hxr);
                            obf_log_info(
                                "wire TUN→UDP #%llu wire_len=%d seq=%u "
                                "hdr_real=%u tun_read=%d hex_wire=%s hex_ip=%s",
                                (unsigned long long)++wire_trace_tx_n, wn,
                                (unsigned)wseq, (unsigned)hdr_real, n, hxw,
                                hxr);
                        }
                        if (!cfg->is_server)
                            client_wire_hist_record(&hist_wire_tx, wn);
                        st_tun_udp_pkts++;
                        st_tun_udp_bytes += (uint64_t)n;
                    }
                }
            }
        }

        time_t now = time(NULL);
        if (now - st_last >= stat_iv) {
            obf_log_info("stats  tun→udp  pkts=%" PRIu64 " bytes=%" PRIu64
                         "  |  udp→tun  pkts=%" PRIu64 " bytes=%" PRIu64,
                         st_tun_udp_pkts, st_tun_udp_bytes,
                         st_udp_tun_pkts, st_udp_tun_bytes);
            st_last = now;
        }
        if (!cfg->is_server && now - net_rf_last >= net_iv) {
            net_rf_last = now;
            if (setup_client_refresh_network(p, ifname, p->peer_ip, &state) < 0) {
                /* no default route — likely offline; try again on next interval */
            }
        }
        if (!cfg->is_server && now - hist_last >= hist_iv) {
            hist_last = now;
            client_wire_hist_log("wire RX  (recvfrom — VPN server → you)",
                                 &hist_wire_rx, hist_expect_wire, hist_iv);
            client_wire_hist_log("wire TX  (sendto   — you → VPN server)",
                                 &hist_wire_tx, hist_expect_wire, hist_iv);
        }
    }

    obf_log_info("stats (final)  tun→udp  pkts=%" PRIu64 " bytes=%" PRIu64
                 "  |  udp→tun  pkts=%" PRIu64 " bytes=%" PRIu64,
                 st_tun_udp_pkts, st_tun_udp_bytes,
                 st_udp_tun_pkts, st_udp_tun_bytes);
    obf_log_info("tunnel: shutting down");

cleanup:
    if (udp_fd >= 0) {
        close(udp_fd);
        udp_fd = -1;
    }
    if (ctrl_fifo_fd >= 0) {
        close(ctrl_fifo_fd);
        ctrl_fifo_fd = -1;
    }
    if (tun_fd >= 0)
        close(tun_fd);

    if (g_cleanup_server)
        setup_cleanup_server(g_cleanup_tun_if);

    if (g_cleanup_state)
        setup_cleanup_client(g_cleanup_state);

    obf_log_info("tunnel: cleanup done (TUN closed, routes restored if any)");
    return tunnel_exit_rc;
}
