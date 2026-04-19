#include "handshake.h"
#include "log.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>

#define OBF_HS_MAGIC_BE UINT32_C(0x4F424601)

#define HS_ASSIGN_MAX 128

typedef struct {
    struct sockaddr_in who;
    uint32_t           assigned_host; /* host byte order */
    unsigned           in_use;
} hs_assign_slot_t;

static hs_assign_slot_t g_hs_assign[HS_ASSIGN_MAX];

static int sockaddr_in_same(const struct sockaddr_in *a,
                            const struct sockaddr_in *b)
{
    return a->sin_family == b->sin_family && a->sin_port == b->sin_port
           && a->sin_addr.s_addr == b->sin_addr.s_addr;
}

static int hs_assign_find(const struct sockaddr_in *src)
{
    int i;

    for (i = 0; i < HS_ASSIGN_MAX; i++) {
        if (g_hs_assign[i].in_use && sockaddr_in_same(&g_hs_assign[i].who, src))
            return i;
    }
    return -1;
}

static int hs_assign_take_slot(void)
{
    int i;

    for (i = 0; i < HS_ASSIGN_MAX; i++) {
        if (!g_hs_assign[i].in_use)
            return i;
    }
    return -1;
}

static int ip_in_subnet_host(const profile_t *p, uint32_t ip_host)
{
    if (p->srv_mask_host == 0)
        return 0;
    return (ip_host & p->srv_mask_host) == p->srv_net_host;
}

static int srv_pool_pick(profile_t *p, uint32_t *out_host)
{
    uint32_t bcast = p->srv_bcast_host;
    uint32_t loc   = p->srv_local_host;
    uint32_t ip    = p->srv_pool_next;
    int      guard;

    for (guard = 0; guard < 4096; guard++) {
        if (ip <= p->srv_net_host + 1u || ip >= bcast)
            ip = p->srv_net_host + 3u;
        if (ip != loc && ip < bcast) {
            *out_host       = ip;
            p->srv_pool_next = ip + 1u;
            if (p->srv_pool_next >= bcast)
                p->srv_pool_next = p->srv_net_host + 3u;
            return 0;
        }
        ip++;
    }
    return -1;
}

/*
 * HELLO datagram rx: compute ACK tail (client tunnel IPv4, network order).
 * Returns 0 on success, -1 → caller should send NAK (bad explicit IP / pool).
 */
static int hs_compute_ack_tail(profile_t *p, const uint8_t *hello_rx,
                               const struct sockaddr_in *src,
                               uint32_t *tail_net_out)
{
    uint8_t  msg, nak, padm;
    uint16_t ps, prt;
    uint32_t req_net;
    int      ai;

    if (obf_hs_unpack(hello_rx, OBF_HS_BYTES, &msg, &nak, &ps, &padm, &prt,
                      &req_net)
        < 0)
        return -1;

    ai = hs_assign_find(src);
    if (ai >= 0) {
        *tail_net_out = htonl(g_hs_assign[ai].assigned_host);
        return 0;
    }

    if (p->srv_mask_host != 0) {
        if (req_net == 0) {
            uint32_t pick;
            int      si;

            if (srv_pool_pick(p, &pick) < 0)
                return -1;
            si = hs_assign_take_slot();
            if (si < 0)
                return -1;
            g_hs_assign[si].who           = *src;
            g_hs_assign[si].assigned_host = pick;
            g_hs_assign[si].in_use        = 1;
            *tail_net_out                = htonl(pick);
            return 0;
        }
        {
            uint32_t rh = ntohl(req_net);
            int      si;

            if (!ip_in_subnet_host(p, rh) || rh == p->srv_local_host
                || rh >= p->srv_bcast_host)
                return -1;
            si = hs_assign_take_slot();
            if (si < 0)
                return -1;
            g_hs_assign[si].who           = *src;
            g_hs_assign[si].assigned_host = rh;
            g_hs_assign[si].in_use        = 1;
            *tail_net_out                = req_net;
            return 0;
        }
    }

    {
        struct in_addr want;
        int            si;

        if (inet_pton(AF_INET, p->peer_ip, &want) != 1)
            return -1;
        if (req_net == 0) {
            si = hs_assign_take_slot();
            if (si < 0)
                return -1;
            g_hs_assign[si].who           = *src;
            g_hs_assign[si].assigned_host = ntohl(want.s_addr);
            g_hs_assign[si].in_use        = 1;
            *tail_net_out                = want.s_addr;
            return 0;
        }
        {
            uint32_t rh         = ntohl(req_net);
            uint32_t srv_local_h;
            struct in_addr srv_la;

            if (inet_pton(AF_INET, p->local_ip, &srv_la) != 1)
                return -1;
            srv_local_h = ntohl(srv_la.s_addr);
            if (rh == 0 || rh == srv_local_h)
                return -1;

            /*
             * Раньше требовали req_net == peer_ip (часто путают с gateway).
             * Принимаем любой явный tunnel IPv4 клиента, кроме адреса сервера на TUN.
             */
            if (req_net != want.s_addr) {
                obf_log_info(
                    "handshake: HELLO tail IPv4 != profile peer_ip — accept client "
                    "(declared host-order %08x vs profile peer %08x)",
                    (unsigned)rh, (unsigned)ntohl(want.s_addr));
            }
            si = hs_assign_take_slot();
            if (si < 0)
                return -1;
            g_hs_assign[si].who           = *src;
            g_hs_assign[si].assigned_host = rh;
            g_hs_assign[si].in_use        = 1;
            *tail_net_out                = req_net;
            return 0;
        }
    }
}

static int obf_hs_proto_ok(uint8_t v)
{
    return v == OBF_HS_PROTO_VER || v == OBF_HS_PROTO_VER_EXTENDED;
}

static int obf_hs_send_ack(int udp_fd, const struct sockaddr_in *dst,
                           profile_t *p, uint32_t ack_tail_net,
                           const uint8_t *hello_rx, size_t hello_n)
{
    uint8_t  reply[OBF_HS_ACK_EXT_BYTES];
    uint8_t  proto = OBF_HS_PROTO_VER;

    if (hello_n >= 14 && obf_hs_proto_ok(hello_rx[5]))
        proto = hello_rx[5];
    obf_hs_pack(reply, OBF_HS_MSG_ACK, 0, p, ack_tail_net, proto);
    if (proto == OBF_HS_PROTO_VER_EXTENDED) {
        struct in_addr gw;

        if (inet_pton(AF_INET, p->local_ip, &gw) != 1)
            return -1;
        memcpy(reply + 16, &gw.s_addr, 4);
        if (sendto(udp_fd, reply, (size_t)OBF_HS_ACK_EXT_BYTES, 0,
                   (const struct sockaddr *)dst, sizeof(*dst))
            != (ssize_t)OBF_HS_ACK_EXT_BYTES)
            return -1;
        return 0;
    }
    if (sendto(udp_fd, reply, (size_t)OBF_HS_BYTES, 0,
               (const struct sockaddr *)dst, sizeof(*dst))
        != (ssize_t)OBF_HS_BYTES)
        return -1;
    return 0;
}

static void obf_hs_send_nak_mismatch(int udp_fd, const struct sockaddr_in *dst,
                                     profile_t *p, const uint8_t *hello_rx,
                                     size_t hello_n)
{
    uint8_t reply[OBF_HS_BYTES];
    uint8_t proto = OBF_HS_PROTO_VER;

    if (hello_n >= 14 && obf_hs_proto_ok(hello_rx[5]))
        proto = hello_rx[5];
    obf_hs_pack(reply, OBF_HS_MSG_NAK, OBF_HS_NAK_MISMATCH, p, 0, proto);
    (void)sendto(udp_fd, reply, OBF_HS_BYTES, 0, (const struct sockaddr *)dst,
                 sizeof(*dst));
}

static void obf_hs_send_nak_proto(int udp_fd, const struct sockaddr_in *dst,
                                  profile_t *p)
{
    uint8_t reply[OBF_HS_BYTES];

    obf_hs_pack(reply, OBF_HS_MSG_NAK, OBF_HS_NAK_PROTO, p, 0, OBF_HS_PROTO_VER);
    (void)sendto(udp_fd, reply, OBF_HS_BYTES, 0, (const struct sockaddr *)dst,
                 sizeof(*dst));
}

void obf_hs_pack(uint8_t *w, uint8_t msg, uint8_t nak_reason,
                 const profile_t *p, uint32_t client_tunnel_ipv4_net,
                 uint8_t proto_ver)
{
    uint32_t mag = htonl(OBF_HS_MAGIC_BE);
    uint16_t ps  = htons(p->packet_size);
    uint16_t prt = htons(p->port);

    memcpy(w, &mag, 4);
    w[4] = msg;
    w[5] = proto_ver;
    w[6] = (uint8_t)p->pad_mode;
    w[7] = nak_reason;
    memcpy(w + 8, &ps, 2);
    memcpy(w + 10, &prt, 2);
    memcpy(w + 12, &client_tunnel_ipv4_net, 4);
}

int obf_hs_unpack(const uint8_t *w, size_t n, uint8_t *msg_out,
                  uint8_t *nak_reason_out,
                  uint16_t *packet_size_out, uint8_t *pad_mode_out,
                  uint16_t *port_out, uint32_t *client_tunnel_ipv4_net_out)
{
    uint32_t mag;
    uint16_t ps, prt;

    if (n < OBF_HS_BYTES || !msg_out || !nak_reason_out || !packet_size_out
        || !pad_mode_out || !port_out)
        return -1;

    memcpy(&mag, w, 4);
    if (ntohl(mag) != OBF_HS_MAGIC_BE)
        return -1;

    *msg_out        = w[4];
    *nak_reason_out = w[7];
    *pad_mode_out   = w[6];
    memcpy(&ps, w + 8, 2);
    memcpy(&prt, w + 10, 2);
    *packet_size_out = ntohs(ps);
    *port_out        = ntohs(prt);

    if (client_tunnel_ipv4_net_out) {
        memcpy(client_tunnel_ipv4_net_out, w + 12, 4);
    }

    if (!obf_hs_proto_ok(w[5]))
        return -1;

    return 0;
}

int obf_hs_profile_match(const profile_t *local,
                         uint16_t peer_ps, uint8_t peer_pad,
                         uint16_t peer_port)
{
    return (peer_ps == local->packet_size && peer_pad == (uint8_t)local->pad_mode
            && peer_port == local->port);
}

static void obf_hs_pack_with_sizes(uint8_t *w, uint8_t msg, uint8_t nak_reason,
                                   uint16_t packet_size_host, uint8_t pad_mode_u8,
                                   uint16_t port_host, uint8_t proto_ver)
{
    profile_t t;

    memset(&t, 0, sizeof(t));
    t.packet_size = packet_size_host;
    t.pad_mode    = (pad_mode_t)pad_mode_u8;
    t.port        = port_host;
    obf_hs_pack(w, msg, nak_reason, &t, 0, proto_ver);
}

static int hs_client_wire_sane(uint16_t ps, uint8_t padm, uint16_t prt,
                                uint16_t listen_port)
{
    if (ps < 64 || ps > 65531)
        return 0;
    if (prt != listen_port)
        return 0;
    if (padm > (uint8_t)PAD_SEQUENCE)
        return 0;
    return 1;
}

int handshake_server_bootstrap_negotiate(
    int udp_fd,
    profile_t *p,
    struct sockaddr_in *remote_out,
    int *have_remote_out,
    int *hs_done_out,
    const volatile sig_atomic_t *cancel)
{
    uint8_t          rx[OBF_HS_BYTES];
    uint8_t          reply[OBF_HS_BYTES];
    struct sockaddr_in src;
    socklen_t         slen;

    for (;;) {
        if (cancel && !*cancel)
            return -1;

        {
            struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
            fd_set         rfds;

            FD_ZERO(&rfds);
            FD_SET(udp_fd, &rfds);
            if (select(udp_fd + 1, &rfds, NULL, NULL, &tv) < 0) {
                if (errno == EINTR)
                    continue;
                obf_log_warn("handshake: negotiate select: %s", strerror(errno));
                return -1;
            }
            if (!FD_ISSET(udp_fd, &rfds))
                continue;
        }

        slen = sizeof(src);
        {
            ssize_t n = recvfrom(udp_fd, rx, sizeof(rx), 0,
                                 (struct sockaddr *)&src, &slen);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                obf_log_warn("handshake: negotiate recvfrom: %s", strerror(errno));
                return -1;
            }
            if (n != (ssize_t)OBF_HS_BYTES)
                continue;
        }

        {
            uint8_t  msg, nak, padm;
            uint16_t ps, prt;

            if (obf_hs_unpack(rx, OBF_HS_BYTES, &msg, &nak, &ps, &padm, &prt,
                               NULL)
                < 0)
                continue;
            if (msg != OBF_HS_MSG_HELLO)
                continue;

            if (!hs_client_wire_sane(ps, padm, prt, p->port)) {
                obf_hs_pack_with_sizes(reply, OBF_HS_MSG_NAK, OBF_HS_NAK_MISMATCH,
                                       ps, padm, p->port, rx[5]);
                (void)sendto(udp_fd, reply, OBF_HS_BYTES, 0,
                             (const struct sockaddr *)&src, sizeof(src));
                obf_log_warn(
                    "handshake: HELLO rejected (packet_size=%u pad=%u port=%u "
                    "vs listen :%u) — send NAK",
                    (unsigned)ps, (unsigned)padm, (unsigned)prt,
                    (unsigned)p->port);
                continue;
            }

            p->packet_size = ps;
            p->pad_mode    = (pad_mode_t)padm;

            {
                uint32_t ack_tail;

                if (hs_compute_ack_tail(p, rx, &src, &ack_tail) < 0) {
                    obf_hs_pack_with_sizes(reply, OBF_HS_MSG_NAK,
                                           OBF_HS_NAK_MISMATCH, ps, padm,
                                           p->port, rx[5]);
                    (void)sendto(udp_fd, reply, OBF_HS_BYTES, 0,
                                 (const struct sockaddr *)&src, sizeof(src));
                    obf_log_warn(
                        "handshake: HELLO rejected (tunnel IP / pool) — send NAK");
                    continue;
                }
                if (obf_hs_send_ack(udp_fd, &src, p, ack_tail, rx,
                                    (size_t)OBF_HS_BYTES)
                    < 0) {
                    obf_log_warn("handshake: negotiate sendto ACK: %s",
                                 strerror(errno));
                    return -1;
                }
            }

            if (remote_out)
                *remote_out = src;
            if (have_remote_out)
                *have_remote_out = 1;
            if (hs_done_out)
                *hs_done_out = 1;

            obf_log_info(
                "handshake: negotiated wire shape from client %s:%u — "
                "packet_size=%u pad_mode=%d port=%u",
                inet_ntoa(src.sin_addr), (unsigned)ntohs(src.sin_port),
                (unsigned)p->packet_size, (int)p->pad_mode, (unsigned)p->port);
            return 0;
        }
    }
}

int handshake_client_run(int udp_fd, const struct sockaddr_in *srv,
                         profile_t *p,
                         const volatile sig_atomic_t *cancel)
{
    uint8_t          tx[OBF_HS_BYTES];
    uint8_t          rx[OBF_HS_ACK_EXT_BYTES];
    int               fl, tries;
    struct sockaddr_in from;
    socklen_t         fromlen;
    ssize_t           r;
    struct in_addr    la;
    uint32_t          hello_tail_net = 0;
    int               want_local =
        (p->local_ip[0] == '\0' || strcmp(p->local_ip, "0.0.0.0") == 0);
    int               want_peer =
        (p->peer_ip[0] == '\0' || strcmp(p->peer_ip, "0.0.0.0") == 0);
    /* Расширенный ACK нужен только для peer с сервера; только pool local — proto 1 (старые серверы). */
    uint8_t tx_proto =
        want_peer ? OBF_HS_PROTO_VER_EXTENDED : OBF_HS_PROTO_VER;

    hello_tail_net = 0;
    if (!want_local) {
        if (inet_pton(AF_INET, p->local_ip, &la) != 1) {
            obf_log_warn("handshake: bad client local_ip");
            return -1;
        }
        hello_tail_net = la.s_addr;
    }

    obf_hs_pack(tx, OBF_HS_MSG_HELLO, 0, p, hello_tail_net, tx_proto);

    if (sendto(udp_fd, tx, OBF_HS_BYTES, 0, (const struct sockaddr *)srv,
               sizeof(*srv)) != (ssize_t)OBF_HS_BYTES) {
        obf_log_warn("handshake: sendto HELLO failed: %s", strerror(errno));
        return -1;
    }
    obf_log_info(
        "handshake: sent HELLO (packet_size=%u pad_mode=%d port=%u proto=%u)",
        (unsigned)p->packet_size, (int)p->pad_mode, (unsigned)p->port,
        (unsigned)tx_proto);

    fl = fcntl(udp_fd, F_GETFL, 0);
    if (fl >= 0)
        (void)fcntl(udp_fd, F_SETFL, fl & ~O_NONBLOCK);

    for (tries = 0; tries < 50 && (!cancel || *cancel); tries++) {
        /* Повтор HELLO ~раз в секунду: один потерянный UDP иначе даёт ложный таймаут. */
        if (tries > 0 && (tries % 5) == 0) {
            if (sendto(udp_fd, tx, OBF_HS_BYTES, 0, (const struct sockaddr *)srv,
                       sizeof(*srv))
                != (ssize_t)OBF_HS_BYTES) {
                obf_log_warn("handshake: sendto HELLO (retry): %s", strerror(errno));
                if (fl >= 0)
                    (void)fcntl(udp_fd, F_SETFL, fl);
                return -1;
            }
            obf_log_info("handshake: HELLO retry #%u", (unsigned)(tries / 5));
        }

        struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
        fd_set         rfds;

        FD_ZERO(&rfds);
        FD_SET(udp_fd, &rfds);
        if (select(udp_fd + 1, &rfds, NULL, NULL, &tv) < 0) {
            if (errno == EINTR)
                continue;
            obf_log_warn("handshake: select: %s", strerror(errno));
            break;
        }
        if (!FD_ISSET(udp_fd, &rfds))
            continue;

        fromlen = sizeof(from);
        r = recvfrom(udp_fd, rx, sizeof(rx), 0, (struct sockaddr *)&from,
                     &fromlen);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            obf_log_warn("handshake: recvfrom: %s", strerror(errno));
            break;
        }
        if (r < (ssize_t)OBF_HS_BYTES)
            continue;
        if (from.sin_family != AF_INET
            || from.sin_addr.s_addr != srv->sin_addr.s_addr
            || from.sin_port != srv->sin_port) {
            if (from.sin_family == AF_INET) {
                uint32_t mag;

                memcpy(&mag, rx, 4);
                if (ntohl(mag) == OBF_HS_MAGIC_BE) {
                    char got[INET_ADDRSTRLEN], exp[INET_ADDRSTRLEN];

                    (void)inet_ntop(AF_INET, &from.sin_addr, got, sizeof(got));
                    (void)inet_ntop(AF_INET, &srv->sin_addr, exp, sizeof(exp));
                    obf_log_warn(
                        "handshake: got %zd B HS-like datagram from %s:%u, "
                        "expected server %s:%u (NAT / wrong port / spoof?)",
                        r, got, (unsigned)ntohs(from.sin_port), exp,
                        (unsigned)ntohs(srv->sin_port));
                }
            }
            continue;
        }

        {
            uint8_t  msg, nak, padm;
            uint16_t ps, port;

            if (obf_hs_unpack(rx, (size_t)OBF_HS_BYTES, &msg, &nak, &ps, &padm,
                               &port, NULL)
                < 0)
                continue;

            if (msg == OBF_HS_MSG_NAK) {
                obf_log_warn("handshake: server NAK (reason=%u) — profile mismatch",
                             (unsigned)nak);
                if (fl >= 0)
                    (void)fcntl(udp_fd, F_SETFL, fl);
                return -1;
            }
            if (msg != OBF_HS_MSG_ACK)
                continue;

            if (want_peer && r < (ssize_t)OBF_HS_ACK_EXT_BYTES) {
                obf_log_warn(
                    "handshake: need %u B extended ACK for peer_ip (got %zd) — "
                    "upgrade server",
                    (unsigned)OBF_HS_ACK_EXT_BYTES, r);
                continue;
            }

            if (!obf_hs_profile_match(p, ps, padm, port)) {
                obf_log_warn("handshake: ACK params differ from local profile "
                             "(peer ps=%u pad=%u port=%u)",
                             (unsigned)ps, (unsigned)padm, (unsigned)port);
                if (fl >= 0)
                    (void)fcntl(udp_fd, F_SETFL, fl);
                return -1;
            }

            if (want_local) {
                uint32_t anet;

                memcpy(&anet, rx + 12, 4);
                if (anet == 0) {
                    obf_log_warn(
                        "handshake: dynamic local_ip requested but ACK has no "
                        "assigned address (old server?)");
                    if (fl >= 0)
                        (void)fcntl(udp_fd, F_SETFL, fl);
                    return -1;
                } else {
                    struct in_addr ia;

                    ia.s_addr = anet;
                    if (inet_ntop(AF_INET, &ia, p->local_ip, sizeof(p->local_ip))
                        == NULL) {
                        if (fl >= 0)
                            (void)fcntl(udp_fd, F_SETFL, fl);
                        return -1;
                    }
                }
            }

            if (want_peer) {
                uint32_t          pnet;
                struct in_addr    pa;

                memcpy(&pnet, rx + 16, 4);
                if (pnet == 0) {
                    obf_log_warn("handshake: extended ACK has empty peer_ip");
                    if (fl >= 0)
                        (void)fcntl(udp_fd, F_SETFL, fl);
                    return -1;
                }
                pa.s_addr = pnet;
                if (inet_ntop(AF_INET, &pa, p->peer_ip, sizeof(p->peer_ip))
                    == NULL) {
                    if (fl >= 0)
                        (void)fcntl(udp_fd, F_SETFL, fl);
                    return -1;
                }
            }

            obf_log_info("handshake: ACK OK — traffic shape agreed with server%s%s",
                         want_local ? " (local_ip from server)" : "",
                         want_peer ? " (peer_ip from server)" : "");
            if (fl >= 0)
                (void)fcntl(udp_fd, F_SETFL, fl);
            return 0;
        }
    }

    if (fl >= 0)
        (void)fcntl(udp_fd, F_SETFL, fl);
    {
        char dst[INET_ADDRSTRLEN];

        (void)inet_ntop(AF_INET, &srv->sin_addr, dst, sizeof(dst));
        obf_log_warn(
            "handshake: timeout waiting for ACK from %s:%u — check: "
            "obfvpn server on this host:UDP, firewall, and profile "
            "port/packet_size/pad_mode match server",
            dst, (unsigned)ntohs(srv->sin_port));
    }
    return -1;
}

int handshake_server_try(int udp_fd, const uint8_t *buf, size_t n,
                         const struct sockaddr_in *src, profile_t *p,
                         int *hs_done_out, struct sockaddr_in *remote_out,
                         int *have_remote_out)
{
    uint8_t  msg, nak, padm;
    uint16_t ps, port;

    if (*hs_done_out) {
        if (n != OBF_HS_BYTES)
            return 0;
        if (obf_hs_unpack(buf, n, &msg, &nak, &ps, &padm, &port, NULL) < 0)
            return 0;
        if (msg != OBF_HS_MSG_HELLO)
            return 0;
        /* Re-HELLO (retry): answer again if still compatible. */
        if (!obf_hs_profile_match(p, ps, padm, port)) {
            obf_hs_send_nak_mismatch(udp_fd, src, p, buf, n);
            return 1;
        }
        {
            uint32_t ack_tail;

            if (hs_compute_ack_tail(p, buf, src, &ack_tail) < 0) {
                obf_hs_send_nak_mismatch(udp_fd, src, p, buf, n);
                return 1;
            }
            if (obf_hs_send_ack(udp_fd, src, p, ack_tail, buf, n) < 0)
                obf_log_warn("handshake: sendto ACK (retry): %s", strerror(errno));
        }
        if (remote_out)
            *remote_out = *src;
        if (have_remote_out)
            *have_remote_out = 1;
        return 1;
    }

    /* Strict: until first ACK session, only 16-byte HELLO is accepted. */
    if (n != OBF_HS_BYTES) {
        obf_log_warn("tunnel: waiting %u B HELLO, got %zu B — drop",
                     (unsigned)OBF_HS_BYTES, n);
        return 1;
    }

    if (obf_hs_unpack(buf, n, &msg, &nak, &ps, &padm, &port, NULL) < 0) {
        uint32_t mag;

        memcpy(&mag, buf, 4);
        if (ntohl(mag) == OBF_HS_MAGIC_BE && n >= 6 && !obf_hs_proto_ok(buf[5])) {
            obf_hs_send_nak_proto(udp_fd, src, p);
            obf_log_warn("handshake: HELLO bad proto_ver (got %u)",
                         (unsigned)buf[5]);
        } else {
            obf_log_warn("tunnel: invalid HELLO (bad magic)");
        }
        return 1;
    }

    if (msg != OBF_HS_MSG_HELLO) {
        obf_log_warn("tunnel: waiting HELLO, got msg=%u — drop", (unsigned)msg);
        return 1;
    }

    if (remote_out)
        *remote_out = *src;
    if (have_remote_out)
        *have_remote_out = 1;

    if (!obf_hs_profile_match(p, ps, padm, port)) {
        obf_hs_send_nak_mismatch(udp_fd, src, p, buf, n);
        obf_log_warn("handshake: HELLO mismatch (client ps=%u pad=%u port=%u vs "
                     "server ps=%u pad=%u port=%u)",
                     (unsigned)ps, (unsigned)padm, (unsigned)port,
                     (unsigned)p->packet_size, (unsigned)p->pad_mode,
                     (unsigned)p->port);
        return 1;
    }

    {
        uint32_t ack_tail;

        if (hs_compute_ack_tail(p, buf, src, &ack_tail) < 0) {
            obf_hs_send_nak_mismatch(udp_fd, src, p, buf, n);
            obf_log_warn("handshake: HELLO rejected (tunnel IP / pool)");
            return 1;
        }
        if (obf_hs_send_ack(udp_fd, src, p, ack_tail, buf, n) < 0) {
            obf_log_warn("handshake: sendto ACK: %s", strerror(errno));
            return 1;
        }
    }

    *hs_done_out = 1;
    obf_log_info("handshake: server ACK — agreed with client %s:%u "
                 "(packet_size=%u pad_mode=%d)",
                 inet_ntoa(src->sin_addr), (unsigned)ntohs(src->sin_port),
                 (unsigned)p->packet_size, (int)p->pad_mode);
    return 1;
}
