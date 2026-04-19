#pragma once

#include "profile.h"

#include <netinet/in.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#define OBF_HS_BYTES           16
#define OBF_HS_ACK_EXT_BYTES   20 /* ACK с proto v2: +4 B gateway (peer) IPv4 */

#define OBF_HS_MSG_HELLO 1
#define OBF_HS_MSG_ACK   2
#define OBF_HS_MSG_NAK   3

#define OBF_HS_PROTO_VER           1
#define OBF_HS_PROTO_VER_EXTENDED  2 /* HELLO/ACK: клиент просит peer (и/или local) из ACK */

#define OBF_HS_NAK_MISMATCH 1
#define OBF_HS_NAK_PROTO    2

/*
 * Bytes 12–15: IPv4 in wire (network) byte order.
 * HELLO: 0 = ask server to assign from pool (when server has --subnet pool);
 *        otherwise requested client tunnel IP.
 * ACK:   assigned (or echoed) client tunnel IPv4 for this session.
 * proto_ver==OBF_HS_PROTO_VER_EXTENDED: ACK длиной OBF_HS_ACK_EXT_BYTES, байты 16–19 —
 * IPv4 gateway (адрес сервера на TUN), клиент записывает в profile peer_ip.
 */
void obf_hs_pack(uint8_t *w, uint8_t msg, uint8_t nak_reason,
                 const profile_t *p, uint32_t client_tunnel_ipv4_net,
                 uint8_t proto_ver);

int obf_hs_unpack(const uint8_t *w, size_t n, uint8_t *msg_out,
                  uint8_t *nak_reason_out,
                  uint16_t *packet_size_out, uint8_t *pad_mode_out,
                  uint16_t *port_out, uint32_t *client_tunnel_ipv4_net_out);

int obf_hs_profile_match(const profile_t *local,
                         uint16_t peer_ps, uint8_t peer_pad,
                         uint16_t peer_port);

/*
 * Client: send HELLO, wait for ACK matching local profile (temporarily blocking).
 * cancel: if non-NULL and *cancel==0, stop waiting (SIGINT/SIGTERM).
 * Returns 0 on success, -1 on timeout / NAK / I/O error.
 */
int handshake_client_run(int udp_fd, const struct sockaddr_in *srv,
                         profile_t *p,
                         const volatile sig_atomic_t *cancel);

/*
 * Server (packet_size==0 in profile): block until first valid HELLO, adopt
 * packet_size / pad_mode from client, send ACK, set remote + hs_done.
 * p->port must stay the bound UDP port; HELLO "port" field must match it.
 * Returns 0 on success, -1 on cancel / I/O failure.
 */
int handshake_server_bootstrap_negotiate(
    int udp_fd,
    profile_t *p,
    struct sockaddr_in *remote_out,
    int *have_remote_out,
    int *hs_done_out,
    const volatile sig_atomic_t *cancel);

/*
 * Server: handle profile HELLO / re-HELLO before obfuscated frames.
 * Returns 1 if the datagram was consumed (drop or handshake reply).
 * Returns 0 if caller should try shaper path (*hs_done_out must be true).
 * On HELLO (match or mismatch), updates *remote_out and *have_remote_out when
 * pointers are non-NULL so return traffic can use the client endpoint.
 */
int handshake_server_try(int udp_fd, const uint8_t *buf, size_t n,
                         const struct sockaddr_in *src, profile_t *p,
                         int *hs_done_out, struct sockaddr_in *remote_out,
                         int *have_remote_out);
