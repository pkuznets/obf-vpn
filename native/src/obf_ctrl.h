#pragma once

#include "profile.h"
#include "setup.h"

#include <stddef.h>
#include <stdint.h>

#define OBF_CTRL_HDR        16
#define OBF_CTRL_MAGIC_BE   UINT32_C(0x4F425254) /* "OBRT" routing control */
#define OBF_CTRL_VER        1

#define OBF_CTRL_OP_ROUTE_ADD   1
#define OBF_CTRL_OP_ROUTE_DEL   2
#define OBF_CTRL_OP_ROUTE_FLUSH 3

/*
 * Pack a control PDU (server → client). payload_len may be 0 (e.g. FLUSH).
 * Total length is OBF_CTRL_HDR + payload_len (caller ensures ≤ packet_size).
 */
int obf_ctrl_pack(const profile_t *p, uint8_t op,
                  const uint8_t *payload, uint16_t payload_len,
                  uint8_t *out, size_t out_max, size_t *out_len);

/*
 * Returns 1 if this is a valid control PDU for our profile (consumed).
 * Returns 0 if not a control frame (normal IP traffic).
 */
int obf_ctrl_client_dispatch(const uint8_t *in, int in_len, const profile_t *p,
                             const char *tun_if, const char *peer_ip,
                             setup_state_t *st);

/*
 * Parse a server-side FIFO line into a packed PDU.
 * Lines: "ADD 10.0.0.0/8", "DEL 10.0.0.0/8", "FLUSH"
 * Returns packed length, or -1 on error / unknown line.
 */
int obf_ctrl_pack_from_line(const profile_t *p, const char *line,
                            uint8_t *out, size_t out_max);
