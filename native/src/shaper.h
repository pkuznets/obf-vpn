#pragma once

#include "profile.h"
#include <stdint.h>

/*
 * Max wire bytes per UDP datagram = 4 (seq+len) + packet_size (payload+pad cap).
 * Buffers and TUN MTU should use this upper bound.
 */
int shaper_wire_size(const profile_t *p);

/* Seed PRNG used for pad_mode=random (call once per tunnel run, both sides). */
void shaper_seed_rng(uint64_t seed);

/*
 * Validate a received UDP payload before unwrap.
 * - fixed / sequence: length must be exactly 4 + packet_size.
 * - random: length in [4 + real_len, 4 + packet_size] (from header real_len).
 */
int shaper_recv_datagram_ok(const profile_t *p, const uint8_t *w, int n);

/*
 * Wrap a raw IP packet into a wire packet.
 *
 * Wire format:
 *   [2B seq_id BE] [2B real_len BE] [body: in_len payload + zero padding]
 *
 * pad_mode fixed|sequence: body length is always packet_size (padded).
 * pad_mode random: body length is uniform in [in_len, packet_size] (inclusive).
 *
 * out must have at least shaper_wire_size(p) bytes.
 * Returns bytes to send (<= shaper_wire_size(p)), or -1 on error.
 */
int shaper_wrap(const profile_t *p, uint16_t seq,
                const uint8_t *in, uint16_t in_len,
                uint8_t *out);

/*
 * Unwrap a wire packet back into a raw IP packet.
 * out must hold at least profile->packet_size bytes.
 * seq_out may be NULL.
 */
int shaper_unwrap(const profile_t *p,
                  const uint8_t *in, int in_len,
                  uint8_t *out, uint16_t *seq_out);
