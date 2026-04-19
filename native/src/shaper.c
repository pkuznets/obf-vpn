#include "shaper.h"
#include "log.h"

#include <string.h>
#include <arpa/inet.h>  /* htons / ntohs */
#include <stdio.h>

/* --- xorshift128+ style PRNG for PAD_RANDOM (both ends use same seed stream order) */

static uint64_t s_rng[2];

void shaper_seed_rng(uint64_t seed)
{
    uint64_t x = seed ^ 0x9E3779B97F4A7C15ULL;

    if (x == 0)
        x = 1;
    s_rng[0] = x;
    s_rng[1] = x ^ 0xBF58476D1CE4E5B9ULL;
}

static uint64_t rng_u64(void)
{
    uint64_t s1 = s_rng[0];
    const uint64_t s0 = s_rng[1];

    s_rng[0] = s0;
    s1 ^= s1 << 23;
    s_rng[1] = s1 ^ s0 ^ (s1 >> 18) ^ (s0 >> 5);
    return s_rng[1] + s0;
}

int shaper_wire_size(const profile_t *p)
{
    return 4 + (int)p->packet_size;   /* max wire bytes (header + body cap) */
}

int shaper_recv_datagram_ok(const profile_t *p, const uint8_t *w, int n)
{
    uint16_t rlen_be;
    uint16_t real_len;

    if (n < 4)
        return 0;

    memcpy(&rlen_be, w + 2, 2);
    real_len = ntohs(rlen_be);
    if (real_len > p->packet_size)
        return 0;

    if (p->pad_mode == PAD_FIXED || p->pad_mode == PAD_SEQUENCE)
        return n == 4 + (int)p->packet_size;

    if (p->pad_mode == PAD_RANDOM) {
        if (n < 4 + (int)real_len)
            return 0;
        if (n > 4 + (int)p->packet_size)
            return 0;
        return 1;
    }
    return 0;
}

int shaper_wrap(const profile_t *p, uint16_t seq,
                const uint8_t *in, uint16_t in_len,
                uint8_t *out)
{
    uint16_t seq_be  = htons(seq);
    uint16_t rlen_be = htons(in_len);

    if (in_len > p->packet_size) {
        obf_log_warn("shaper_wrap: packet too large (%u > %u)",
                     (unsigned)in_len, (unsigned)p->packet_size);
        return -1;
    }

    memcpy(out,     &seq_be,  2);
    memcpy(out + 2, &rlen_be, 2);
    memcpy(out + 4, in, in_len);

    if (p->pad_mode == PAD_FIXED || p->pad_mode == PAD_SEQUENCE) {
        if (in_len < p->packet_size)
            memset(out + 4 + in_len, 0, (size_t)(p->packet_size - in_len));
        return 4 + (int)p->packet_size;
    }

    if (p->pad_mode == PAD_RANDOM) {
        uint64_t span  = (uint64_t)p->packet_size - (uint64_t)in_len + 1u;
        uint64_t extra = rng_u64() % span;
        size_t   body  = (size_t)in_len + (size_t)extra;

        if (body > (size_t)p->packet_size)
            return -1;
        if (body > (size_t)in_len)
            memset(out + 4 + in_len, 0, body - (size_t)in_len);
        return 4 + (int)body;
    }

    obf_log_warn("shaper_wrap: unknown pad_mode %d", (int)p->pad_mode);
    return -1;
}

int shaper_unwrap(const profile_t *p,
                  const uint8_t *in, int in_len,
                  uint8_t *out, uint16_t *seq_out)
{
    uint16_t seq_be, rlen_be;
    uint16_t seq, real_len;
    int      body;

    if (in_len < 4) {
        obf_log_warn("shaper_unwrap: datagram too short (%d)", in_len);
        return -1;
    }

    memcpy(&seq_be,  in,     2);
    memcpy(&rlen_be, in + 2, 2);

    seq      = ntohs(seq_be);
    real_len = ntohs(rlen_be);

    if (real_len > p->packet_size) {
        obf_log_warn("shaper_unwrap: real_len %u > packet_size %u",
                     (unsigned)real_len, (unsigned)p->packet_size);
        return -1;
    }

    body = in_len - 4;

    if (p->pad_mode == PAD_FIXED || p->pad_mode == PAD_SEQUENCE) {
        if (in_len != 4 + (int)p->packet_size) {
            obf_log_warn("shaper_unwrap: bad wire size %d (expected %d)",
                         in_len, 4 + (int)p->packet_size);
            return -1;
        }
    } else if (p->pad_mode == PAD_RANDOM) {
        if (body < (int)real_len || body > (int)p->packet_size) {
            obf_log_warn("shaper_unwrap: bad random wire body %d for real_len %u "
                         "(allowed %d..%d)",
                         body, (unsigned)real_len, (int)real_len, (int)p->packet_size);
            return -1;
        }
    } else {
        obf_log_warn("shaper_unwrap: unknown pad_mode %d", (int)p->pad_mode);
        return -1;
    }

    if (seq_out)
        *seq_out = seq;

    memcpy(out, in + 4, real_len);
    return (int)real_len;
}
