#include "obf_ctrl.h"
#include "log.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int streqi(const char *a, const char *b)
{
    for (; *a && *b; a++, b++) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
    }
    return *a == *b;
}

static void u64_put_be(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (56 - i * 8));
}

static uint64_t u64_get_be(const uint8_t *p)
{
    uint64_t v = 0;
    int      i;

    for (i = 0; i < 8; i++)
        v = (v << 8) | (uint64_t)p[i];
    return v;
}

static uint64_t ctrl_auth_tag(const char *key, uint8_t op,
                              const uint8_t *pld, uint16_t plen)
{
    uint64_t               h = 14695981039346656037ULL;
    const unsigned char   *k = (const unsigned char *)key;
    uint16_t               i;

    if (key)
        while (*k) {
            h ^= (uint64_t)*k++;
            h *= 1099511628211ULL;
        }
    h ^= (uint64_t)op;
    h *= 1099511628211ULL;
    h ^= (uint64_t)plen;
    h *= 1099511628211ULL;
    for (i = 0; i < plen; i++) {
        h ^= (uint64_t)pld[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int ctrl_cidr_ok(const char *s)
{
    char           buf[48];
    char          *slash;
    int            mask;
    struct in_addr a;

    if (!s || !s[0])
        return 0;
    if (strlen(s) >= sizeof(buf))
        return 0;
    snprintf(buf, sizeof(buf), "%s", s);
    slash = strchr(buf, '/');
    if (!slash || slash == buf)
        return 0;
    *slash = '\0';
    if (inet_pton(AF_INET, buf, &a) != 1)
        return 0;
    mask = atoi(slash + 1);
    if (mask < 0 || mask > 32)
        return 0;
    return 1;
}

int obf_ctrl_pack(const profile_t *p, uint8_t op,
                  const uint8_t *payload, uint16_t payload_len,
                  uint8_t *out, size_t out_max, size_t *out_len)
{
    uint32_t mag = htonl(OBF_CTRL_MAGIC_BE);
    uint16_t plbe;
    uint64_t tag;
    size_t   total;

    if (!out || !out_len || !p)
        return -1;
    if ((size_t)payload_len + OBF_CTRL_HDR > (size_t)p->packet_size
        || (size_t)payload_len + OBF_CTRL_HDR > out_max)
        return -1;

    total = OBF_CTRL_HDR + (size_t)payload_len;
    memcpy(out, &mag, 4);
    out[4] = OBF_CTRL_VER;
    out[5] = op;
    plbe = htons(payload_len);
    memcpy(out + 6, &plbe, 2);
    if (p->control_key[0])
        tag = ctrl_auth_tag(p->control_key, op, payload, payload_len);
    else
        tag = 0;
    u64_put_be(out + 8, tag);
    if (payload_len && payload)
        memcpy(out + OBF_CTRL_HDR, payload, payload_len);
    *out_len = total;
    return 0;
}

static int ctrl_unpack(const uint8_t *in, int in_len, const profile_t *p,
                       uint8_t *op_out, const uint8_t **pld_out,
                       uint16_t *plen_out)
{
    uint32_t mag;
    uint16_t plbe;
    uint64_t tag_w, tag_e;
    uint8_t  op;
    uint16_t plen;

    if (in_len < OBF_CTRL_HDR || !op_out || !pld_out || !plen_out)
        return -1;

    memcpy(&mag, in, 4);
    if (ntohl(mag) != OBF_CTRL_MAGIC_BE)
        return -1;
    if (in[4] != OBF_CTRL_VER)
        return -1;
    op = in[5];
    memcpy(&plbe, in + 6, 2);
    plen = ntohs(plbe);
    if (plen > (uint16_t)(in_len - OBF_CTRL_HDR))
        return -1;
    tag_w = u64_get_be(in + 8);
    if (p->control_key[0]) {
        tag_e = ctrl_auth_tag(p->control_key, op, in + OBF_CTRL_HDR, plen);
        if (tag_e != tag_w)
            return -1;
    } else if (tag_w != 0)
        return -1;

    *op_out   = op;
    *plen_out = plen;
    *pld_out  = (plen > 0) ? in + OBF_CTRL_HDR : NULL;
    return 0;
}

int obf_ctrl_client_dispatch(const uint8_t *in, int in_len, const profile_t *p,
                             const char *tun_if, const char *peer_ip,
                             setup_state_t *st)
{
    uint8_t         op;
    const uint8_t *pld;
    uint16_t       plen;
    char           cidr[48];

    if (ctrl_unpack(in, in_len, p, &op, &pld, &plen) < 0)
        return 0;

    switch (op) {
    case OBF_CTRL_OP_ROUTE_FLUSH:
        setup_client_dyn_routes_flush(p, tun_if, peer_ip, st);
        obf_log_info("control: FLUSH dynamic routes");
        return 1;

    case OBF_CTRL_OP_ROUTE_ADD:
    case OBF_CTRL_OP_ROUTE_DEL:
        if (plen == 0 || plen >= sizeof(cidr)) {
            obf_log_warn("control: ADD/DEL missing or oversized payload");
            return 1;
        }
        memcpy(cidr, pld, plen);
        cidr[plen] = '\0';
        if (!ctrl_cidr_ok(cidr)) {
            obf_log_warn("control: bad CIDR in PDU");
            return 1;
        }
        if (op == OBF_CTRL_OP_ROUTE_ADD) {
            if (setup_client_dyn_route_add(p, tun_if, peer_ip, st, cidr) == 0)
                obf_log_info("control: ADD route %s", cidr);
            else
                obf_log_warn("control: ADD route %s failed", cidr);
        } else {
            if (setup_client_dyn_route_del(p, tun_if, peer_ip, st, cidr) == 0)
                obf_log_info("control: DEL route %s", cidr);
            else
                obf_log_warn("control: DEL route %s (not found or error)", cidr);
        }
        return 1;

    default:
        obf_log_warn("control: unknown opcode %u", (unsigned)op);
        return 1;
    }
}

static void trim_line(char *s)
{
    char *e;

    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        memmove(s, s + 1, strlen(s) + 1);
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r'
                     || e[-1] == '\n'))
        *--e = '\0';
}

int obf_ctrl_pack_from_line(const profile_t *p, const char *line_in,
                            uint8_t *out, size_t out_max)
{
    char        line[256];
    char       *sp, *cmd, *arg;
    size_t      out_len;
    const char *pay;
    uint16_t    plen;

    snprintf(line, sizeof(line), "%s", line_in);
    trim_line(line);
    if (line[0] == '\0' || line[0] == '#')
        return -1;

    cmd = line;
    sp  = strchr(line, ' ');
    if (sp) {
        *sp++ = '\0';
        arg = sp;
        trim_line(arg);
    } else {
        arg = "";
    }

    if (streqi(cmd, "flush")) {
        if (obf_ctrl_pack(p, OBF_CTRL_OP_ROUTE_FLUSH, NULL, 0, out, out_max,
                          &out_len)
            < 0)
            return -1;
        return (int)out_len;
    }

    if (streqi(cmd, "add") || streqi(cmd, "del")) {
        uint8_t op = streqi(cmd, "add") ? OBF_CTRL_OP_ROUTE_ADD
                                        : OBF_CTRL_OP_ROUTE_DEL;

        if (!ctrl_cidr_ok(arg)) {
            obf_log_warn("control: fifo line bad CIDR '%s'", arg);
            return -1;
        }
        pay = arg;
        plen = (uint16_t)strlen(arg);
        if (obf_ctrl_pack(p, op, (const uint8_t *)pay, plen, out, out_max,
                          &out_len)
            < 0)
            return -1;
        return (int)out_len;
    }

    obf_log_warn("control: fifo unknown command '%s'", cmd);
    return -1;
}
