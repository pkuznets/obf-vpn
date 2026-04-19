#include "profile.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ------------------------------------------------------------------ helpers */

static const char *skip_ws(const char *p)
{
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
        p++;
    return p;
}

/*
 * Find "key" in a flat JSON object.
 * Returns pointer to the value (first non-ws char after ':'), or NULL.
 */
static const char *json_find_key(const char *json, const char *key)
{
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);

    const char *p = json;
    while ((p = strstr(p, needle)) != NULL) {
        p += strlen(needle);
        p = skip_ws(p);
        if (*p == ':') {
            p++;
            return skip_ws(p);
        }
    }
    return NULL;
}

static int json_read_string(const char *json, const char *key,
                            char *out, int maxlen)
{
    const char *p = json_find_key(json, key);
    if (!p || *p != '"') return -1;
    p++;
    int i = 0;
    while (*p && *p != '"' && i < maxlen - 1)
        out[i++] = *p++;
    out[i] = '\0';
    return (*p == '"') ? 0 : -1;
}

static int json_read_int(const char *json, const char *key, int *out)
{
    const char *p = json_find_key(json, key);
    if (!p || !isdigit((unsigned char)*p)) return -1;
    *out = atoi(p);
    return 0;
}

static int json_read_int_opt(const char *json, const char *key, int def)
{
    const char *p = json_find_key(json, key);
    if (!p)
        return def;
    p = skip_ws(p);
    if (!isdigit((unsigned char)*p) && *p != '-')
        return def;
    return atoi(p);
}

static void json_read_string_opt(const char *json, const char *key,
                                 char *out, int maxlen)
{
    if (json_read_string(json, key, out, maxlen) < 0)
        out[0] = '\0';
}

/* Optional boolean; missing key → *out = 0 */
static void json_read_bool_opt(const char *json, const char *key, int *out)
{
    const char *p = json_find_key(json, key);
    if (!p) {
        *out = 0;
        return;
    }
    p = skip_ws(p);
    if (strncmp(p, "true", 4) == 0) {
        *out = 1;
        return;
    }
    *out = 0;
}

/*
 * Parse a JSON string array: ["a", "b", "c"]
 * Returns number of strings parsed.
 */
static int json_read_string_array(const char *json, const char *key,
                                  char (*arr)[48], int max_count)
{
    const char *p = json_find_key(json, key);
    if (!p || *p != '[') return 0;
    p++;

    int count = 0;
    while (*p && *p != ']' && count < max_count) {
        p = skip_ws(p);
        if (*p == '"') {
            p++;
            int i = 0;
            while (*p && *p != '"' && i < 47)
                arr[count][i++] = *p++;
            arr[count][i] = '\0';
            if (*p == '"') p++;
            count++;
        } else if (*p == ',') {
            p++;
        } else {
            break;
        }
    }
    return count;
}

/* Same as json_read_string_array but wider entries (hostnames / FQDN). */
static int json_read_string_array_wide(const char *json, const char *key,
                                       char (*arr)[128], int max_count)
{
    const char *p = json_find_key(json, key);
    if (!p || *p != '[') return 0;
    p++;

    int count = 0;
    while (*p && *p != ']' && count < max_count) {
        p = skip_ws(p);
        if (*p == '"') {
            p++;
            int i = 0;
            while (*p && *p != '"' && i < 127)
                arr[count][i++] = *p++;
            arr[count][i] = '\0';
            if (*p == '"') p++;
            count++;
        } else if (*p == ',') {
            p++;
        } else {
            break;
        }
    }
    return count;
}

/* ------------------------------------------------------------------ public */

int profile_parse_json(const char *buf, profile_t *out)
{
    memset(out, 0, sizeof(*out));

    if (json_read_string(buf, "mode", out->mode, sizeof(out->mode)) < 0
        || out->mode[0] == '\0') {
        fprintf(stderr, "profile: missing 'mode' (use \"client\" or \"server\")\n");
        return -1;
    }
    if (strcmp(out->mode, "client") != 0 && strcmp(out->mode, "server") != 0) {
        fprintf(stderr, "profile: invalid mode '%s' (need client|server)\n",
                out->mode);
        return -1;
    }

    {
        int is_client = (strcmp(out->mode, "client") == 0);

        if (is_client) {
            json_read_string_opt(buf, "local_ip", out->local_ip,
                                 sizeof(out->local_ip));
            json_read_string_opt(buf, "peer_ip", out->peer_ip,
                                 sizeof(out->peer_ip));
            if (out->local_ip[0] == '\0')
                snprintf(out->local_ip, sizeof(out->local_ip), "0.0.0.0");
            if (out->peer_ip[0] == '\0')
                snprintf(out->peer_ip, sizeof(out->peer_ip), "0.0.0.0");
        } else {
            if (json_read_string(buf, "local_ip", out->local_ip,
                                 sizeof(out->local_ip))
                    < 0
                || out->local_ip[0] == '\0') {
                fprintf(stderr, "profile: missing or empty 'local_ip'\n");
                return -1;
            }
            if (json_read_string(buf, "peer_ip", out->peer_ip,
                                 sizeof(out->peer_ip))
                    < 0
                || out->peer_ip[0] == '\0') {
                fprintf(stderr, "profile: missing or empty 'peer_ip'\n");
                return -1;
            }
        }
    }

    json_read_string_opt(buf, "server", out->server, sizeof(out->server));

    int v = 0;

    if (json_read_int(buf, "port", &v) < 0 || v <= 0 || v > 65535) {
        fprintf(stderr, "profile: missing or invalid 'port'\n");
        return -1;
    }
    out->port = (uint16_t)v;

    {
        int is_server      = (strcmp(out->mode, "server") == 0);
        int strict_server_wire = 0;

        json_read_bool_opt(buf, "strict_client_wire_shape", &strict_server_wire);

        if (is_server && !strict_server_wire) {
            /* Negotiate: wire shape from each client's HELLO (single session / process). */
            out->packet_size = 0;
            out->pad_mode    = PAD_FIXED;
            if (json_find_key(buf, "packet_size") != NULL) {
                int rps = json_read_int(buf, "packet_size", &v);
                if (rps >= 0 && v != 0) {
                    fprintf(stderr,
                            "profile: server uses wire shape from client HELLO "
                            "(ignoring packet_size=%d). For locked JSON shape set "
                            "\"strict_client_wire_shape\": true.\n",
                            v);
                }
            }
        } else if (is_server && strict_server_wire) {
            int r = json_read_int(buf, "packet_size", &v);
            if (r < 0 || v <= 4 || v > 65531) {
                fprintf(stderr,
                        "profile: strict_client_wire_shape requires numeric "
                        "\"packet_size\" in (4, 65531]\n");
                return -1;
            }
            out->packet_size = (uint16_t)v;
            {
                char padstr[32];

                json_read_string_opt(buf, "pad_mode", padstr, sizeof(padstr));
                if (!padstr[0])
                    strcpy(padstr, "fixed");

                if (strcmp(padstr, "fixed") == 0)
                    out->pad_mode = PAD_FIXED;
                else if (strcmp(padstr, "random") == 0)
                    out->pad_mode = PAD_RANDOM;
                else if (strcmp(padstr, "sequence") == 0)
                    out->pad_mode = PAD_SEQUENCE;
                else {
                    fprintf(stderr, "profile: unknown pad_mode '%s'\n", padstr);
                    return -1;
                }
            }
        } else {
            int r = json_read_int(buf, "packet_size", &v);

            if (r < 0)
                v = OBF_PROFILE_DEFAULT_CLIENT_PACKET_PROPOSAL;

            if (!is_server && v == 0)
                v = OBF_PROFILE_DEFAULT_CLIENT_PACKET_PROPOSAL;
            if (v <= 4 || v > 65531) {
                fprintf(stderr, "profile: invalid 'packet_size'\n");
                return -1;
            }
            out->packet_size = (uint16_t)v;

            {
                char padstr[32];

                json_read_string_opt(buf, "pad_mode", padstr, sizeof(padstr));
                if (!padstr[0])
                    strcpy(padstr, "fixed");

                if (strcmp(padstr, "fixed") == 0)
                    out->pad_mode = PAD_FIXED;
                else if (strcmp(padstr, "random") == 0)
                    out->pad_mode = PAD_RANDOM;
                else if (strcmp(padstr, "sequence") == 0)
                    out->pad_mode = PAD_SEQUENCE;
                else {
                    fprintf(stderr, "profile: unknown pad_mode '%s'\n", padstr);
                    return -1;
                }
            }
        }
    }

    out->routes_count = json_read_string_array(buf, "routes",
                                               out->routes,
                                               PROFILE_MAX_ROUTES);

    out->direct_count = json_read_string_array_wide(buf, "direct_hosts",
                                                    out->direct_hosts,
                                                    PROFILE_MAX_DIRECT_HOSTS);

    {
        int v6 = 0;
        json_read_bool_opt(buf, "disable_ipv6", &v6);
        out->disable_ipv6 = v6 ? 1 : 0;
    }

    json_read_string_opt(buf, "control_key", out->control_key,
                         sizeof(out->control_key));
    json_read_string_opt(buf, "control_fifo", out->control_fifo,
                         sizeof(out->control_fifo));

    out->stats_interval_sec       = json_read_int_opt(buf, "stats_interval_sec", 0);
    out->net_refresh_interval_sec = json_read_int_opt(buf, "net_refresh_interval_sec",
                                                       0);
    out->hist_interval_sec        = json_read_int_opt(buf, "hist_interval_sec", 0);

    return 0;
}

int profile_load(const char *path, profile_t *out)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        return -1;
    }

    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);

    if (sz <= 0 || sz > 4096) {
        fprintf(stderr, "profile: file too large or empty\n");
        fclose(f);
        return -1;
    }

    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }

    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f);
        free(buf);
        return -1;
    }
    buf[sz] = '\0';
    fclose(f);

    {
        int r = profile_parse_json(buf, out);

        free(buf);
        return r;
    }
}

int profile_init_server_cli(profile_t *out, uint16_t listen_port,
                            const char *subnet_cidr, const char *control_fifo_opt)
{
    unsigned a, b, c, d, prefix;

    if (!subnet_cidr || !subnet_cidr[0]) {
        fprintf(stderr, "profile: --subnet is required for --server\n");
        return -1;
    }
    if (sscanf(subnet_cidr, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &prefix) != 5) {
        fprintf(stderr,
                "profile: bad --subnet %s (need IPv4 CIDR, e.g. 10.8.0.0/24)\n",
                subnet_cidr);
        return -1;
    }
    if (a > 255u || b > 255u || c > 255u || d > 255u) {
        fprintf(stderr, "profile: invalid IPv4 in --subnet\n");
        return -1;
    }
    if (prefix > 30u || prefix < 8u) {
        fprintf(stderr,
                "profile: --subnet prefix must be between 8 and 30 "
                "(need at least two host addresses: .+1 and .+2)\n");
        return -1;
    }
    if (listen_port == 0) {
        fprintf(stderr, "profile: invalid UDP listen port\n");
        return -1;
    }

    {
        uint32_t ip      = (a << 24) | (b << 16) | (c << 8) | d;
        uint32_t mask    = 0xFFFFFFFFu << (32u - prefix);
        uint32_t network = ip & mask;
        uint32_t bcast   = network | ~mask;
        uint32_t local_h = network + 1u;
        uint32_t peer_h  = network + 2u;

        if (peer_h >= bcast) {
            fprintf(stderr,
                    "profile: subnet %s too small for TUN pair (need network+1 and "
                    "network+2 before broadcast)\n",
                    subnet_cidr);
            return -1;
        }

        memset(out, 0, sizeof(*out));
        snprintf(out->mode, sizeof(out->mode), "server");

        snprintf(out->local_ip, sizeof(out->local_ip), "%u.%u.%u.%u",
                 (unsigned)((local_h >> 24) & 255u),
                 (unsigned)((local_h >> 16) & 255u),
                 (unsigned)((local_h >> 8) & 255u), (unsigned)(local_h & 255u));
        snprintf(out->peer_ip, sizeof(out->peer_ip), "%u.%u.%u.%u",
                 (unsigned)((peer_h >> 24) & 255u),
                 (unsigned)((peer_h >> 16) & 255u),
                 (unsigned)((peer_h >> 8) & 255u), (unsigned)(peer_h & 255u));

        out->tun_prefix_len  = (int)prefix;
        out->srv_net_host    = network;
        out->srv_mask_host   = mask;
        out->srv_bcast_host  = bcast;
        out->srv_local_host  = local_h;
        out->srv_pool_next   = network + 3u;
        if (out->srv_pool_next >= bcast)
            out->srv_pool_next = peer_h;

        out->port         = listen_port;
        out->packet_size  = 0;
        out->pad_mode       = PAD_FIXED;
        out->routes_count   = 0;
        out->direct_count   = 0;
        out->disable_ipv6   = 0;
        out->stats_interval_sec       = 5;
        out->net_refresh_interval_sec = 60;
        out->hist_interval_sec        = 0;

        if (control_fifo_opt && control_fifo_opt[0]) {
            int n = snprintf(out->control_fifo, sizeof(out->control_fifo), "%s",
                             control_fifo_opt);
            if (n < 0 || (size_t)n >= sizeof(out->control_fifo)) {
                fprintf(stderr, "profile: --fifo path too long\n");
                return -1;
            }
        }
    }

    return 0;
}
