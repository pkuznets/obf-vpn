#pragma once

#include <stdint.h>

#define PROFILE_MAX_ROUTES         16
#define PROFILE_MAX_DIRECT_HOSTS   16

typedef enum {
    PAD_FIXED = 0,   /* UDP len always 4 + packet_size */
    PAD_RANDOM,      /* UDP len uniform in [4+payload, 4+packet_size] per frame */
    PAD_SEQUENCE     /* same as FIXED until packet_sequence is implemented */
} pad_mode_t;

typedef struct {
    /*
     * All runtime options live in the profile JSON.
     * mode: "client" | "server"
     */
    char       mode[16];
    char       local_ip[64];
    char       peer_ip[64];

    char       server[64];
    uint16_t   port;
    uint16_t   packet_size;
    pad_mode_t pad_mode;

    /*
     * Routes to push through the tunnel on the client side.
     * Examples:
     *   "0.0.0.0/0"      — full tunnel (all IPv4 via peer)
     *   "10.0.0.0/8"     — split tunnel, only this subnet
     * If routes_count == 0 (key omitted or []), the client still installs a
     * default full-tunnel split (0.0.0.0/1 + 128.0.0.0/1) so traffic uses VPN.
     */
    char routes[PROFILE_MAX_ROUTES][48];
    int  routes_count;

    /*
     * Hostnames or IPv4 addresses that must keep using the physical default
     * gateway (not the tunnel). If an entry is "ru-1" and DNS fails, the client
     * uses the profile "server" field when it is an IPv4 literal (SSH Host).
     * The client always pins profile "server" after these entries.
     */
    char direct_hosts[PROFILE_MAX_DIRECT_HOSTS][128];
    int  direct_count;

    /*
     * Client only: while connected, turn off IPv6 at the OS level so traffic
     * cannot use v6 beside the IPv4-only TUN (reduces "IP leak" on dual-stack).
     * Linux: sysctl net.ipv6.conf.{all,default}.disable_ipv6=1 (restored on exit).
     * macOS: networksetup -setv6off for the network service of the default GW dev
     * (applied before split /1 routes; client may re-add /1 if a race drops them).
     */
    int disable_ipv6;

    /*
     * Optional signed control PDUs (server → client) for live routing.
     * control_key: if non-empty, each PDU must carry matching auth tag (FNV-based).
     * control_fifo: server only — text lines "ADD 10.0.0.0/8", "DEL …", "FLUSH"
     * are packed and sent to the connected client over the tunnel.
     */
    char control_key[128];
    char control_fifo[256];

    /* 0 = use built-in defaults in tunnel.c */
    int stats_interval_sec;
    int net_refresh_interval_sec;
    int hist_interval_sec;

    /*
     * Server (--subnet CLI): L3 TUN with tun_prefix_len>0 (ip addr …/prefix).
     * srv_* used for dynamic client tunnel IPs in HELLO/ACK tail (bytes 12–15).
     */
    int         tun_prefix_len;   /* 0 = legacy point-to-point with peer_ip */
    uint32_t    srv_net_host;     /* subnet base, host byte order */
    uint32_t    srv_mask_host;
    uint32_t    srv_bcast_host;
    uint32_t    srv_local_host;   /* server tunnel address (e.g. .1) */
    uint32_t    srv_pool_next;    /* next candidate for pool allocation */
} profile_t;

/*
 * Клиент: в JSON можно опустить "packet_size" или указать 0 — тогда в HELLO
 * уходит предложение OBF_PROFILE_DEFAULT_CLIENT_PACKET_PROPOSAL (до согласования).
 *
 * Сервер (по умолчанию): форма UDP-трафика (packet_size, pad_mode) всегда
 * согласуется из HELLO клиента на сессию (packet_size в профиле до HELLO = 0,
 * см. handshake_server_bootstrap_negotiate). Поля packet_size / pad_mode в JSON
 * сервера при этом игнорируются (удобно оставить «рекомендуемое» значение в файле).
 *
 * Жёсткий режим (редко): "strict_client_wire_shape": true и тогда в JSON нужны
 * положительный packet_size и pad_mode — HELLO каждого клиента должен совпасть.
 */
#define OBF_PROFILE_DEFAULT_CLIENT_PACKET_PROPOSAL 1200

/*
 * Parse profile JSON (flat object). Returns 0 on success, -1 on error.
 * Server: packet_size stays 0 until first HELLO adopts wire shape unless
 * strict_client_wire_shape is true (then JSON packet_size/pad_mode are enforced).
 */
int profile_parse_json(const char *json, profile_t *out);

/* Load file then profile_parse_json. */
int profile_load(const char *path, profile_t *out);

/*
 * Server without JSON: UDP listen_port, IPv4 subnet a.b.c.d/prefix (8..30).
 * TUN: local_ip = first host (network+1), peer_ip = network+2 (typical /24: .1 and .2).
 * packet_size=0 → wire shape from client HELLO. control_fifo optional (NULL = none).
 */
int profile_init_server_cli(profile_t *out, uint16_t listen_port,
                              const char *subnet_cidr, const char *control_fifo_opt);
