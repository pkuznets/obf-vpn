#pragma once

#include "profile.h"

#define SETUP_MAX_BYPASS_IPV4 32
#define SETUP_MAX_DYN_ROUTES  32

/*
 * State saved during client setup — needed to undo routing changes on exit.
 */
typedef struct {
    char orig_gw[64];               /* original default gateway IP        */
    char orig_gw_dev[32];           /* original gateway device (Linux)    */
    char tun_if[32];                /* TUN interface name                  */
    int  full_tunnel;               /* 1 if 0/1 + 128/1 routes were added */
    char added_routes[PROFILE_MAX_ROUTES][48]; /* split-tunnel routes     */
    int  added_count;
    /* Routes pushed at runtime (control PDUs); not from profile.json      */
    char dyn_routes[SETUP_MAX_DYN_ROUTES][48];
    int  dyn_count;
    /* /32 routes via physical gw: direct_hosts + server (for cleanup)   */
    char bypass_ipv4[SETUP_MAX_BYPASS_IPV4][16];
    int  bypass_count;

    int ipv6_os_lock; /* 1 if disable_ipv6 was applied (must undo on cleanup) */
#if defined(__linux__)
    int v6_all_prev;  /* -1 if unread */
    int v6_def_prev;
#elif defined(__APPLE__)
    char v6_service[128]; /* network service name for networksetup */
#endif
} setup_state_t;

/*
 * CLIENT: read profile.routes, detect current gateway, install routes.
 * peer_ip — the TUN peer address (used as next-hop for split routes).
 * Fills *state for later cleanup.
 * Returns 0 on success, -1 on error (non-fatal: tunnel still works).
 */
int setup_client(const profile_t *p, const char *tun_if,
                 const char *peer_ip, setup_state_t *state);

/* Undo everything setup_client did. Safe to call even after partial setup. */
void setup_cleanup_client(setup_state_t *state);

/*
 * Client: if default gateway / uplink device changed, or full-tunnel next-hop
 * for 8.8.8.8 is no longer peer_ip (routes dropped after Wi‑Fi roam, etc.),
 * strip and re-install bypass + profile routes. Safe to call periodically.
 * Returns 0 if refreshed or nothing needed, -1 if no default route (offline).
 */
int setup_client_refresh_network(const profile_t *p, const char *tun_if,
                                 const char *peer_ip, setup_state_t *state);

/*
 * CLIENT: dynamic split-tunnel routes (from server control packets).
 * Returns 0 on success, -1 on error / table full / duplicate.
 */
int setup_client_dyn_route_add(const profile_t *p, const char *tun_if,
                               const char *peer_ip, setup_state_t *st,
                               const char *cidr);
int setup_client_dyn_route_del(const profile_t *p, const char *tun_if,
                               const char *peer_ip, setup_state_t *st,
                               const char *cidr);
void setup_client_dyn_routes_flush(const profile_t *p, const char *tun_if,
                                   const char *peer_ip, setup_state_t *st);
void setup_client_dyn_reapply(const profile_t *p, const char *tun_if,
                              const char *peer_ip, setup_state_t *st);

/*
 * SERVER (Linux only): enable IP forwarding + iptables MASQUERADE.
 * tun_if — name of the TUN interface (e.g. "tun0") used to exclude it
 *           from POSTROUTING so outbound traffic gets NAT'd correctly.
 * Returns 0 on success, -1 on error.
 */
int setup_server(const char *tun_if);

/* Undo server setup (remove iptables rule, leave ip_forward as-is). */
void setup_cleanup_server(const char *tun_if);
