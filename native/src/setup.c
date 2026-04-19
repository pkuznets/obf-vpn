#include "setup.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netdb.h>
#include <sys/socket.h>
#include <stdint.h>

/* ============================================================= helpers ==== */

static void runcmd(const char *fmt, ...)
{
    char cmd[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    int rc = system(cmd);
    if (rc != 0)
        obf_log_warn("setup: command failed (rc=%d): %s", rc, cmd);
}

static int runcmd_ok(const char *fmt, ...)
{
    char cmd[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    return system(cmd) == 0 ? 0 : -1;
}

/* ---------------------------------------- client bypass (Linux + macOS) -- */

#define SETUP_RESOLVE_MAX 16

static int bypass_ip_seen(const setup_state_t *st, const char *ip)
{
    for (int i = 0; i < st->bypass_count; i++)
        if (strcmp(st->bypass_ipv4[i], ip) == 0)
            return 1;
    return 0;
}

/*
 * Install /32 via physical gateway. Returns 0 on success or if already present.
 * Does not record failed attempts (so cleanup won't delete missing routes).
 */
static int bypass_sys_install(setup_state_t *st, const char *ip)
{
    char cmd[512];

    /*
     * Hotspot / resolv.conf often lists the default gateway as nameserver.
     * route add -host GW GW is invalid on macOS ("Can't assign requested address").
     */
    if (strcmp(ip, st->orig_gw) == 0) {
        obf_log_info("setup: skip bypass %s (same as default gateway)", ip);
        return 0;
    }

    if (bypass_ip_seen(st, ip))
        return 0;
    if (st->bypass_count >= SETUP_MAX_BYPASS_IPV4) {
        obf_log_warn("setup: bypass list full, skipping %s", ip);
        return -1;
    }

#if defined(__linux__)
    snprintf(cmd, sizeof(cmd),
             "ip route add %s/32 via %s dev %s >/dev/null 2>&1",
             ip, st->orig_gw, st->orig_gw_dev);
#elif defined(__APPLE__)
    snprintf(cmd, sizeof(cmd),
             "route add -host %s %s >/dev/null 2>&1", ip, st->orig_gw);
#else
    return -1;
#endif

    if (system(cmd) != 0) {
        obf_log_warn("setup: bypass FAILED for %s/32 (check gateway or duplicate)",
                     ip);
        return -1;
    }

    snprintf(st->bypass_ipv4[st->bypass_count], sizeof(st->bypass_ipv4[0]),
             "%s", ip);
    st->bypass_count++;
    obf_log_info("setup: bypass %s/32 → gateway %s (not via tunnel)", ip,
                 st->orig_gw);
    return 0;
}

/* Keep DNS on the LAN / ISP path while full tunnel is active (IPv4 resolvers). */
static void bypass_resolv_dns(setup_state_t *st)
{
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f)
        return;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (strncmp(p, "nameserver", 10) != 0)
            continue;
        p += 10;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\n' || *p == '\0' || *p == '#')
            continue;

        char ipbuf[INET_ADDRSTRLEN];
        int i = 0;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '#' &&
               i < (int)sizeof(ipbuf) - 1)
            ipbuf[i++] = *p++;
        ipbuf[i] = '\0';

        struct in_addr a;
        if (inet_pton(AF_INET, ipbuf, &a) != 1)
            continue;
        uint32_t h = ntohl(a.s_addr);
        /* 127.0.0.0/8 — leave to kernel loopback routes */
        if ((h & 0xff000000u) == 0x7f000000u)
            continue;

        (void)bypass_sys_install(st, ipbuf);
    }
    fclose(f);
}

/*
 * Resolve spec as IPv4 literal or hostname; write up to max_out distinct
 * dotted-quad strings into out[][INET_ADDRSTRLEN].
 */
static int collect_ipv4_addrs(const char *spec,
                                char (*out)[INET_ADDRSTRLEN], int max_out,
                                int *n_out)
{
    struct in_addr bin;

    *n_out = 0;
    if (inet_pton(AF_INET, spec, &bin) == 1) {
        if (!inet_ntop(AF_INET, &bin, out[0], (socklen_t)INET_ADDRSTRLEN))
            return -1;
        *n_out = 1;
        return 0;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    int gai = getaddrinfo(spec, NULL, &hints, &res);
    if (gai != 0) {
        obf_log_warn("setup: cannot resolve '%s': %s", spec, gai_strerror(gai));
        return -1;
    }

    for (struct addrinfo *ai = res; ai && *n_out < max_out; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET)
            continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
        char tmp[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &sin->sin_addr, tmp, (socklen_t)sizeof(tmp)))
            continue;
        int dup = 0;
        for (int j = 0; j < *n_out; j++) {
            if (strcmp(out[j], tmp) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup)
            continue;
        snprintf(out[*n_out], (size_t)INET_ADDRSTRLEN, "%s", tmp);
        (*n_out)++;
    }
    freeaddrinfo(res);

    if (*n_out == 0) {
        obf_log_warn("setup: no IPv4 for '%s'", spec);
        return -1;
    }
    return 0;
}

/*
 * Returns 0 if OK to enable full-tunnel 0/1 routes.
 * Returns -1 if profile has a server but we could not install any /32 bypass
 * to it (would black-hole VPN traffic — caller must skip 0/1).
 */
static int setup_apply_bypass_routes(const profile_t *p, setup_state_t *st)
{
    char   batch[SETUP_RESOLVE_MAX][INET_ADDRSTRLEN];
    int    n;
    int    j;

    for (int i = 0; i < p->direct_count; i++) {
        if (collect_ipv4_addrs(p->direct_hosts[i], batch, SETUP_RESOLVE_MAX, &n) < 0) {
            /*
             * Hostname not resolvable via DNS (e.g. an SSH config alias).
             * If the profile "server" is an IPv4 literal that matches this
             * host conceptually, use it for the bypass route.  We detect
             * this by checking whether "server" itself resolves to an IPv4:
             * if it does, that address covers the VPN endpoint and any alias
             * pointing to the same machine should get the same treatment.
             */
            if (p->server[0]) {
                struct in_addr srv;
                if (inet_pton(AF_INET, p->server, &srv) == 1) {
                    char ipb[INET_ADDRSTRLEN];
                    if (inet_ntop(AF_INET, &srv, ipb, sizeof(ipb))) {
                        obf_log_info("setup: direct_hosts \"%s\" not in DNS — "
                                     "using profile \"server\" IPv4 %s for bypass",
                                     p->direct_hosts[i], ipb);
                        (void)bypass_sys_install(st, ipb);
                    }
                } else {
                    obf_log_warn("setup: direct_hosts \"%s\" not in DNS and "
                                 "\"server\" is not an IPv4 literal — add it to "
                                 "/etc/hosts or use an IP in \"server\"",
                                 p->direct_hosts[i]);
                }
            }
            continue;
        }
        for (j = 0; j < n; j++)
            (void)bypass_sys_install(st, batch[j]);
    }

    if (p->server[0]) {
        if (collect_ipv4_addrs(p->server, batch, SETUP_RESOLVE_MAX, &n) < 0) {
            obf_log_warn("setup: cannot resolve VPN server '%s'", p->server);
            return -1;
        }
        int any = 0;
        for (j = 0; j < n; j++) {
            if (bypass_sys_install(st, batch[j]) == 0)
                any = 1;
        }
        if (!any) {
            obf_log_warn("setup: failed to add bypass route(s) to VPN server");
            return -1;
        }
    }

    bypass_resolv_dns(st);
    return 0;
}

#if defined(__APPLE__)
static int macos_networkservice_for_dev(const char *dev, char *svc, size_t svclen)
{
    FILE *f = popen("networksetup -listallhardwareports 2>/dev/null", "r");
    if (!f)
        return -1;

    char line[512];
    char last_port[128] = "";

    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Hardware Port:", 14) == 0) {
            char *p = line + 14;
            while (*p == ' ' || *p == '\t')
                p++;
            size_t i = 0;
            while (*p && *p != '\n' && *p != '\r' && i < sizeof(last_port) - 1)
                last_port[i++] = *p++;
            last_port[i] = '\0';
        } else if (strncmp(line, "Device:", 7) == 0) {
            char *p = line + 7;
            while (*p == ' ' || *p == '\t')
                p++;
            char dname[32];
            size_t i = 0;
            while (*p && *p != ' ' && *p != '\n' && *p != '\r' &&
                   i < sizeof(dname) - 1)
                dname[i++] = *p++;
            dname[i] = '\0';
            if (strcmp(dname, dev) == 0 && last_port[0] != '\0') {
                snprintf(svc, svclen, "%s", last_port);
                pclose(f);
                return 0;
            }
        }
    }
    pclose(f);
    return -1;
}
#endif

#if defined(__linux__)
static int read_proc_int1(const char *path)
{
    FILE *fp = fopen(path, "r");
    int v;

    if (!fp)
        return -1;
    if (fscanf(fp, "%d", &v) != 1) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return v;
}
#endif

/*
 * Must run before installing default-via-TUN routes: on macOS,
 * networksetup -setv6off can reconfigure the interface and drop routes
 * added earlier in the same setup.
 */
static void setup_client_disable_ipv6_if_requested(const profile_t *p,
                                                   setup_state_t *st)
{
    if (!p->disable_ipv6 || !st->orig_gw[0])
        return;
    if (st->ipv6_os_lock)
        return;

#if defined(__linux__)
    int all_prev = read_proc_int1("/proc/sys/net/ipv6/conf/all/disable_ipv6");
    int def_prev = read_proc_int1("/proc/sys/net/ipv6/conf/default/disable_ipv6");

    if (all_prev < 0 && def_prev < 0) {
        obf_log_info("setup: disable_ipv6 — no IPv6 sysctl, skip");
        return;
    }
    st->v6_all_prev  = all_prev;
    st->v6_def_prev  = def_prev;
    if (all_prev >= 0)
        (void)runcmd_ok("sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null");
    if (def_prev >= 0)
        (void)runcmd_ok("sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null");
    st->ipv6_os_lock = 1;
    obf_log_info("setup: disable_ipv6 — Linux IPv6 off (sysctl), restore on exit");
#elif defined(__APPLE__)
    char svc[sizeof(st->v6_service)];

    if (macos_networkservice_for_dev(st->orig_gw_dev, svc, sizeof(svc)) < 0) {
        obf_log_warn("setup: disable_ipv6 — no network service for dev %s",
                     st->orig_gw_dev);
        return;
    }
    if (strchr(svc, '"') != NULL) {
        obf_log_warn("setup: disable_ipv6 — service name contains '\"', skip");
        return;
    }
    {
        char cmd[384];

        snprintf(cmd, sizeof(cmd),
                 "networksetup -setv6off \"%s\" >/dev/null 2>&1", svc);
        if (system(cmd) != 0) {
            obf_log_warn("setup: disable_ipv6 — networksetup failed (%s)", svc);
            return;
        }
    }
    snprintf(st->v6_service, sizeof(st->v6_service), "%s", svc);
    st->ipv6_os_lock = 1;
    obf_log_info("setup: disable_ipv6 — IPv6 off for \"%s\", restore on exit", svc);
#endif
}

static void setup_cleanup_ipv6(setup_state_t *st)
{
#if defined(__linux__)
    if (!st->ipv6_os_lock)
        return;
    if (st->v6_all_prev >= 0)
        runcmd("sysctl -w net.ipv6.conf.all.disable_ipv6=%d >/dev/null 2>&1",
               st->v6_all_prev);
    if (st->v6_def_prev >= 0)
        runcmd("sysctl -w net.ipv6.conf.default.disable_ipv6=%d >/dev/null 2>&1",
               st->v6_def_prev);
    obf_log_info("setup: disable_ipv6 — Linux sysctl restored");
    st->ipv6_os_lock = 0;
#elif defined(__APPLE__)
    if (!st->ipv6_os_lock || st->v6_service[0] == '\0')
        return;
    if (strchr(st->v6_service, '"') != NULL) {
        st->ipv6_os_lock = 0;
        st->v6_service[0] = '\0';
        return;
    }
    runcmd("networksetup -setv6automatic \"%s\" >/dev/null 2>&1", st->v6_service);
    obf_log_info("setup: disable_ipv6 — macOS \"%s\" → automatic IPv6",
                 st->v6_service);
    st->ipv6_os_lock = 0;
    st->v6_service[0] = '\0';
#endif
}

/* ============================================================= Linux ====== */
#ifdef __linux__

static int detect_gateway(char *gw, int gw_len, char *dev, int dev_len)
{
    /* "ip route show default" →  "default via 192.168.1.1 dev eth0 ..." */
    FILE *f = popen("ip route show default 2>/dev/null", "r");
    if (!f) return -1;

    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f) && !found) {
        char *via = strstr(line, "via ");
        char *dev_tok = strstr(line, "dev ");
        if (!via) continue;

        char *p = via + 4;
        int i = 0;
        while (*p && *p != ' ' && i < gw_len - 1) gw[i++] = *p++;
        gw[i] = '\0';

        if (dev_tok) {
            p = dev_tok + 4;
            i = 0;
            while (*p && *p != ' ' && *p != '\n' && i < dev_len - 1)
                dev[i++] = *p++;
            dev[i] = '\0';
        }
        found = 1;
    }
    pclose(f);
    return found ? 0 : -1;
}

static void linux_client_strip_kernel_routes(setup_state_t *s, int clear_dyn_list)
{
    int i;

    if (s->full_tunnel) {
        runcmd("ip route del 0.0.0.0/1   2>/dev/null");
        runcmd("ip route del 128.0.0.0/1 2>/dev/null");
    }
    for (i = 0; i < s->bypass_count; i++)
        runcmd("ip route del %s/32 2>/dev/null", s->bypass_ipv4[i]);
    for (i = 0; i < s->added_count; i++)
        runcmd("ip route del %s 2>/dev/null", s->added_routes[i]);
    for (i = 0; i < s->dyn_count; i++)
        runcmd("ip route del %s 2>/dev/null", s->dyn_routes[i]);
    s->full_tunnel  = 0;
    s->added_count  = 0;
    s->bypass_count = 0;
    if (clear_dyn_list)
        s->dyn_count = 0;
}

static int linux_route_to_peer_ok(const char *peer_ip)
{
    char pat[96];

    if (!peer_ip || !peer_ip[0])
        return 0;

    FILE *f = popen("ip route get 8.8.8.8 2>/dev/null", "r");
    char line[512];

    if (!f)
        return 0;
    if (!fgets(line, sizeof(line), f)) {
        pclose(f);
        return 0;
    }
    pclose(f);

    snprintf(pat, sizeof(pat), "via %s ", peer_ip);
    return strstr(line, pat) != NULL;
}

static int linux_client_install_after_bypass(const profile_t *p,
                                             const char *tun_if,
                                             const char *peer_ip,
                                             setup_state_t *state,
                                             int bypass_rc)
{
    if (p->routes_count == 0) {
        if (bypass_rc < 0) {
            obf_log_warn("setup: not installing full-tunnel 0/1 routes — "
                         "VPN server must be reachable via the physical gateway");
            return 0;
        }
        obf_log_info("setup: no routes in profile — default all IPv4 via tunnel");
        runcmd("ip route add 0.0.0.0/1   via %s dev %s 2>/dev/null",
               peer_ip, tun_if);
        runcmd("ip route add 128.0.0.0/1 via %s dev %s 2>/dev/null",
               peer_ip, tun_if);
        state->full_tunnel = 1;
        return 0;
    }

    for (int i = 0; i < p->routes_count; i++) {
        const char *cidr = p->routes[i];

        if (strcmp(cidr, "0.0.0.0/0") == 0) {
            if (bypass_rc < 0) {
                obf_log_warn("setup: skip 0.0.0.0/0 — server bypass failed");
                continue;
            }
            runcmd("ip route add 0.0.0.0/1   via %s dev %s 2>/dev/null",
                   peer_ip, tun_if);
            runcmd("ip route add 128.0.0.0/1 via %s dev %s 2>/dev/null",
                   peer_ip, tun_if);
            state->full_tunnel = 1;
        } else {
            runcmd("ip route add %s via %s dev %s 2>/dev/null",
                   cidr, peer_ip, tun_if);
            snprintf(state->added_routes[state->added_count], 48, "%s", cidr);
            state->added_count++;
        }
    }
    return 0;
}

int setup_client(const profile_t *p, const char *tun_if,
                 const char *peer_ip, setup_state_t *state)
{
    memset(state, 0, sizeof(*state));
    snprintf(state->tun_if, sizeof(state->tun_if), "%s", tun_if);

    if (detect_gateway(state->orig_gw, sizeof(state->orig_gw),
                       state->orig_gw_dev, sizeof(state->orig_gw_dev)) < 0) {
        obf_log_warn("setup: cannot detect default gateway");
        return -1;
    }
    obf_log_info("setup: gateway %s dev %s", state->orig_gw, state->orig_gw_dev);

    int bypass_rc = setup_apply_bypass_routes(p, state);

    /*
     * Run BEFORE installing default-via-TUN routes. On macOS,
     * networksetup -setv6off can reconfigure the stack and drop route(8)
     * entries added earlier, which breaks the tunnel until reconnect.
     */
    setup_client_disable_ipv6_if_requested(p, state);

    return linux_client_install_after_bypass(p, tun_if, peer_ip, state,
                                             bypass_rc);
}

void setup_cleanup_client(setup_state_t *state)
{
    linux_client_strip_kernel_routes(state, 1);
    setup_cleanup_ipv6(state);
}

int setup_client_refresh_network(const profile_t *p, const char *tun_if,
                                 const char *peer_ip, setup_state_t *state)
{
    char gw_new[64];
    char dev_new[32];

    if (detect_gateway(gw_new, sizeof(gw_new), dev_new, sizeof(dev_new)) < 0)
        return -1;

    int gw_changed = strcmp(gw_new, state->orig_gw) != 0 ||
                     strcmp(dev_new, state->orig_gw_dev) != 0;
    int tunnel_broken =
        state->full_tunnel && !linux_route_to_peer_ok(peer_ip);

    if (!gw_changed && !tunnel_broken)
        return 0;
    if (!state->full_tunnel && state->added_count == 0 && !gw_changed)
        return 0;
    if (!state->full_tunnel && !gw_changed)
        return 0;

    obf_log_info("setup: uplink/routes changed — re-applying client routes "
                 "(gw_changed=%d tunnel_broken=%d)",
                 gw_changed, tunnel_broken);

    if (p->disable_ipv6 && state->ipv6_os_lock && gw_changed)
        setup_cleanup_ipv6(state);

    linux_client_strip_kernel_routes(state, 0);

    snprintf(state->orig_gw, sizeof(state->orig_gw), "%s", gw_new);
    snprintf(state->orig_gw_dev, sizeof(state->orig_gw_dev), "%s", dev_new);

    int bypass_rc = setup_apply_bypass_routes(p, state);

    setup_client_disable_ipv6_if_requested(p, state);
    {
        int r = linux_client_install_after_bypass(p, tun_if, peer_ip, state,
                                                  bypass_rc);

        setup_client_dyn_reapply(p, tun_if, peer_ip, state);
        return r;
    }
}

int setup_server(const char *tun_if)
{
    /* Enable IP forwarding */
    if (runcmd_ok("sysctl -w net.ipv4.ip_forward=1 >/dev/null") < 0) {
        obf_log_warn("setup: failed to enable ip_forward");
        return -1;
    }

    /*
     * Loose reverse-path filter helps asymmetric NAT return path on VPS
     * (common reason: tunnel up but TCP/HTTP to internet hangs).
     */
    runcmd("sysctl -w net.ipv4.conf.%s.rp_filter=0 >/dev/null 2>&1", tun_if);
    runcmd("sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1");

    /*
     * Insert at head of chains so we run before ufw/docker DROP rules that
     * only append to FORWARD / POSTROUTING.
     *
     * TCPMSS on BOTH directions: client→net (-i tun) is obvious; net→client
     * (-o tun) is required too. Otherwise SYN-ACK/data can keep MSS≈1460 while
     * our userspace tunnel drops any IP read from TUN with len > packet_size
     * → HTTPS to CDNs (Cloudflare) stalls / times out.
     */
    runcmd("iptables -t mangle -I FORWARD 1 -i %s -p tcp -m tcp "
           "--tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null",
           tun_if);
    runcmd("iptables -t mangle -I FORWARD 1 -o %s -p tcp -m tcp "
           "--tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null",
           tun_if);
    runcmd("iptables -t nat -I POSTROUTING 1 ! -o %s -j MASQUERADE 2>/dev/null",
           tun_if);
    runcmd("iptables -I FORWARD 1 -i %s -j ACCEPT 2>/dev/null", tun_if);
    runcmd("iptables -I FORWARD 1 -o %s -j ACCEPT 2>/dev/null", tun_if);

    obf_log_info("setup: server — ip_forward=1, NAT/FORWARD (insert), rp_filter relaxed");
    return 0;
}

void setup_cleanup_server(const char *tun_if)
{
    runcmd("iptables -t mangle -D FORWARD -i %s -p tcp -m tcp "
           "--tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null",
           tun_if);
    runcmd("iptables -t mangle -D FORWARD -o %s -p tcp -m tcp "
           "--tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null",
           tun_if);
    runcmd("iptables -t nat -D POSTROUTING ! -o %s -j MASQUERADE 2>/dev/null",
           tun_if);
    runcmd("iptables -D FORWARD -i %s -j ACCEPT 2>/dev/null", tun_if);
    runcmd("iptables -D FORWARD -o %s -j ACCEPT 2>/dev/null", tun_if);
}

int setup_client_dyn_route_add(const profile_t *p, const char *tun_if,
                               const char *peer_ip, setup_state_t *st,
                               const char *cidr)
{
    int i;

    (void)p;
    if (!cidr || !cidr[0] || !tun_if || !peer_ip)
        return -1;
    if (st->dyn_count >= SETUP_MAX_DYN_ROUTES)
        return -1;
    for (i = 0; i < st->dyn_count; i++) {
        if (strcmp(st->dyn_routes[i], cidr) == 0)
            return 0;
    }
    if (runcmd_ok("ip route add %s via %s dev %s >/dev/null 2>&1", cidr,
                  peer_ip, tun_if)
        != 0)
        return -1;
    snprintf(st->dyn_routes[st->dyn_count], sizeof(st->dyn_routes[0]), "%s",
             cidr);
    st->dyn_count++;
    return 0;
}

int setup_client_dyn_route_del(const profile_t *p, const char *tun_if,
                               const char *peer_ip, setup_state_t *st,
                               const char *cidr)
{
    int i;

    (void)p;
    (void)tun_if;
    (void)peer_ip;
    for (i = 0; i < st->dyn_count; i++) {
        if (strcmp(st->dyn_routes[i], cidr) != 0)
            continue;
        (void)runcmd_ok("ip route del %s >/dev/null 2>&1", cidr);
        st->dyn_routes[i][0] = '\0';
        if (i < st->dyn_count - 1) {
            snprintf(st->dyn_routes[i], sizeof(st->dyn_routes[0]), "%s",
                     st->dyn_routes[st->dyn_count - 1]);
        }
        st->dyn_count--;
        return 0;
    }
    return -1;
}

void setup_client_dyn_routes_flush(const profile_t *p, const char *tun_if,
                                   const char *peer_ip, setup_state_t *st)
{
    int i;

    (void)p;
    (void)tun_if;
    (void)peer_ip;
    for (i = 0; i < st->dyn_count; i++)
        runcmd("ip route del %s 2>/dev/null", st->dyn_routes[i]);
    st->dyn_count = 0;
}

void setup_client_dyn_reapply(const profile_t *p, const char *tun_if,
                              const char *peer_ip, setup_state_t *st)
{
    int i;

    (void)p;
    for (i = 0; i < st->dyn_count; i++)
        runcmd("ip route add %s via %s dev %s 2>/dev/null", st->dyn_routes[i],
               peer_ip, tun_if);
}

/* ============================================================= macOS ====== */
#elif defined(__APPLE__)

static int detect_gateway(char *gw, int gw_len, char *dev, int dev_len)
{
    /*
     * "route -n get default" output contains lines like:
     *    gateway: 192.168.1.1
     *    interface: en0
     */
    FILE *f = popen("route -n get default 2>/dev/null", "r");
    if (!f) return -1;

    char line[256];
    int gw_ok = 0, dev_ok = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p;
        if (!gw_ok && (p = strstr(line, "gateway:")) != NULL) {
            p += 8;
            while (*p == ' ') p++;
            int i = 0;
            while (*p && *p != '\n' && *p != '\r' && i < gw_len - 1) gw[i++] = *p++;
            gw[i] = '\0';
            gw_ok = 1;
        }
        if (!dev_ok && (p = strstr(line, "interface:")) != NULL) {
            p += 10;
            while (*p == ' ') p++;
            int i = 0;
            while (*p && *p != '\n' && *p != '\r' && i < dev_len - 1) dev[i++] = *p++;
            dev[i] = '\0';
            dev_ok = 1;
        }
    }
    pclose(f);
    return (gw_ok && dev_ok) ? 0 : -1;
}

/* Parse `route -n get 8.8.8.8` → gateway IPv4 into gbuf. Returns 1 if OK. */
static int macos_gateway_for_8888(char *gbuf, size_t glen)
{
    FILE *fp = popen("route -n get 8.8.8.8 2>/dev/null", "r");
    char line[256];

    if (!fp)
        return 0;
    gbuf[0] = '\0';
    while (fgets(line, sizeof(line), fp)) {
        char *q = strstr(line, "gateway:");
        if (!q)
            continue;
        q += 8;
        while (*q == ' ' || *q == '\t')
            q++;
        size_t i = 0;
        while (*q && *q != '\n' && *q != '\r' && i + 1 < glen)
            gbuf[i++] = (char)*q++;
        gbuf[i] = '\0';
        break;
    }
    pclose(fp);
    return gbuf[0] != '\0';
}

static int macos_route_to_peer_ok(const char *peer_ip)
{
    char gbuf[64];

    if (!peer_ip || !peer_ip[0])
        return 0;
    if (!macos_gateway_for_8888(gbuf, sizeof(gbuf)))
        return 0;
    return strcmp(gbuf, peer_ip) == 0;
}

/*
 * If IPv6 was toggled, the stack may still drop split /1 routes in edge cases.
 * Check where 8.8.8.8 would go; if not via TUN peer, re-add the two /1 routes.
 */
static void macos_repair_fulltunnel_if_needed(const profile_t *p,
                                              const char *peer_ip,
                                              const setup_state_t *state)
{
    char gbuf[64];

    if (!state->full_tunnel || !p->disable_ipv6 || !peer_ip[0])
        return;
    if (!macos_gateway_for_8888(gbuf, sizeof(gbuf)))
        return;
    if (strcmp(gbuf, peer_ip) == 0)
        return;

    obf_log_warn("setup: split /1 routes lost after IPv6 change "
                 "(8.8.8.8 gw=%s, want %s) — re-adding",
                 gbuf, peer_ip);
    runcmd("route add -net 0.0.0.0/1   %s >/dev/null 2>&1", peer_ip);
    runcmd("route add -net 128.0.0.0/1 %s >/dev/null 2>&1", peer_ip);
}

static void macos_client_strip_kernel_routes(setup_state_t *s, int clear_dyn_list)
{
    int i;

    if (s->full_tunnel) {
        runcmd("route delete -net 0.0.0.0/1   >/dev/null 2>&1");
        runcmd("route delete -net 128.0.0.0/1 >/dev/null 2>&1");
    }
    for (i = 0; i < s->bypass_count; i++)
        runcmd("route delete -host %s >/dev/null 2>&1", s->bypass_ipv4[i]);
    for (i = 0; i < s->added_count; i++)
        runcmd("route delete -net %s >/dev/null 2>&1", s->added_routes[i]);
    for (i = 0; i < s->dyn_count; i++)
        runcmd("route delete -net %s >/dev/null 2>&1", s->dyn_routes[i]);
    s->full_tunnel  = 0;
    s->added_count  = 0;
    s->bypass_count = 0;
    if (clear_dyn_list)
        s->dyn_count = 0;
}

static int macos_client_install_after_bypass(const profile_t *p,
                                             const char *tun_if,
                                             const char *peer_ip,
                                             setup_state_t *state,
                                             int bypass_rc)
{
    (void)tun_if;

    if (p->routes_count == 0) {
        if (bypass_rc < 0) {
            obf_log_warn("setup: not installing full-tunnel 0/1 routes — "
                         "VPN server must be reachable via the physical gateway");
            return 0;
        }
        obf_log_info("setup: no routes in profile — default all IPv4 via tunnel");
        runcmd("route add -net 0.0.0.0/1   %s >/dev/null 2>&1", peer_ip);
        runcmd("route add -net 128.0.0.0/1 %s >/dev/null 2>&1", peer_ip);
        state->full_tunnel = 1;
        macos_repair_fulltunnel_if_needed(p, peer_ip, state);
        return 0;
    }

    for (int i = 0; i < p->routes_count; i++) {
        const char *cidr = p->routes[i];

        if (strcmp(cidr, "0.0.0.0/0") == 0) {
            if (bypass_rc < 0) {
                obf_log_warn("setup: skip 0.0.0.0/0 — server bypass failed");
                continue;
            }
            runcmd("route add -net 0.0.0.0/1   %s >/dev/null 2>&1", peer_ip);
            runcmd("route add -net 128.0.0.0/1 %s >/dev/null 2>&1", peer_ip);
            state->full_tunnel = 1;
        } else {
            runcmd("route add -net %s %s >/dev/null 2>&1", cidr, peer_ip);
            snprintf(state->added_routes[state->added_count], 48, "%s", cidr);
            state->added_count++;
        }
    }

    macos_repair_fulltunnel_if_needed(p, peer_ip, state);
    return 0;
}

int setup_client(const profile_t *p, const char *tun_if,
                 const char *peer_ip, setup_state_t *state)
{
    memset(state, 0, sizeof(*state));
    snprintf(state->tun_if, sizeof(state->tun_if), "%s", tun_if);

    if (detect_gateway(state->orig_gw, sizeof(state->orig_gw),
                       state->orig_gw_dev, sizeof(state->orig_gw_dev)) < 0) {
        obf_log_warn("setup: cannot detect default gateway");
        return -1;
    }
    obf_log_info("setup: gateway %s dev %s", state->orig_gw, state->orig_gw_dev);

    int bypass_rc = setup_apply_bypass_routes(p, state);

    /*
     * Run BEFORE installing default-via-TUN routes. On macOS,
     * networksetup -setv6off can reconfigure the stack and drop route(8)
     * entries added earlier, which breaks the tunnel until reconnect.
     */
    setup_client_disable_ipv6_if_requested(p, state);

    return macos_client_install_after_bypass(p, tun_if, peer_ip, state,
                                             bypass_rc);
}

void setup_cleanup_client(setup_state_t *state)
{
    macos_client_strip_kernel_routes(state, 1);
    setup_cleanup_ipv6(state);
}

int setup_client_refresh_network(const profile_t *p, const char *tun_if,
                                 const char *peer_ip, setup_state_t *state)
{
    char gw_new[64];
    char dev_new[32];

    if (detect_gateway(gw_new, sizeof(gw_new), dev_new, sizeof(dev_new)) < 0)
        return -1;

    int gw_changed = strcmp(gw_new, state->orig_gw) != 0 ||
                     strcmp(dev_new, state->orig_gw_dev) != 0;
    int tunnel_broken =
        state->full_tunnel && !macos_route_to_peer_ok(peer_ip);

    if (!gw_changed && !tunnel_broken)
        return 0;
    if (!state->full_tunnel && state->added_count == 0 && !gw_changed)
        return 0;
    if (!state->full_tunnel && !gw_changed)
        return 0;

    obf_log_info("setup: uplink/routes changed — re-applying client routes "
                 "(gw_changed=%d tunnel_broken=%d)",
                 gw_changed, tunnel_broken);

    if (p->disable_ipv6 && state->ipv6_os_lock && gw_changed)
        setup_cleanup_ipv6(state);

    macos_client_strip_kernel_routes(state, 0);

    snprintf(state->orig_gw, sizeof(state->orig_gw), "%s", gw_new);
    snprintf(state->orig_gw_dev, sizeof(state->orig_gw_dev), "%s", dev_new);

    int bypass_rc = setup_apply_bypass_routes(p, state);

    setup_client_disable_ipv6_if_requested(p, state);
    {
        int r = macos_client_install_after_bypass(p, tun_if, peer_ip, state,
                                                  bypass_rc);

        setup_client_dyn_reapply(p, tun_if, peer_ip, state);
        return r;
    }
}

int setup_server(const char *tun_if)
{
    (void)tun_if;
    /* macOS server: enable forwarding. NAT via pfctl is complex — skip for now. */
    if (runcmd_ok("sysctl -w net.inet.ip.forwarding=1 >/dev/null") < 0) {
        obf_log_warn("setup: failed to enable ip forwarding");
        return -1;
    }
    obf_log_info("setup: server — net.inet.ip.forwarding=1");
    obf_log_info("setup: note — NAT on macOS requires pfctl; configure manually if needed");
    return 0;
}

void setup_cleanup_server(const char *tun_if)
{
    (void)tun_if;
    /* leave forwarding as-is — user may have had it enabled already */
}

int setup_client_dyn_route_add(const profile_t *p, const char *tun_if,
                               const char *peer_ip, setup_state_t *st,
                               const char *cidr)
{
    int i;

    (void)p;
    (void)tun_if;
    if (!cidr || !cidr[0] || !peer_ip)
        return -1;
    if (st->dyn_count >= SETUP_MAX_DYN_ROUTES)
        return -1;
    for (i = 0; i < st->dyn_count; i++) {
        if (strcmp(st->dyn_routes[i], cidr) == 0)
            return 0;
    }
    if (runcmd_ok("route add -net %s %s >/dev/null 2>&1", cidr, peer_ip) != 0)
        return -1;
    snprintf(st->dyn_routes[st->dyn_count], sizeof(st->dyn_routes[0]), "%s",
             cidr);
    st->dyn_count++;
    return 0;
}

int setup_client_dyn_route_del(const profile_t *p, const char *tun_if,
                               const char *peer_ip, setup_state_t *st,
                               const char *cidr)
{
    int i;

    (void)p;
    (void)tun_if;
    (void)peer_ip;
    for (i = 0; i < st->dyn_count; i++) {
        if (strcmp(st->dyn_routes[i], cidr) != 0)
            continue;
        (void)runcmd_ok("route delete -net %s >/dev/null 2>&1", cidr);
        if (i < st->dyn_count - 1) {
            snprintf(st->dyn_routes[i], sizeof(st->dyn_routes[0]), "%s",
                     st->dyn_routes[st->dyn_count - 1]);
        }
        st->dyn_count--;
        return 0;
    }
    return -1;
}

void setup_client_dyn_routes_flush(const profile_t *p, const char *tun_if,
                                   const char *peer_ip, setup_state_t *st)
{
    int i;

    (void)p;
    (void)tun_if;
    (void)peer_ip;
    for (i = 0; i < st->dyn_count; i++)
        runcmd("route delete -net %s >/dev/null 2>&1", st->dyn_routes[i]);
    st->dyn_count = 0;
}

void setup_client_dyn_reapply(const profile_t *p, const char *tun_if,
                              const char *peer_ip, setup_state_t *st)
{
    int i;

    (void)p;
    (void)tun_if;
    for (i = 0; i < st->dyn_count; i++)
        runcmd("route add -net %s %s >/dev/null 2>&1", st->dyn_routes[i],
               peer_ip);
}

/* =========================================================== unsupported == */
#else
#error "Unsupported platform"
#endif
